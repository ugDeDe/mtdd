// Native TLS front of the WEB proxy: TLS 1.3 handshake in OpenSSL on memory
// BIOs, the encrypted flight packed into one record, traffic keys into
// kernel TLS (see tls_front.hpp).

#include "tls_front.hpp"

#include "mtdd/io.hpp"

#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <string_view>

#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TLS_CIPHER_CHACHA20_POLY1305
#define TLS_CIPHER_CHACHA20_POLY1305 54
#endif

namespace mtdd::detail {

namespace {

int front_index() {
    static const int index = SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return index;
}

void keylog_callback(const SSL* ssl, const char* line) {
    auto* front = static_cast<TlsFront*>(SSL_get_ex_data(ssl, front_index()));
    if (front != nullptr) front->keylog(line);
}

// h2 (web.http2): WebSockets as RFC 8441 streams of the connection.
int alpn_select_h2(SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
                   unsigned int inlen, void*) {
    static constexpr unsigned char protocols[]{2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    unsigned char* selected = nullptr;
    if (SSL_select_next_proto(&selected, outlen, protocols, sizeof(protocols), in, inlen) ==
        OPENSSL_NPN_NEGOTIATED) {
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

int alpn_select(SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in,
                unsigned int inlen, void*) {
    // http/1.1 only: both carriers are HTTP/1.1 (WebSocket needs it).
    for (unsigned int i = 0; i < inlen;) {
        const unsigned int length = in[i];
        if (i + 1 + length > inlen) break;
        if (length == 8 && std::memcmp(in + i + 1, "http/1.1", 8) == 0) {
            *out = in + i + 1;
            *outlen = 8;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + length;
    }
    return SSL_TLSEXT_ERR_NOACK;
}

std::vector<std::uint8_t> from_hex(std::string_view hex) {
    std::vector<std::uint8_t> out;
    const auto value = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        const int high = value(hex[i]);
        const int low = value(hex[i + 1]);
        if (high < 0 || low < 0) return {};
        out.push_back(static_cast<std::uint8_t>(high * 16 + low));
    }
    return out;
}

// HKDF-Expand-Label(secret, label, "", length) of RFC 8446, length <= hash size.
std::vector<std::uint8_t> expand_label(const EVP_MD* md, std::span<const std::uint8_t> secret,
                                       std::string_view label, std::size_t length) {
    std::vector<std::uint8_t> info;
    info.push_back(static_cast<std::uint8_t>(length >> 8));
    info.push_back(static_cast<std::uint8_t>(length));
    const std::string full = "tls13 " + std::string(label);
    info.push_back(static_cast<std::uint8_t>(full.size()));
    info.insert(info.end(), full.begin(), full.end());
    info.push_back(0);  // empty context
    info.push_back(0x01);  // T(1) = HMAC(PRK, info || 0x01)
    std::array<std::uint8_t, EVP_MAX_MD_SIZE> block{};
    unsigned int size = 0;
    if (HMAC(md, secret.data(), static_cast<int>(secret.size()), info.data(), info.size(), block.data(),
             &size) == nullptr ||
        size < length) {
        return {};
    }
    std::vector<std::uint8_t> out(block.begin(), block.begin() + static_cast<std::ptrdiff_t>(length));
    OPENSSL_cleanse(block.data(), block.size());
    return out;
}

// TLS 1.3 record protection (RFC 8446, 5.2) for the server's handshake
// epoch: AEAD keyed from the server handshake traffic secret, nonce = iv XOR
// the record's sequence number, the 5-byte record header as AAD.
constexpr std::size_t kTagLength = 16;
constexpr std::size_t kMaxInnerContent = 16384;  // 2^14 bytes before the content type

struct RecordKeys {
    const EVP_CIPHER* cipher{nullptr};
    std::vector<std::uint8_t> key;
    std::vector<std::uint8_t> iv;

    ~RecordKeys() {
        OPENSSL_cleanse(key.data(), key.size());
        OPENSSL_cleanse(iv.data(), iv.size());
    }
};

bool record_keys(const SSL* ssl, std::span<const std::uint8_t> secret, RecordKeys& keys) {
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
    const auto suite = cipher ? static_cast<std::uint16_t>(SSL_CIPHER_get_protocol_id(cipher)) : 0;
    const EVP_MD* md = suite == 0x1302 ? EVP_sha384() : EVP_sha256();
    std::size_t key_length = 32;
    if (suite == 0x1301) {
        keys.cipher = EVP_aes_128_gcm();
        key_length = 16;
    } else if (suite == 0x1302) {
        keys.cipher = EVP_aes_256_gcm();
    } else if (suite == 0x1303) {
        keys.cipher = EVP_chacha20_poly1305();
    } else {
        return false;
    }
    keys.key = expand_label(md, secret, "key", key_length);
    keys.iv = expand_label(md, secret, "iv", 12);
    return keys.key.size() == key_length && keys.iv.size() == 12;
}

std::array<std::uint8_t, 12> record_nonce(const RecordKeys& keys, std::uint64_t seq) {
    std::array<std::uint8_t, 12> nonce{};
    std::memcpy(nonce.data(), keys.iv.data(), nonce.size());
    for (int i = 0; i < 8; ++i) nonce[11 - i] ^= static_cast<std::uint8_t>(seq >> (8 * i));
    return nonce;
}

// Inner plaintext (content || type) of one ApplicationData record.
bool open_record(const RecordKeys& keys, std::uint64_t seq, std::span<const std::uint8_t> record,
                 std::vector<std::uint8_t>& inner) {
    if (record.size() < 5 + kTagLength + 1) return false;
    const auto body = record.subspan(5);
    const auto ciphertext = body.first(body.size() - kTagLength);
    const auto nonce = record_nonce(keys, seq);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) return false;
    inner.resize(ciphertext.size());
    int length = 0;
    int final_length = 0;
    const bool ok =
        EVP_DecryptInit_ex(ctx, keys.cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_DecryptInit_ex(ctx, nullptr, nullptr, keys.key.data(), nonce.data()) == 1 &&
        EVP_DecryptUpdate(ctx, nullptr, &length, record.data(), 5) == 1 &&
        EVP_DecryptUpdate(ctx, inner.data(), &length, ciphertext.data(), static_cast<int>(ciphertext.size())) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, static_cast<int>(kTagLength),
                            const_cast<std::uint8_t*>(body.data() + ciphertext.size())) == 1 &&
        EVP_DecryptFinal_ex(ctx, inner.data() + length, &final_length) == 1;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

// Appends one ApplicationData record carrying `content` of inner type `type`.
bool seal_record(const RecordKeys& keys, std::uint64_t seq, std::uint8_t type,
                 std::span<const std::uint8_t> content, std::vector<std::uint8_t>& out) {
    const std::size_t body = content.size() + 1 + kTagLength;
    const std::array<std::uint8_t, 5> header{0x17, 0x03, 0x03, static_cast<std::uint8_t>(body >> 8),
                                             static_cast<std::uint8_t>(body)};
    std::vector<std::uint8_t> inner(content.begin(), content.end());
    inner.push_back(type);
    const auto nonce = record_nonce(keys, seq);
    const std::size_t start = out.size();
    out.insert(out.end(), header.begin(), header.end());
    out.resize(start + 5 + body);
    std::uint8_t* sealed = out.data() + start + 5;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) return false;
    int length = 0;
    int final_length = 0;
    const bool ok =
        EVP_EncryptInit_ex(ctx, keys.cipher, nullptr, nullptr, nullptr) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, nullptr) == 1 &&
        EVP_EncryptInit_ex(ctx, nullptr, nullptr, keys.key.data(), nonce.data()) == 1 &&
        EVP_EncryptUpdate(ctx, nullptr, &length, header.data(), static_cast<int>(header.size())) == 1 &&
        EVP_EncryptUpdate(ctx, sealed, &length, inner.data(), static_cast<int>(inner.size())) == 1 &&
        EVP_EncryptFinal_ex(ctx, sealed + length, &final_length) == 1 &&
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, static_cast<int>(kTagLength), sealed + inner.size()) == 1;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(inner.data(), inner.size());
    return ok;
}

// struct tls12_crypto_info_chacha20_poly1305 (Linux 5.11), spelled out: older
// kernel headers (the static toolchain's) do not have it. Same layout.
struct ChaChaInfo {
    tls_crypto_info info;
    unsigned char iv[12];
    unsigned char key[32];
    unsigned char rec_seq[8];
};
static_assert(sizeof(ChaChaInfo) == 56);

template <typename Info>
bool set_keys(int fd, int direction, Info info, std::string& error) {
    const bool ok = ::setsockopt(fd, SOL_TLS, direction, &info, sizeof(info)) == 0;
    if (!ok) error = std::string("setsockopt TLS_") + (direction == TLS_TX ? "TX" : "RX") + ": " + std::strerror(errno);
    OPENSSL_cleanse(&info, sizeof(info));
    return ok;
}

// The kernel's rec_seq: the 64-bit record sequence, big-endian.
void put_sequence(unsigned char (&rec_seq)[8], std::uint64_t seq) {
    for (int i = 0; i < 8; ++i) rec_seq[7 - i] = static_cast<unsigned char>(seq >> (8 * i));
}

// The TicketKeys of an SSL_CTX that issues session tickets.
int ticket_keys_index() {
    static const int index = SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
    return index;
}

// SSL_CTX_set_tlsext_ticket_key_evp_cb: `enc` seals a new ticket, else opens
// one the client offered.
int ticket_key_callback(SSL* ssl, unsigned char* name, unsigned char* iv, EVP_CIPHER_CTX* cipher,
                        EVP_MAC_CTX* mac, int enc) {
    auto* keys = static_cast<TicketKeys*>(SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), ticket_keys_index()));
    if (keys == nullptr) return enc != 0 ? -1 : 0;
    if (enc != 0) {
        // OpenSSL takes as many IV bytes as the cipher's IV (16 for AES-CBC).
        if (RAND_bytes(iv, EVP_MAX_IV_LENGTH) != 1) return -1;
        return keys->seal(name, iv, cipher, mac) ? 1 : -1;
    }
    return keys->open(name, iv, cipher, mac);
}

}  // namespace

TicketKeys::TicketKeys(std::chrono::seconds rotation, Clock clock)
    : rotation_(rotation),
      clock_(clock ? std::move(clock) : Clock([] { return std::chrono::steady_clock::now(); })) {
    const std::lock_guard lock{mutex_};
    refresh_locked();
}

TicketKeys::~TicketKeys() { OPENSSL_cleanse(keys_.data(), sizeof(keys_)); }

bool TicketKeys::rotate_locked() {
    Key fresh;
    const bool drawn = RAND_bytes(fresh.name.data(), static_cast<int>(fresh.name.size())) == 1 &&
                       RAND_bytes(fresh.cipher.data(), static_cast<int>(fresh.cipher.size())) == 1 &&
                       RAND_bytes(fresh.mac.data(), static_cast<int>(fresh.mac.size())) == 1;
    if (drawn) {
        // The oldest key leaves the ring: each slot is overwritten in place,
        // the last one wiped first.
        OPENSSL_cleanse(&keys_[kRing - 1], sizeof(Key));
        for (std::size_t i = kRing - 1; i > 0; --i) keys_[i] = keys_[i - 1];
        keys_[0] = fresh;
        count_ = std::min(count_ + 1, kRing);
    }
    OPENSSL_cleanse(&fresh, sizeof(fresh));
    return drawn;
}

void TicketKeys::refresh_locked() {
    const auto now = clock_();
    if (count_ == 0) {
        if (rotate_locked()) next_rotation_ = now + rotation_;
        return;
    }
    if (now < next_rotation_) return;
    // Rotations stay on a fixed schedule, so a key leaves the ring kRing
    // rotations after it entered, however the handshakes fall. Whole periods
    // missed with no ticket to seal or open age the ring too.
    const auto missed = (now - next_rotation_) / rotation_;  // >= 0 here
    const auto steps = std::min(static_cast<std::size_t>(missed) + 1, kRing);
    for (std::size_t i = 0; i < steps; ++i) {
        if (!rotate_locked()) return;  // no randomness: keep the keys, try again next time
    }
    next_rotation_ += rotation_ * (missed + 1);
}

namespace {

// Keys the ticket's cipher and MAC contexts the way OpenSSL's own ticket
// keys do: AES-256-CBC over the session, HMAC-SHA256 over the ticket.
bool key_ticket_contexts(const unsigned char* cipher_key, const unsigned char* mac_key, std::size_t mac_key_length,
                         const unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac, bool seal) {
    char digest[] = "SHA256";
    const OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_MAC_PARAM_KEY, const_cast<unsigned char*>(mac_key), mac_key_length),
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0), OSSL_PARAM_construct_end()};
    const int keyed = seal ? EVP_EncryptInit_ex(cipher, EVP_aes_256_cbc(), nullptr, cipher_key, iv)
                           : EVP_DecryptInit_ex(cipher, EVP_aes_256_cbc(), nullptr, cipher_key, iv);
    return keyed == 1 && EVP_MAC_CTX_set_params(mac, params) == 1;
}

}  // namespace

bool TicketKeys::seal(unsigned char* name, const unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac) {
    const std::lock_guard lock{mutex_};
    refresh_locked();
    if (count_ == 0) return false;
    const Key& key = keys_[0];
    std::memcpy(name, key.name.data(), key.name.size());
    return key_ticket_contexts(key.cipher.data(), key.mac.data(), key.mac.size(), iv, cipher, mac, true);
}

int TicketKeys::open(const unsigned char* name, const unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac) {
    const std::lock_guard lock{mutex_};
    refresh_locked();
    for (std::size_t i = 0; i < count_; ++i) {
        const Key& key = keys_[i];
        if (CRYPTO_memcmp(name, key.name.data(), key.name.size()) != 0) continue;
        if (!key_ticket_contexts(key.cipher.data(), key.mac.data(), key.mac.size(), iv, cipher, mac, false)) {
            return -1;
        }
        // Always 2, "renew": OpenSSL then issues one fresh ticket after a
        // resumption (none on 1). TLS 1.3 clients use a ticket once
        // (RFC 8446, C.4; BoringSSL in Chromium WebViews), so without it
        // every third reconnection would be a full handshake again.
        return 2;
    }
    return 0;
}

bool TlsFront::negotiated_h2() const {
    const unsigned char* selected = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(ssl_, &selected, &length);
    return length == 2 && std::memcmp(selected, "h2", 2) == 0;
}

std::shared_ptr<TlsServerContext> TlsServerContext::load(const std::filesystem::path& cert,
                                                         const std::filesystem::path& key,
                                                         std::string& error, bool h2,
                                                         std::shared_ptr<TicketKeys> tickets) {
    std::shared_ptr<TlsServerContext> context(new TlsServerContext());
    context->ctx_ = SSL_CTX_new(TLS_server_method());
    SSL_CTX* ctx = context->ctx_;
    if (ctx == nullptr) {
        error = "SSL_CTX_new failed";
        return nullptr;
    }
    std::error_code code;
    context->cert_time = std::filesystem::last_write_time(cert, code);
    context->key_time = std::filesystem::last_write_time(key, code);
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);
    if (tickets) {
        // Stateless tickets (no SSL_OP_NO_TICKET): the session lives in the
        // ticket, sealed with the ring, nothing per client on the server.
        // Resumption keeps an (EC)DHE exchange (SSL_OP_ALLOW_NO_DHE_KEX stays
        // off): a leaked ticket key opens no recorded traffic.
        if (SSL_CTX_set_ex_data(ctx, ticket_keys_index(), tickets.get()) != 1 ||
            SSL_CTX_set_tlsext_ticket_key_evp_cb(ctx, ticket_key_callback) != 1) {
            error = "cannot set up TLS session tickets";
            return nullptr;
        }
        SSL_CTX_set_num_tickets(ctx, kTicketsPerHandshake);
        SSL_CTX_set_timeout(ctx, static_cast<long>(tickets->lifetime().count()));
        SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
        context->tickets_ = std::move(tickets);
    } else {
        SSL_CTX_set_num_tickets(ctx, 0);
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    }
    // No 0-RTT: a ticket never allows early data, so the client's first
    // record under its application key comes after its Finished, in the
    // kernel. Early data offered anyway (a ticket of another server) is
    // skipped unread, as RFC 8446, 4.2.10 has it.
    SSL_CTX_set_max_early_data(ctx, 0);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    // Every suite here has a kernel TLS cipher.
    SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    SSL_CTX_set_keylog_callback(ctx, keylog_callback);
    SSL_CTX_set_alpn_select_cb(ctx, h2 ? alpn_select_h2 : alpn_select, nullptr);
    if (SSL_CTX_use_certificate_chain_file(ctx, cert.c_str()) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key.c_str(), SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        const char* reason = ERR_reason_error_string(ERR_peek_last_error());
        error = std::string("cannot load web.tls_cert_path/web.tls_key_path: ") +
                (reason != nullptr ? reason : "unknown error");
        ERR_clear_error();
        return nullptr;
    }
    return context;
}

TlsServerContext::~TlsServerContext() {
    if (ctx_ != nullptr) SSL_CTX_free(ctx_);
}

TlsContextHolder::TlsContextHolder(std::filesystem::path cert, std::filesystem::path key, bool h2,
                                   bool tickets, std::chrono::seconds check_interval)
    : cert_(std::move(cert)),
      key_(std::move(key)),
      h2_(h2),
      tickets_(tickets ? std::make_shared<TicketKeys>() : nullptr),
      check_interval_ns_(std::chrono::duration_cast<std::chrono::nanoseconds>(check_interval).count()) {
    context_ = TlsServerContext::load(cert_, key_, error_, h2_, tickets_);
    const auto now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    next_check_ns_.store(now_ns + check_interval_ns_, std::memory_order_relaxed);
}

std::shared_ptr<TlsServerContext> TlsContextHolder::current() {
    const auto now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    if (now_ns < next_check_ns_.load(std::memory_order_relaxed)) {
        const std::shared_lock lock{mutex_};
        if (context_) return context_;
    }
    std::unique_lock reload_lock{reload_mutex_, std::try_to_lock};
    if (!reload_lock.owns_lock()) {
        const std::shared_lock lock{mutex_};
        if (context_) return context_;
    }
    if (!reload_lock.owns_lock()) reload_lock.lock();
    const auto check_now_ns = std::chrono::steady_clock::now().time_since_epoch().count();
    if (check_now_ns < next_check_ns_.load(std::memory_order_relaxed)) {
        const std::shared_lock lock{mutex_};
        if (context_) return context_;
    }
    next_check_ns_.store(check_now_ns + check_interval_ns_, std::memory_order_relaxed);
    bool has_context = false;
    std::filesystem::file_time_type prev_cert{};
    std::filesystem::file_time_type prev_key{};
    {
        const std::shared_lock lock{mutex_};
        if (context_) {
            has_context = true;
            prev_cert = context_->cert_time;
            prev_key = context_->key_time;
        }
    }
    std::error_code code;
    const auto cert_time = std::filesystem::last_write_time(cert_, code);
    const auto key_time = std::filesystem::last_write_time(key_, code);
    if (!has_context || cert_time != prev_cert || key_time != prev_key) {
        std::string error;
        // The same ticket keys: tickets sealed before the reload still open.
        if (auto fresh = TlsServerContext::load(cert_, key_, error, h2_, tickets_)) {
            const std::unique_lock lock{mutex_};
            context_ = std::move(fresh);
            error_.clear();
            return context_;
        }
        const std::unique_lock lock{mutex_};
        error_ = std::move(error);  // keep serving the last good certificate
        return context_;
    }
    const std::shared_lock lock{mutex_};
    return context_;
}

bool TlsContextHolder::loaded() {
    const std::shared_lock lock{mutex_};
    return context_ != nullptr;
}

std::string TlsContextHolder::last_error() {
    const std::shared_lock lock{mutex_};
    return error_;
}

TlsFront::TlsFront(std::shared_ptr<TlsServerContext> context) : context_(std::move(context)) {
    ssl_ = SSL_new(context_->get());
    in_ = BIO_new(BIO_s_mem());
    out_ = BIO_new(BIO_s_mem());
    if (ssl_ == nullptr || in_ == nullptr || out_ == nullptr) {
        if (ssl_) SSL_free(ssl_);
        if (in_) BIO_free(in_);
        if (out_) BIO_free(out_);
        ssl_ = nullptr;
        in_ = out_ = nullptr;
        return;
    }
    SSL_set_bio(ssl_, in_, out_);  // SSL owns both BIOs now
    SSL_set_accept_state(ssl_);
    SSL_set_ex_data(ssl_, front_index(), this);
}

TlsFront::~TlsFront() {
    if (ssl_ != nullptr) {
        SSL_set_ex_data(ssl_, front_index(), nullptr);
        SSL_free(ssl_);
    }
    OPENSSL_cleanse(client_secret_.data(), client_secret_.size());
    OPENSSL_cleanse(server_secret_.data(), server_secret_.size());
    OPENSSL_cleanse(server_handshake_secret_.data(), server_handshake_secret_.size());
}

void TlsFront::keylog(const char* line) {
    const std::string_view text(line);
    const auto take = [&text](std::string_view label, std::vector<std::uint8_t>& out) {
        if (text.substr(0, label.size()) != label) return;
        const auto last = text.rfind(' ');
        out = from_hex(text.substr(last + 1));
    };
    take("CLIENT_TRAFFIC_SECRET_0 ", client_secret_);
    take("SERVER_TRAFFIC_SECRET_0 ", server_secret_);
    take("SERVER_HANDSHAKE_TRAFFIC_SECRET ", server_handshake_secret_);
}

bool TlsFront::track_application_records(std::span<const std::uint8_t> records) {
    RecordKeys keys;
    bool keyed = false;
    std::vector<std::uint8_t> inner;
    std::size_t pos = 0;
    while (pos < records.size()) {
        if (records.size() - pos < 5) return false;
        const std::size_t length = (static_cast<std::size_t>(records[pos + 3]) << 8) | records[pos + 4];
        if (records.size() - pos < 5 + length) return false;
        const auto record = records.subspan(pos, 5 + length);
        pos += 5 + length;
        // Past the server's Finished OpenSSL writes nothing in the clear.
        if (record[0] != 0x17) return false;
        if (!keyed) {
            if (server_secret_.empty() || !record_keys(ssl_, server_secret_, keys)) return false;
            keyed = true;
        }
        // A record that does not open at the next sequence would make the
        // kernel repeat a nonce: refuse the connection instead.
        const bool opened = open_record(keys, application_seq_, record, inner);
        OPENSSL_cleanse(inner.data(), inner.size());
        if (!opened) return false;
        ++application_seq_;
    }
    return true;
}

bool TlsFront::repack(std::span<const std::uint8_t> records, std::vector<std::uint8_t>& out) {
    // The whole server handshake epoch (EncryptedExtensions..Finished) is
    // written by one SSL_do_handshake call; OpenSSL writes under the
    // application keys only in later calls (session tickets once the client's
    // Finished verified, an alert), from sequence 0: the repacking left that
    // epoch alone. The kernel continues its sequence (tx_sequence()).
    // Earlier output (HelloRetryRequest, clear alerts) has no encrypted record
    // and passes through below.
    if (passthrough_) {
        if (!track_application_records(records)) return false;
        out.insert(out.end(), records.begin(), records.end());
        return true;
    }
    RecordKeys keys;
    bool keyed = false;
    std::vector<std::uint8_t> packed;   // handshake messages waiting for a record
    std::vector<std::uint8_t> result;
    std::vector<std::uint8_t> inner;
    const auto flush = [&]() {
        for (std::size_t offset = 0; offset < packed.size(); offset += kMaxInnerContent) {
            const auto piece = std::span<const std::uint8_t>(packed).subspan(
                offset, std::min(kMaxInnerContent, packed.size() - offset));
            if (!seal_record(keys, wire_seq_++, 0x16, piece, result)) return false;
        }
        OPENSSL_cleanse(packed.data(), packed.size());
        packed.clear();
        return true;
    };
    std::size_t pos = 0;
    while (pos < records.size()) {
        if (records.size() - pos < 5) return false;
        const std::size_t length = (static_cast<std::size_t>(records[pos + 3]) << 8) | records[pos + 4];
        if (records.size() - pos < 5 + length) return false;
        const auto record = records.subspan(pos, 5 + length);
        pos += 5 + length;
        if (record[0] != 0x17) {
            // ServerHello, the compatibility ChangeCipherSpec, a clear alert.
            if (!flush()) return false;
            result.insert(result.end(), record.begin(), record.end());
            continue;
        }
        if (!keyed) {
            if (server_handshake_secret_.empty() || !record_keys(ssl_, server_handshake_secret_, keys)) {
                // Nothing repacked yet: the flight goes out as OpenSSL wrote it.
                if (wire_seq_ != 0 || written_seq_ != 0) return false;
                passthrough_ = true;
                out.insert(out.end(), records.begin(), records.end());
                return true;
            }
            keyed = true;
        }
        if (!open_record(keys, written_seq_++, record, inner)) return false;
        // Strip the padding: the content type is the last non-zero byte.
        while (!inner.empty() && inner.back() == 0) inner.pop_back();
        if (inner.empty()) return false;
        const std::uint8_t type = inner.back();
        inner.pop_back();
        if (type == 0x16) {
            packed.insert(packed.end(), inner.begin(), inner.end());
        } else {
            // An alert keeps a record of its own, after the messages before it.
            if (!flush() || !seal_record(keys, wire_seq_++, type, inner, result)) return false;
        }
        OPENSSL_cleanse(inner.data(), inner.size());
    }
    if (!flush()) return false;
    out.insert(out.end(), result.begin(), result.end());
    if (keyed) passthrough_ = true;  // the handshake epoch is over
    return true;
}

TlsFront::Status TlsFront::feed(std::span<const std::uint8_t> records, std::vector<std::uint8_t>& out) {
    if (ssl_ == nullptr) return Status::failed;
    if (!records.empty() &&
        BIO_write(SSL_get_rbio(ssl_), records.data(), static_cast<int>(records.size())) !=
            static_cast<int>(records.size())) {
        return Status::failed;
    }
    const int result = SSL_do_handshake(ssl_);
    BIO* wbio = SSL_get_wbio(ssl_);
    char* data = nullptr;
    const long pending = BIO_get_mem_data(wbio, &data);
    if (pending > 0) {
        const bool packed = repack(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data), static_cast<std::size_t>(pending)),
            out);
        (void)BIO_reset(wbio);
        if (!packed) {
            ERR_clear_error();
            return Status::failed;
        }
    }
    if (result == 1) {
        // The keys go to the kernel only when every record of the input was
        // consumed (no client byte stays inside OpenSSL).
        if (BIO_ctrl_pending(SSL_get_rbio(ssl_)) != 0) return Status::failed;
        return Status::done;
    }
    const int error = SSL_get_error(ssl_, result);
    ERR_clear_error();
    return error == SSL_ERROR_WANT_READ ? Status::more : Status::failed;
}

bool TlsFront::enable_ktls(int fd, std::string& error) {
    if (ssl_ == nullptr || client_secret_.empty() || server_secret_.empty()) {
        error = "traffic secrets unavailable";
        return false;
    }
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl_);
    const std::uint16_t suite = cipher ? static_cast<std::uint16_t>(SSL_CIPHER_get_protocol_id(cipher)) : 0;
    const EVP_MD* md = suite == 0x1302 ? EVP_sha384() : EVP_sha256();
    const std::size_t key_length = suite == 0x1301 ? 16 : 32;
    if (suite != 0x1301 && suite != 0x1302 && suite != 0x1303) {
        error = "unexpected cipher suite";
        return false;
    }
    if (::setsockopt(fd, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) != 0) {
        error = std::string("setsockopt TCP_ULP: ") + std::strerror(errno);
        return false;
    }
    const auto apply = [&](int direction, const std::vector<std::uint8_t>& secret, std::uint64_t seq) {
        auto key = expand_label(md, secret, "key", key_length);
        auto iv = expand_label(md, secret, "iv", 12);
        if (key.size() != key_length || iv.size() != 12) {
            error = "key derivation failed";
            return false;
        }
        bool ok = false;
        if (suite == 0x1301) {
            tls12_crypto_info_aes_gcm_128 info{};
            info.info.version = TLS_1_3_VERSION;
            info.info.cipher_type = TLS_CIPHER_AES_GCM_128;
            std::memcpy(info.salt, iv.data(), 4);
            std::memcpy(info.iv, iv.data() + 4, 8);
            std::memcpy(info.key, key.data(), 16);
            put_sequence(info.rec_seq, seq);
            ok = set_keys(fd, direction, info, error);
        } else if (suite == 0x1302) {
            tls12_crypto_info_aes_gcm_256 info{};
            info.info.version = TLS_1_3_VERSION;
            info.info.cipher_type = TLS_CIPHER_AES_GCM_256;
            std::memcpy(info.salt, iv.data(), 4);
            std::memcpy(info.iv, iv.data() + 4, 8);
            std::memcpy(info.key, key.data(), 32);
            put_sequence(info.rec_seq, seq);
            ok = set_keys(fd, direction, info, error);
        } else {
            ChaChaInfo info{};
            info.info.version = TLS_1_3_VERSION;
            info.info.cipher_type = TLS_CIPHER_CHACHA20_POLY1305;
            std::memcpy(info.iv, iv.data(), 12);
            std::memcpy(info.key, key.data(), 32);
            put_sequence(info.rec_seq, seq);
            ok = set_keys(fd, direction, info, error);
        }
        OPENSSL_cleanse(key.data(), key.size());
        OPENSSL_cleanse(iv.data(), iv.size());
        return ok;
    };
    // TX after the records OpenSSL already sent under the server key (the
    // session tickets); RX from the client's first record after its Finished.
    return apply(TLS_TX, server_secret_, application_seq_) && apply(TLS_RX, client_secret_, 0);
}

std::size_t tls_record_want(std::span<const std::uint8_t> pending) {
    std::size_t pos = 0;
    while (true) {
        const std::size_t left = pending.size() - pos;
        if (left < 5) return 5 - left;
        const std::size_t body = (static_cast<std::size_t>(pending[pos + 3]) << 8) | pending[pos + 4];
        if (body > kMaxTlsRecordBody) return 0;
        if (left < 5 + body) return 5 + body - left;
        pos += 5 + body;
        if (pos == pending.size()) return 5;
    }
}

std::size_t tls_complete_records(std::span<const std::uint8_t> pending) {
    std::size_t pos = 0;
    while (pending.size() - pos >= 5) {
        const std::size_t body = (static_cast<std::size_t>(pending[pos + 3]) << 8) | pending[pos + 4];
        if (body > kMaxTlsRecordBody) break;
        if (pending.size() - pos < 5 + body) break;
        pos += 5 + body;
    }
    return pos;
}

bool ktls_supported() {
    static const bool supported = [] {
        auto listener = io::listen_tcp("127.0.0.1", 0);
        if (!listener.ok()) return false;
        const auto local = io::local_endpoint(listener.fd.get());
        if (!local) return false;
        const int client = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (client < 0) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(local->port);
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bool ok = ::connect(client, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0 &&
                  ::setsockopt(client, IPPROTO_TCP, TCP_ULP, "tls", sizeof("tls")) == 0;
        ::close(client);
        return ok;
    }();
    return supported;
}

}  // namespace mtdd::detail
