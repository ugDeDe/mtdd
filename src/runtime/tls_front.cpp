// Native TLS front of the WEB proxy: TLS 1.3 handshake in OpenSSL on memory
// BIOs, traffic keys into kernel TLS (see tls_front.hpp).

#include "tls_front.hpp"

#include "mtdd/io.hpp"

#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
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

}  // namespace

bool TlsFront::negotiated_h2() const {
    const unsigned char* selected = nullptr;
    unsigned int length = 0;
    SSL_get0_alpn_selected(ssl_, &selected, &length);
    return length == 2 && std::memcmp(selected, "h2", 2) == 0;
}

std::shared_ptr<TlsServerContext> TlsServerContext::load(const std::filesystem::path& cert,
                                                         const std::filesystem::path& key,
                                                         std::string& error, bool h2) {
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
    SSL_CTX_set_num_tickets(ctx, 0);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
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

TlsContextHolder::TlsContextHolder(std::filesystem::path cert, std::filesystem::path key, bool h2)
    : cert_(std::move(cert)), key_(std::move(key)), h2_(h2) {
    context_ = TlsServerContext::load(cert_, key_, error_, h2_);
    checked_ = std::chrono::steady_clock::now();
}

std::shared_ptr<TlsServerContext> TlsContextHolder::current() {
    const std::lock_guard lock{mutex_};
    const auto now = std::chrono::steady_clock::now();
    if (now - checked_ >= std::chrono::seconds(30)) {
        checked_ = now;
        std::error_code code;
        const auto cert_time = std::filesystem::last_write_time(cert_, code);
        const auto key_time = std::filesystem::last_write_time(key_, code);
        if (!context_ || cert_time != context_->cert_time || key_time != context_->key_time) {
            std::string error;
            if (auto fresh = TlsServerContext::load(cert_, key_, error, h2_)) {
                context_ = std::move(fresh);
                error_.clear();
            } else {
                error_ = error;  // keep serving the last good certificate
            }
        }
    }
    return context_;
}

bool TlsContextHolder::loaded() {
    const std::lock_guard lock{mutex_};
    return context_ != nullptr;
}

std::string TlsContextHolder::last_error() {
    const std::lock_guard lock{mutex_};
    return error_;
}

TlsFront::TlsFront(std::shared_ptr<TlsServerContext> context) : context_(std::move(context)) {
    ssl_ = SSL_new(context_->get());
    in_ = BIO_new(BIO_s_mem());
    out_ = BIO_new(BIO_s_mem());
    if (ssl_ == nullptr || in_ == nullptr || out_ == nullptr) {
        if (in_) BIO_free(in_);
        if (out_) BIO_free(out_);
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
        out.insert(out.end(), data, data + pending);
        (void)BIO_reset(wbio);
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
    const auto apply = [&](int direction, const std::vector<std::uint8_t>& secret) {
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
            ok = set_keys(fd, direction, info, error);
        } else if (suite == 0x1302) {
            tls12_crypto_info_aes_gcm_256 info{};
            info.info.version = TLS_1_3_VERSION;
            info.info.cipher_type = TLS_CIPHER_AES_GCM_256;
            std::memcpy(info.salt, iv.data(), 4);
            std::memcpy(info.iv, iv.data() + 4, 8);
            std::memcpy(info.key, key.data(), 32);
            ok = set_keys(fd, direction, info, error);
        } else {
            ChaChaInfo info{};
            info.info.version = TLS_1_3_VERSION;
            info.info.cipher_type = TLS_CIPHER_CHACHA20_POLY1305;
            std::memcpy(info.iv, iv.data(), 12);
            std::memcpy(info.key, key.data(), 32);
            ok = set_keys(fd, direction, info, error);
        }
        OPENSSL_cleanse(key.data(), key.size());
        OPENSSL_cleanse(iv.data(), iv.size());
        return ok;
    };
    return apply(TLS_TX, server_secret_) && apply(TLS_RX, client_secret_);
}

std::size_t tls_record_want(std::span<const std::uint8_t> pending) {
    std::size_t pos = 0;
    while (true) {
        const std::size_t left = pending.size() - pos;
        if (left < 5) return 5 - left;
        const std::size_t body = (static_cast<std::size_t>(pending[pos + 3]) << 8) | pending[pos + 4];
        if (left < 5 + body) return 5 + body - left;
        pos += 5 + body;
        if (pos == pending.size()) return 5;
    }
}

std::size_t tls_complete_records(std::span<const std::uint8_t> pending) {
    std::size_t pos = 0;
    while (pending.size() - pos >= 5) {
        const std::size_t body = (static_cast<std::size_t>(pending[pos + 3]) << 8) | pending[pos + 4];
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
