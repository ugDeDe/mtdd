#pragma once

// Native TLS front of the WEB proxy (docs/web-proxy.md, stage 4): mtdd ends
// TLS 1.3 itself for the WEB hosts and hands the socket to the gateway as
// plain text through kernel TLS. OpenSSL runs the handshake on memory BIOs
// fed whole records. With session tickets on (web.tls_session_tickets),
// OpenSSL writes its NewSessionTickets right after the client's Finished,
// under the server application key, and they leave before the key moves into
// the kernel: the kernel's TX record sequence continues after them (each one
// checked to open at its sequence). The reactor reads no byte past the
// client's Finished and no early data is accepted, so RX starts at zero.
//
// OpenSSL writes the encrypted flight (EncryptedExtensions..Finished) as one
// record per message; FakeTLS can only answer with one record. The front
// decrypts that output with the server handshake key and packs the messages
// into as few records as fit (one for any usual certificate chain), so the
// own WEB host and FakeTLS answer an active check alike.

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <string>
#include <vector>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct bio_st BIO;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
typedef struct evp_mac_ctx_st EVP_MAC_CTX;

namespace mtdd::detail {

// A new session ticket key every 6 h, three in the ring (TicketKeys::kRing):
// a ticket opens for 12..18 h after it was sealed and is issued with a
// lifetime of two rotations (12 h), so it never outlives its key.
inline constexpr std::chrono::seconds kTicketKeyRotation{6 * 3600};
// TLS 1.3 tickets after a full handshake: OpenSSL's and nginx's default, one
// per parallel connection of a browser. One more after each resumption
// (TicketKeys::open asks OpenSSL to renew).
inline constexpr std::size_t kTicketsPerHandshake = 2;

// Session ticket encryption keys (STEK) of one TLS front, in memory only:
// the newest seals new tickets (AES-256-CBC, HMAC-SHA256: OpenSSL's ticket
// format), every key of the ring still opens its own. A new key enters
// every `rotation`, checked on each ticket; the oldest leaves the ring and
// is wiped, and periods missed while no handshake came age the ring too.
// Rotations keep a fixed schedule from the first key.
// Shared by every reactor and kept across certificate reloads. `clock`
// (steady_clock::now by default) is for tests.
class TicketKeys {
public:
    static constexpr std::size_t kRing = 3;
    using Clock = std::function<std::chrono::steady_clock::time_point()>;

    explicit TicketKeys(std::chrono::seconds rotation = kTicketKeyRotation, Clock clock = {});
    ~TicketKeys();
    TicketKeys(const TicketKeys&) = delete;
    TicketKeys& operator=(const TicketKeys&) = delete;

    // Ticket lifetime to announce: as long as a ticket's key stays in the ring
    // at the least, (kRing - 1) rotations.
    std::chrono::seconds lifetime() const noexcept {
        return rotation_ * static_cast<std::chrono::seconds::rep>(kRing - 1);
    }

    // The two halves of OpenSSL's ticket key callback. seal: names the newest
    // key in `name` (16 bytes) and keys both contexts with it and `iv`; false
    // on failure. open: 2 with any key of the ring (OpenSSL then issues one
    // fresh ticket after the resumption), 0 for a name not in the ring (a
    // full handshake), -1 on failure.
    bool seal(unsigned char* name, const unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac);
    int open(const unsigned char* name, const unsigned char* iv, EVP_CIPHER_CTX* cipher, EVP_MAC_CTX* mac);

private:
    struct Key {
        std::array<unsigned char, 16> name{};
        std::array<unsigned char, 32> cipher{};
        std::array<unsigned char, 32> mac{};
    };
    bool rotate_locked();
    void refresh_locked();

    const std::chrono::seconds rotation_;
    const Clock clock_;
    std::mutex mutex_;
    std::array<Key, kRing> keys_{};  // newest first
    std::size_t count_{0};
    std::chrono::steady_clock::time_point next_rotation_{};
};

class TlsServerContext {
public:
    // TLS 1.3 only, AES-GCM and ChaCha20 suites (all kTLS ciphers), ALPN
    // h2 (when `h2`, the client's preference) or http/1.1, no 0-RTT.
    // Stateless session tickets sealed with `tickets` when it is set, none
    // without it. nullptr with `error` set on a bad file.
    static std::shared_ptr<TlsServerContext> load(const std::filesystem::path& cert,
                                                  const std::filesystem::path& key,
                                                  std::string& error, bool h2 = false,
                                                  std::shared_ptr<TicketKeys> tickets = nullptr);
    ~TlsServerContext();
    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;

    SSL_CTX* get() const noexcept { return ctx_; }
    std::filesystem::file_time_type cert_time{};
    std::filesystem::file_time_type key_time{};

private:
    TlsServerContext() = default;
    SSL_CTX* ctx_{nullptr};
    std::shared_ptr<TicketKeys> tickets_;  // outlives ctx_, which points at it
};

// Certificate files reloaded when they change (renewal by the ACME client),
// looked at once per `check_interval`. With `tickets`, one ring of ticket
// keys serves every context it loads, so a reload keeps the tickets valid.
class TlsContextHolder {
public:
    TlsContextHolder(std::filesystem::path cert, std::filesystem::path key, bool h2 = false,
                     bool tickets = false, std::chrono::seconds check_interval = std::chrono::seconds(30));
    // The current context; reloads first when the files changed. Never null
    // after a successful first load.
    std::shared_ptr<TlsServerContext> current();
    bool loaded();
    std::string last_error();
    // The ticket key ring; null with tickets off.
    const std::shared_ptr<TicketKeys>& ticket_keys() const noexcept { return tickets_; }

private:
    std::filesystem::path cert_;
    std::filesystem::path key_;
    bool h2_{false};
    std::shared_ptr<TicketKeys> tickets_;
    std::int64_t check_interval_ns_{0};
    mutable std::shared_mutex mutex_;
    std::shared_ptr<TlsServerContext> context_;
    std::string error_;
    std::atomic<std::int64_t> next_check_ns_{0};
    std::mutex reload_mutex_;
};

class TlsFront {
public:
    enum class Status { more, done, failed };

    explicit TlsFront(std::shared_ptr<TlsServerContext> context);
    ~TlsFront();
    TlsFront(const TlsFront&) = delete;
    TlsFront& operator=(const TlsFront&) = delete;

    // Feeds whole TLS records; handshake output for the client is appended
    // to `out`, the encrypted handshake messages packed into as few records
    // as fit. `done` once the client's Finished verified.
    Status feed(std::span<const std::uint8_t> records, std::vector<std::uint8_t>& out);
    // After done: moves the traffic keys into the kernel (TCP_ULP "tls",
    // TLS_TX from tx_sequence(), TLS_RX from zero). False when the kernel
    // refuses; the socket must then be closed.
    bool enable_ktls(int fd, std::string& error);
    // After done: ALPN chose h2.
    bool negotiated_h2() const;
    // Records written under the server application key so far (the session
    // tickets): the sequence of the kernel's first TX record.
    std::uint64_t tx_sequence() const noexcept { return application_seq_; }

    void keylog(const char* line);

private:
    // Appends OpenSSL's output to `out`, handshake-epoch records repacked.
    bool repack(std::span<const std::uint8_t> records, std::vector<std::uint8_t>& out);
    // Output past the handshake epoch: each record must open under the server
    // application key at the next sequence, which it then takes.
    bool track_application_records(std::span<const std::uint8_t> records);

    std::shared_ptr<TlsServerContext> context_;
    SSL* ssl_{nullptr};
    BIO* in_{nullptr};
    BIO* out_{nullptr};
    std::vector<std::uint8_t> client_secret_;
    std::vector<std::uint8_t> server_secret_;
    // Server handshake traffic secret and the two record sequences of that
    // epoch: OpenSSL's (records it wrote) and the wire's (records sent).
    // After the batch with the encrypted flight (or without a usable key)
    // OpenSSL's records go out as written.
    std::vector<std::uint8_t> server_handshake_secret_;
    std::uint64_t written_seq_{0};
    std::uint64_t wire_seq_{0};
    bool passthrough_{false};
    std::uint64_t application_seq_{0};
};

// RFC maximum TLS record ciphertext length (2^14 + 2048).
inline constexpr std::size_t kMaxTlsRecordBody = 18432;

// Bytes to read next so that the buffer ends exactly at a record boundary:
// the rest of a 5-byte header, then the rest of the body. Returns 0 when a
// record header claims a body larger than kMaxTlsRecordBody.
std::size_t tls_record_want(std::span<const std::uint8_t> pending);
// Length of the complete records at the front of `pending`.
std::size_t tls_complete_records(std::span<const std::uint8_t> pending);

// True when this kernel attaches the "tls" ULP to a TCP socket (the module
// is loaded). Probed once on a loopback connection.
bool ktls_supported();

}  // namespace mtdd::detail
