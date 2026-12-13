#pragma once

// Native TLS front of the WEB proxy (docs/web-proxy.md, stage 4): mtdd ends
// TLS 1.3 itself for the WEB hosts and hands the socket to the gateway as
// plain text through kernel TLS. OpenSSL runs the handshake on memory BIOs
// fed whole records; no session tickets are sent, and the reactor reads no
// byte past the client's Finished, so both record sequences start at zero
// when the traffic keys move into the kernel.
//
// OpenSSL writes the encrypted flight (EncryptedExtensions..Finished) as one
// record per message; FakeTLS can only answer with one record. The front
// decrypts that output with the server handshake key and packs the messages
// into as few records as fit (one for any usual certificate chain), so the
// own WEB host and FakeTLS answer an active check alike.

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <string>
#include <vector>

typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_st SSL;
typedef struct bio_st BIO;

namespace mtdd::detail {

class TlsServerContext {
public:
    // TLS 1.3 only, AES-GCM and ChaCha20 suites (all kTLS ciphers), ALPN
    // h2 (when `h2`, the client's preference) or http/1.1, no tickets.
    // nullptr with `error` set on a bad file.
    static std::shared_ptr<TlsServerContext> load(const std::filesystem::path& cert,
                                                  const std::filesystem::path& key,
                                                  std::string& error, bool h2 = false);
    ~TlsServerContext();
    TlsServerContext(const TlsServerContext&) = delete;
    TlsServerContext& operator=(const TlsServerContext&) = delete;

    SSL_CTX* get() const noexcept { return ctx_; }
    std::filesystem::file_time_type cert_time{};
    std::filesystem::file_time_type key_time{};

private:
    TlsServerContext() = default;
    SSL_CTX* ctx_{nullptr};
};

// Certificate files reloaded when they change (renewal by the ACME client).
class TlsContextHolder {
public:
    TlsContextHolder(std::filesystem::path cert, std::filesystem::path key, bool h2 = false);
    // The current context; reloads first when the files changed. Never null
    // after a successful first load.
    std::shared_ptr<TlsServerContext> current();
    bool loaded();
    std::string last_error();

private:
    std::filesystem::path cert_;
    std::filesystem::path key_;
    bool h2_{false};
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
    // TLS_TX and TLS_RX). False when the kernel refuses; the socket must then
    // be closed.
    bool enable_ktls(int fd, std::string& error);
    // After done: ALPN chose h2.
    bool negotiated_h2() const;

    void keylog(const char* line);

private:
    // Appends OpenSSL's output to `out`, handshake-epoch records repacked.
    bool repack(std::span<const std::uint8_t> records, std::vector<std::uint8_t>& out);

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
