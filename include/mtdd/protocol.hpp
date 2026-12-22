// mtdd protocol core: OpenSSL-backed crypto helpers, FakeTLS/obfuscation,
// MTProto transport framing, and the Telegram Middle-End (ME) RPC session.
//
// The module is self-contained: no sockets, threads, event loops, JSON, or control
// plane dependencies. It is driven by byte buffers:
//
//   client socket --> FakeTlsConnection --> TransportDecoder --> MiddleEndSession --> ME socket
//   ME socket     --> MiddleEndSession   --> TransportEncoder --> FakeTlsConnection --> client
//
// All wire parsers are incremental and fail closed with Status::ProtocolError.
// Configuration/library misuse throws std::invalid_argument. Key material is
// wiped with OPENSSL_cleanse in the owning object's destructor.
//

#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

struct evp_cipher_ctx_st;

namespace mtdd::protocol {

// Default-initializing allocator for hot-path byte buffers whose elements are
// immediately overwritten by cipher output or socket reads, avoiding redundant
// zero-fill memset on resize().
template <typename T>
struct DefaultInitAllocator : std::allocator<T> {
  DefaultInitAllocator() noexcept = default;
  DefaultInitAllocator(const DefaultInitAllocator&) noexcept = default;
  template <typename U>
  DefaultInitAllocator(const DefaultInitAllocator<U>&) noexcept {}

  template <typename U>
  struct rebind {
    using other = DefaultInitAllocator<U>;
  };

  template <typename U>
  void construct(U* ptr) noexcept(std::is_nothrow_default_constructible_v<U>) {
    ::new (static_cast<void*>(ptr)) U;
  }

  template <typename U, typename... Args>
  void construct(U* ptr, Args&&... args) {
    ::new (static_cast<void*>(ptr)) U(std::forward<Args>(args)...);
  }
};

using Bytes = std::vector<std::uint8_t>;
using UninitBytes = std::vector<std::uint8_t, DefaultInitAllocator<std::uint8_t>>;
using RandomFn = std::function<void(std::span<std::uint8_t>)>;
using ClockFn = std::function<std::int64_t()>;

// CSPRNG-backed random source (OpenSSL RAND_bytes) for production callers.
// Tests inject deterministic sources instead.
RandomFn system_random();
// Same CSPRNG, served from a private 16 KiB block refilled with one RAND_bytes
// call. OpenSSL's RAND_bytes checks getpid() for fork safety on every call
// (a real system call under musl); per-message padding asked for 1-15 bytes at
// a time and each handshake for ~3 KiB. Requests above 4 KiB bypass the block.
// Not thread-safe: give each reactor its own instance.
RandomFn buffered_random();

inline constexpr std::size_t kObfuscationHandshakeSize = 64;
inline constexpr std::size_t kFakeTlsMaxClientHello = 4096;
inline constexpr std::size_t kFakeTlsMaxRecordBody = 16384 + 256;
// Largest server->client ApplicationData body mtdd writes: a full TLS 1.3 AEAD
// record (2^14 plaintext + inner content type + 16-byte tag). A bare 16384 is a
// length no real TLS 1.2/1.3 AEAD server ever emits. Clients accept bodies up
// to the 16-bit length field (tdlib, tdesktop) or 64 KiB (Android).
inline constexpr std::size_t kFakeTlsServerRecordBody = 16384 + 1 + 16;
// Secure (padded intermediate) s2c padding is 0..kSecureMaxPadding random
// bytes. Telegram DCs send 0..15 on encrypted frames, so every client accepts
// it; 0..3 would leave small solo records with (len - 28) % 16 in {12..15}.
inline constexpr std::size_t kSecureMaxPadding = 15;
// Payloads shorter than the smallest MTProto message (auth_key_id + msg_key or
// msg_id + length + body: 24 bytes) are transport codes such as -404. Clients
// tell them apart by total packet size (tdlib: < 16 bytes, tdesktop: < 12), so
// they keep the historical 0..3 padding: more would turn a code into a broken
// "encrypted message".
inline constexpr std::size_t kMinMtprotoMessage = 24;
inline constexpr std::size_t kTransportCodeMaxPadding = 3;
// An encrypted message is auth_key_id + msg_key + 16·k bytes, and clients
// (tgnet, tdlib, tdesktop, mtproto-engine) drop (len - 24) % 16 trailing bytes
// before decrypting. A Middle-End answer may already carry the DC's own 0..15
// bytes of transport padding: ours only tops that up, so the total stays below
// 16. More would leave a whole stray block inside the ciphertext and fail
// msg_key on the client.
inline constexpr std::size_t secure_padding_limit(std::size_t payload_size,
                                                  std::size_t configured) noexcept {
  std::size_t limit = configured < kSecureMaxPadding ? configured : kSecureMaxPadding;
  if (payload_size < kMinMtprotoMessage) {
    return limit > kTransportCodeMaxPadding ? kTransportCodeMaxPadding : limit;
  }
  const std::size_t room = kSecureMaxPadding - (payload_size - kMinMtprotoMessage) % 16;
  return limit < room ? limit : room;
}
inline constexpr std::size_t kAdTagSize = 16;
inline constexpr std::size_t kMiddleEndDefaultMaxFrame = 1u << 24;
// X25519MLKEM768 key_share sizes: ML-KEM-768 public key 1184 + X25519 32 for
// the client offer, ML-KEM-768 ciphertext 1088 + X25519 32 for the server share.
inline constexpr std::size_t kPqClientKeyShare = 1216;
inline constexpr std::size_t kPqServerKeyShare = 1120;

// Result of an incremental operation. NeedMoreData never consumes an error.
enum class Status { Ok, NeedMoreData, Closed, ProtocolError };

enum class ProtoTag : std::uint32_t {
  Abridged = 0xefefefefu,
  Intermediate = 0xeeeeeeeeu,
  Secure = 0xdddddddd,  // padded intermediate (used by FakeTLS)
};

std::optional<ProtoTag> proto_tag_from_u32(std::uint32_t value);
std::string_view to_string(ProtoTag tag);

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

// IPv4 addresses are stored as the four wire-order octets in the first four
// bytes; IPv6 uses all 16 bytes. Ports are host byte order.
struct Endpoint {
  std::array<std::uint8_t, 16> address{};
  std::uint16_t port{0};
  bool ipv6{false};

  static Endpoint v4(std::array<std::uint8_t, 4> address, std::uint16_t port);
  static Endpoint v6(std::array<std::uint8_t, 16> address, std::uint16_t port);

  bool is_v6() const { return ipv6; }
  // 20-byte ME form: 16-byte IPv4-mapped/IPv6 address + little-endian u32 port.
  std::array<std::uint8_t, 20> wire20() const;

  friend bool operator==(const Endpoint&, const Endpoint&) = default;
};

// ---------------------------------------------------------------------------
// Crypto helpers (OpenSSL EVP / EVP_MAC). Stable small surface for KAT tests.
// ---------------------------------------------------------------------------

namespace crypto {

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data);
std::array<std::uint8_t, 20> sha1(std::span<const std::uint8_t> data);
std::array<std::uint8_t, 16> md5(std::span<const std::uint8_t> data);
std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key,
                                        std::span<const std::uint8_t> data);
// HMAC-SHA256 over prefix || data without concatenating them.
std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key,
                                        std::span<const std::uint8_t> prefix,
                                        std::span<const std::uint8_t> data);
std::uint32_t crc32(std::span<const std::uint8_t> data);
std::uint32_t crc32_update(std::uint32_t prev, std::span<const std::uint8_t> data);

// HMAC-SHA256 with a fixed 16-byte key whose inner/outer pad blocks are
// pre-XORed once and stored inline. mac() hashes through a thread-local digest
// context with zero heap allocations. Byte-identical to hmac_sha256().
class HmacSha256Key {
 public:
  explicit HmacSha256Key(std::span<const std::uint8_t, 16> key);
  ~HmacSha256Key();
  HmacSha256Key(HmacSha256Key&&) noexcept;
  HmacSha256Key& operator=(HmacSha256Key&&) noexcept;
  HmacSha256Key(const HmacSha256Key&) = delete;
  HmacSha256Key& operator=(const HmacSha256Key&) = delete;

  std::array<std::uint8_t, 32> mac(std::span<const std::uint8_t> data) const;
  // HMAC-SHA256 over a || b || c without concatenating them.
  std::array<std::uint8_t, 32> mac(std::span<const std::uint8_t> a,
                                   std::span<const std::uint8_t> b,
                                   std::span<const std::uint8_t> c = {}) const;
  std::span<const std::uint8_t, 16> key() const noexcept { return key_; }

 private:
  friend struct HmacSha256Lanes;
  std::array<std::uint32_t, 8> ipad_state_{};
  std::array<std::uint32_t, 8> opad_state_{};
  std::array<std::uint8_t, 16> key_{};
  bool valid_{false};
};

// Index of the first of `keys` (nullptr is skipped) whose HMAC-SHA256 over
// a || b || c starts with `expected`, and that whole MAC in `mac`; keys.size()
// if there is none. The likely key should come first: it is tried alone, the
// others several at once in vector lanes. `lanes` is for tests: 1, 4 or 8 keys
// at once, 0 for what suits this CPU.
std::size_t find_hmac_key(std::span<const HmacSha256Key* const> keys,
                          std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
                          std::span<const std::uint8_t> c,
                          std::span<const std::uint8_t, 28> expected,
                          std::array<std::uint8_t, 32>& mac, std::size_t lanes = 0);

// Castagnoli CRC-32C (reflected polynomial 0x82F63B78), as negotiated by the ME
// RPC_HANDSHAKE flag USE_CRC32C. Uses SSE4.2 crc32 instructions when the CPU
// supports them (runtime CPUID check) and a slicing-by-8 fallback otherwise; the
// binary stays portable x86-64 because only this function is compiled for
// sse4.2, not the translation unit.
std::uint32_t crc32c(std::span<const std::uint8_t> data);
std::uint32_t crc32c_update(std::uint32_t prev, std::span<const std::uint8_t> data);
// Portable slicing-by-8 CRC-32C. Exposed so tests can cross-check the selected
// (possibly hardware) path against it on the same machine; production code
// should call crc32c().
std::uint32_t crc32c_portable(std::span<const std::uint8_t> data);
bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b);
// RFC 7748 X25519 public key of `private_key` (clamps the scalar per RFC 7748).
// Uses constant-time fixed-base Curve25519 scalar multiplication with zero heap
// allocations; hot paths may still use pre-generated keys.
std::array<std::uint8_t, 32> x25519_public_key(std::span<const std::uint8_t, 32> private_key);
// Computes multiple RFC 7748 X25519 public keys sharing a single modular
// inversion via Montgomery's trick (identical output to calling
// x25519_public_key() per key, constant-time, handles zero denominators).
void x25519_public_key_batch(std::span<const std::array<std::uint8_t, 32>> private_keys,
                             std::span<std::array<std::uint8_t, 32>> public_keys);
void secure_zero(std::span<std::uint8_t> data);
void secure_zero(void* data, std::size_t size);

// AES-256-CTR with a continuous big-endian counter. Move-only.
class AesCtr {
 public:
  AesCtr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv);
  ~AesCtr();
  AesCtr(AesCtr&&) noexcept;
  AesCtr& operator=(AesCtr&&) noexcept;
  AesCtr(const AesCtr&) = delete;
  AesCtr& operator=(const AesCtr&) = delete;

  void apply(std::span<std::uint8_t> data);  // XOR in place, advancing the stream
  // Out-of-place variant: out = in XOR keystream. Sizes must match and the
  // spans must not partially overlap (decrypting a received TLS record body
  // straight into the plaintext buffer, without copying it first).
  void apply(std::span<const std::uint8_t> in, std::span<std::uint8_t> out);
  void skip(std::size_t bytes);
  void release_idle() noexcept;
  void wipe();

 private:
  std::uint8_t* ensure_round_keys();

  // Points to expanded AES-NI RoundKeys when use_aesni_, else EVP_CIPHER_CTX*.
  // Kept out-of-line so idle connections can release the 240-byte schedule
  // while retaining only the 32-byte key and stream state (80 B total).
  void* state_{nullptr};
  std::array<std::uint8_t, 32> key_{};
  std::array<std::uint8_t, 16> counter_{};
  std::array<std::uint8_t, 16> keystream_{};
  std::uint8_t ks_used_{16};
  bool use_aesni_{false};
  bool active_{false};
};

// AES-256-CBC without padding. The IV is carried across calls, so a single
// object models one continuous CBC stream (as used by ME RPC framing).
class AesCbc {
 public:
  AesCbc(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv);
  ~AesCbc();
  AesCbc(AesCbc&&) noexcept;
  AesCbc& operator=(AesCbc&&) noexcept;
  AesCbc(const AesCbc&) = delete;
  AesCbc& operator=(const AesCbc&) = delete;

  void encrypt(std::span<std::uint8_t> data);  // data.size() % 16 == 0
  // Encrypts src into dst (both 16-byte aligned, src.size() == dst.size()).
  void encrypt(std::span<const std::uint8_t> src, std::span<std::uint8_t> dst);
  void decrypt(std::span<std::uint8_t> data);
  // Decrypts src into dst (both 16-byte aligned, src.size() == dst.size()).
  // Separate buffers let callers append plaintext straight into the tail of a
  // reassembly vector instead of decrypting a temporary copy.
  void decrypt(std::span<const std::uint8_t> src, std::span<std::uint8_t> dst);
  void wipe();

  // One stream's part of an encrypt_many() call.
  struct Job {
    AesCbc* cipher{nullptr};
    std::span<std::uint8_t> data;  // encrypted in place; size() % 16 == 0
    bool done{false};              // set by encrypt_many(); false: not encrypted
  };
  // Encrypts for several streams at once; the bytes are those of encrypt() on
  // each. A block of a CBC stream has to wait for the one before it, so one
  // stream leaves most of the AES throughput of a core unused, while blocks of
  // different streams run side by side. Jobs start in the order given: with
  // the longest first the least is left to run alone. A cipher may appear only
  // once.
  static void encrypt_many(std::span<Job> jobs) noexcept;

 private:
  void ensure(int requested);

  ::evp_cipher_ctx_st* ctx_{nullptr};
  alignas(16) std::array<std::uint8_t, 240> round_keys_{};
  std::array<std::uint8_t, 32> key_{};
  std::array<std::uint8_t, 16> iv_{};
  int mode_{0};  // -1 = moved-from/wiped, 0 = uninitialised, 1 = encrypt, 2 = decrypt
  bool use_hw_{false};
};

}  // namespace crypto

// ---------------------------------------------------------------------------
// Middle-End key derivation
// ---------------------------------------------------------------------------

struct MiddleProxyKdfInput {
  std::array<std::uint8_t, 16> nonce_server{};
  std::array<std::uint8_t, 16> nonce_client{};
  std::uint32_t client_timestamp{0};
  Endpoint server;  // ME/DC endpoint (server_ip / server_port)
  Endpoint local;   // source address/port Telegram observes (client_ip / client_port)
  std::span<const std::uint8_t> secret;  // global ME secret, 1..392 bytes
};

struct MiddleProxyKeys {
  std::array<std::uint8_t, 32> write_key{};
  std::array<std::uint8_t, 16> write_iv{};
  std::array<std::uint8_t, 32> read_key{};
  std::array<std::uint8_t, 16> read_iv{};

  MiddleProxyKeys() = default;
  MiddleProxyKeys(MiddleProxyKeys&&) = default;
  MiddleProxyKeys& operator=(MiddleProxyKeys&&) = default;
  MiddleProxyKeys(const MiddleProxyKeys&) = delete;
  MiddleProxyKeys& operator=(const MiddleProxyKeys&) = delete;
  ~MiddleProxyKeys() { wipe(); }

  void wipe();
};

// Throws std::invalid_argument for an empty/oversized secret, endpoint family
// mismatch, or a zero port.
MiddleProxyKeys derive_middle_proxy_keys(const MiddleProxyKdfInput& input);

// ---------------------------------------------------------------------------
// FakeTLS ClientHello / ServerHello
// ---------------------------------------------------------------------------

// RFC 8879 CertificateCompressionAlgorithm identifiers.
enum class CertCompression : std::uint8_t { none = 0, zlib = 1, brotli = 2 };

struct ClientHelloInfo {
  std::array<std::uint8_t, 32> digest{};  // masked field from the wire
  // HMAC before timestamp XOR masking; use this for replay-cache insertion.
  std::array<std::uint8_t, 32> canonical_hmac{};
  std::array<std::uint8_t, 32> session_id{};
  std::array<std::uint8_t, 16> secret{};
  std::uint16_t cipher{0x1301};
  std::uint32_t timestamp{0};
  std::string server_name;  // first host_name SNI entry, empty when absent
  bool offers_pq{false};
  CertCompression cert_compression{CertCompression::none};
  // A 32-byte X25519 key share is offered (Telegram and browsers send one
  // next to the X25519MLKEM768 share).
  bool offers_x25519{false};
  // TLS 1.3 suites offered, bit i = suite 0x1301 + i (0x1301..0x1305).
  std::uint8_t tls13_suites{0};

  ClientHelloInfo() = default;
  ClientHelloInfo(ClientHelloInfo&&) = default;
  ClientHelloInfo& operator=(ClientHelloInfo&&) = default;
  ClientHelloInfo(const ClientHelloInfo&) = delete;
  ClientHelloInfo& operator=(const ClientHelloInfo&) = delete;
  ~ClientHelloInfo() { wipe(); }

  void wipe();
};

enum class HelloStatus { Ok, NeedMoreData, NotTls, Invalid, Unauthenticated, ClockSkew };

// Extracts the SNI host_name from a raw TLS ClientHello record without any
// FakeTLS authentication. Used by the masking relay to front the real server
// of the probed name. Returns nullopt for unparseable input or absent SNI;
// the returned name is lowercased.
[[nodiscard]] std::optional<std::string> client_hello_sni(
    std::span<const std::uint8_t> record);

// Validates exactly one TLS record containing one ClientHello. `secret` must be
// the 16-byte FakeTLS user secret. The timestamp is masked into digest[28..32].
// A ClientHello that offers no TLS 1.3 cipher (1301/1302/1303) is Invalid: the
// ServerHello never invents a cipher the client did not offer.
// The structure is validated before any HMAC: a malformed hello is Invalid
// whatever its secret. ClockSkew: the HMAC matched but the timestamp is
// outside +-skew_seconds (skew_seconds == 0 accepts any timestamp); `out` then
// holds only `timestamp` (the client's clock), every other field stays wiped.
// Any other non-Ok status leaves `out` wiped.
HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  std::span<const std::uint8_t, 16> secret,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out);

// Same contract, tried against every key with the canonical HMAC input built
// once. On Ok and ClockSkew, @p matched is the index of the first
// authenticating key; any other status leaves it unspecified. Unauthenticated
// means no key matched.
HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  std::span<const crypto::HmacSha256Key* const> keys,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out, std::size_t& matched);

// Same, with the candidate keys chosen once the hello is parsed: the selector
// gets the first host_name SNI exactly as sent (empty when absent) and returns
// the keys to try in order; the span must stay valid until the call returns.
// It is called at most once, and never for a malformed hello. @p matched is an
// index into the returned span.
using HelloKeySelector = std::function<std::span<const crypto::HmacSha256Key* const>(
    std::string_view server_name)>;
HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  const HelloKeySelector& select_keys,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out, std::size_t& matched);

// ---------------------------------------------------------------------------
// JA4 TLS client fingerprint (FoxIO JA4, TCP variant "t"), for diagnostics
// only. Never computed by validate_client_hello(): the runtime calls
// client_hello_ja4() lazily, only for hellos it records.
// ---------------------------------------------------------------------------

// The ClientHello fields JA4 needs, as sent (wire order, GREASE included).
struct ClientHelloFields {
  std::uint16_t legacy_version{0};                   // ClientHello.legacy_version
  std::vector<std::uint16_t> supported_versions;     // extension 0x002b
  std::vector<std::uint16_t> ciphers;
  std::vector<std::uint16_t> extensions;             // extension types
  std::vector<std::uint16_t> signature_algorithms;   // extension 0x000d
  bool has_alpn{false};                              // extension 0x0010 present
  std::string alpn_first;                            // first protocol, raw bytes
};

// Parses exactly one TLS handshake record holding one ClientHello (the
// reassembly for a split hello). nullopt for anything truncated or malformed;
// never throws on hostile input.
[[nodiscard]] std::optional<ClientHelloFields> parse_client_hello_fields(
    std::span<const std::uint8_t> record);

// JA4 string, always 36 characters: "t13d1516h2_8daaf6152771_e5627efa2ab1".
// GREASE (0x?a?a) is ignored in every list; empty lists hash to 000000000000.
[[nodiscard]] std::string ja4(const ClientHelloFields& hello);

// parse_client_hello_fields() + ja4(); nullopt for an unparseable record.
[[nodiscard]] std::optional<std::string> client_hello_ja4(std::span<const std::uint8_t> record);

// A ClientHello handshake message may arrive split over several consecutive
// TLS handshake records (DPI-circumvention tools such as ByeDPI --tlsrec or
// zapret); the first may carry a single body byte. The client's HMAC covers
// the original single record, so a split hello is authenticated as its
// reassembly: [0x16, version of the first record, u16 total body length] +
// the concatenated bodies.
inline constexpr std::size_t kFakeTlsMaxHelloRecords = 16;

struct ClientHelloScan {
  // NeedMoreData: a valid prefix of a ClientHello; NotTls: the first record
  // header is not a TLS handshake record; Invalid: anything else that cannot
  // become a ClientHello within the limits; Ok: the scanned bytes form one
  // complete ClientHello (1..kFakeTlsMaxHelloRecords records, total body
  // 100..kFakeTlsMaxClientHello bytes, nothing after it).
  HelloStatus status{HelloStatus::NeedMoreData};
  // NeedMoreData only: bytes that may still be read without passing the end
  // of the ClientHello (the rest of the current record header or body), >= 1.
  std::size_t want{0};
  // Complete record headers seen.
  std::size_t records{0};
  // Ok only: complete ClientHello length including all record headers.
  std::size_t wire_size{0};
};

// Stream variant: allow subsequent records after the complete ClientHello.
// Excess bytes inside the final handshake record are still invalid.
[[nodiscard]] ClientHelloScan scan_client_hello_prefix(std::span<const std::uint8_t> wire);

// Classifies a received prefix as early as its bytes allow. The first record
// is classified only from its complete 5-byte header, as before. Pure: the
// result depends only on `wire`. Requires the entire input to be one hello.
[[nodiscard]] ClientHelloScan scan_client_hello(std::span<const std::uint8_t> wire);

// The single canonical record for a scan_client_hello() Ok input (identical to
// the input when it is one record). For any other input, the reassembly of the
// leading well-formed handshake records (possibly empty), for SNI inspection
// only; it is never a substitute for scan_client_hello().
[[nodiscard]] Bytes reassemble_client_hello(std::span<const std::uint8_t> wire);

// ---------------------------------------------------------------------------
// PROXY protocol (HAProxy v1 text / v2 binary) in front of the client stream
// ---------------------------------------------------------------------------

// v1 is at most 107 bytes including CRLF (spec). v2 headers longer than
// kProxyHeaderV2Max (16-byte prefix + addresses + TLVs) are refused.
inline constexpr std::size_t kProxyHeaderV1Max = 107;
inline constexpr std::size_t kProxyHeaderV2Max = 2048;

struct ProxyHeaderScan {
  enum class Status { NeedMoreData, Ok, Invalid };
  Status status{Status::NeedMoreData};
  // NeedMoreData: bytes that may be read next (>= 1). For v2 this never passes
  // the end of the header. A v1 header's end is only known at its CRLF, so the
  // read may pass it, but never past kProxyHeaderV1Max bytes in total.
  std::size_t want{0};
  // Ok: header length; the bytes after it belong to the proxied stream.
  std::size_t length{0};
  // Ok: the original client address. nullopt for v2 LOCAL, v1 UNKNOWN and v2
  // address families other than TCP over IPv4/IPv6: use the socket peer.
  std::optional<Endpoint> source;
};

// Pure function of the received prefix, like scan_client_hello(). Rejects as
// early as the bytes allow: a wrong signature, a malformed v1 line, a v2
// version other than 2 or a command other than LOCAL/PROXY, an oversized
// header, a TCP source address with port 0.
[[nodiscard]] ProxyHeaderScan scan_proxy_header(std::span<const std::uint8_t> wire);

// PROXY protocol v2 header (command PROXY, TCP) naming `source` as the client
// and `destination` as the address it connected to. A mixed IPv4/IPv6 pair is
// sent as IPv6 with the IPv4 address mapped.
[[nodiscard]] std::vector<std::uint8_t> encode_proxy_v2(const Endpoint& source,
                                                       const Endpoint& destination);

// ---------------------------------------------------------------------------
// SOCKS5 CONNECT client (RFC 1928; RFC 1929 username/password) for outbound
// upstreams. A byte state machine: the caller owns the socket, sends what
// start()/feed() produce and reads exactly want() bytes at a time, so no byte
// of the tunnelled stream is ever consumed by the handshake.
// ---------------------------------------------------------------------------

class Socks5Client {
 public:
  enum class Status { NeedMore, Done, Failed };

  // Empty username and password: no authentication (method 0); otherwise
  // only username/password (method 2) is offered. Each is at most 255 bytes.
  Socks5Client(Endpoint target, std::string username = {}, std::string password = {});
  ~Socks5Client();
  Socks5Client(Socks5Client&&) noexcept;
  Socks5Client& operator=(Socks5Client&&) noexcept;
  Socks5Client(const Socks5Client&) = delete;
  Socks5Client& operator=(const Socks5Client&) = delete;

  // The greeting; call once, right after the TCP connect completed.
  [[nodiscard]] Bytes start();
  [[nodiscard]] bool started() const noexcept { return started_; }
  // Bytes the next feed() may consume (>= 1 while NeedMore, else 0).
  [[nodiscard]] std::size_t want() const noexcept;
  // Consumes at most want() bytes; anything to send next is appended to `out`.
  Status feed(std::span<const std::uint8_t> in, Bytes& out);
  [[nodiscard]] Status status() const noexcept { return status_; }
  // Done: the address and port the proxy connected from (BND.ADDR/BND.PORT);
  // nullopt when the proxy answered with a domain name.
  [[nodiscard]] const std::optional<Endpoint>& bound() const noexcept { return bound_; }
  [[nodiscard]] std::string_view error() const noexcept { return error_; }

 private:
  enum class Stage { Method, Auth, Head, Address, Finished };
  void wipe_credentials() noexcept;
  Status fail(std::string message);
  void advance(Bytes& out);

  Endpoint target_;
  std::string username_;
  std::string password_;
  bool use_auth_{false};
  Stage stage_{Stage::Method};
  Status status_{Status::NeedMore};
  bool started_{false};
  std::size_t need_{2};
  Bytes have_;
  std::uint8_t address_type_{0};
  std::optional<Endpoint> bound_;
  std::string error_;
};

// The ApplicationData record after ServerHello + CCS stands in for the real
// server's encrypted EncryptedExtensions..Finished flight. Every client accepts
// exactly one such record (tdlib TlsInit::wait_hello_response, tdesktop
// TlsSocket::checkHelloParts34, Android ConnectionSocket, iOS MTTcpConnection),
// and iOS rejects a body above 10 KiB, so the body is at most 10240 bytes.
// Without a measurement of the real server, the body length is drawn from the
// reference MTProxy fallback range.
inline constexpr std::size_t kServerFlightMin = 256;
inline constexpr std::size_t kServerFlightMax = 10 * 1024;
inline constexpr std::size_t kServerFlightFallbackMin = 2500;
inline constexpr std::size_t kServerFlightFallbackMax = 3619;

struct ServerHelloOptions {
  // Inclusive range of the ApplicationData body length, drawn uniformly per
  // hello (min == max: exactly that length). 0/0 means unmeasured: the
  // fallback range. Clamped into [kServerFlightMin, kServerFlightMax].
  std::size_t app_data_min{0};
  std::size_t app_data_max{0};
  // A pre-generated single-use X25519 public key. When absent, a private key is
  // drawn from the random source and its public key derived in place.
  // WARNING: never reuse the same x25519_public across handshakes; repeating a
  // ServerHello key share across connections is trivially fingerprintable.
  std::optional<std::array<std::uint8_t, 32>> x25519_public;
  // What the real server of the domain answers in its own ServerHello (the
  // masking probe measures it); the defaults are the unmeasured answer.
  // The suite it picks from the Chrome/Telegram order 1301:1302:1303; used
  // only when this client offered it. 0: echo the client's first suite.
  std::uint16_t cipher{0};
  // key_share(51) before supported_versions(43), as BoringSSL/Cloudflare
  // order them; false: 43 then 51, as OpenSSL and Go do.
  bool key_share_first{false};
  // The server answers X25519 even when X25519MLKEM768 is offered too (it
  // does not support or does not prefer it). Applies only when the client
  // also offered an X25519 share; a PQ-only client still gets the PQ shape.
  bool decline_pq{false};
};

// Builds ServerHello + CCS + fake encrypted flight. Uses the classical
// x25519 template, or the X25519MLKEM768 shape when info.offers_pq is set
// (and the options do not decline it). The X25519 share (the whole classical
// share, the last 32 bytes of the PQ one) is always a real X25519 public key;
// the ML-KEM ciphertext part is random.
//
// The Telegram clients never parse the ServerHello body: tdlib
// TlsInit::wait_hello_response (and tdesktop's TlsSocket checkHelloParts12/
// checkHelloParts34/checkHelloDigest alike) check only the record prefixes
// 16 03 03 <len>, then 14 03 03 00 01 01 17 03 03 <len>, and the HMAC over
// client_random || response with the server random zeroed. Cipher, extension
// order and group can therefore follow the real server freely: the record
// lengths are recomputed and the HMAC covers the bytes as sent.
std::vector<std::uint8_t> build_server_hello(const ClientHelloInfo& info, const RandomFn& random,
                                             const ServerHelloOptions& options = {},
                                             const crypto::HmacSha256Key* hmac_key = nullptr);

// ---------------------------------------------------------------------------
// MTProto obfuscation (obfuscated2)
// ---------------------------------------------------------------------------

enum class ObfuscationStatus {
  Ok,
  NeedMoreData,
  Invalid,          // key/tag mismatch or malformed
  ReservedNonce,    // likely HTTP/TLS/probe prefix
  UnsupportedTag,   // recognized tag we do not serve (abridged)
};

struct ObfuscationParams {
  std::array<std::uint8_t, 32> decrypt_key{};
  std::array<std::uint8_t, 16> decrypt_iv{};
  std::array<std::uint8_t, 32> encrypt_key{};
  std::array<std::uint8_t, 16> encrypt_iv{};
  ProtoTag tag{ProtoTag::Secure};
  // Client-controlled exact signed DC id (non-zero); runtime maps it through the
  // configured DC table. Never index memory with it or fall back to another DC.
  std::int16_t dc_id{0};

  ObfuscationParams() = default;
  ObfuscationParams(ObfuscationParams&&) = default;
  ObfuscationParams& operator=(ObfuscationParams&&) = default;
  ObfuscationParams(const ObfuscationParams&) = delete;
  ObfuscationParams& operator=(const ObfuscationParams&) = delete;
  ~ObfuscationParams() { wipe(); }

  void wipe();
};

ObfuscationStatus parse_obfuscation_handshake(std::span<const std::uint8_t> handshake,
                                              std::span<const std::uint8_t, 16> secret,
                                              ObfuscationParams& out);

// SHA-256 of handshake bytes 8..56, suitable as a replay-cache key.
std::array<std::uint8_t, 32> obfuscation_replay_key(std::span<const std::uint8_t> handshake);

// False when the first bytes of a connection rule out an obfuscated2 header
// from a Telegram client, which draws its 64 random bytes again when they
// start with 0xef, HEAD, POST, "GET ", OPTI, 0xdddddddd, 0xeeeeeeee or
// 16 03 01 02, or when bytes 4..7 are zero (tdlib TcpTransport, tgnet
// Connection). The other HTTP request methods and the HTTP/2 preface are ruled
// out too: a random header starts with one of them about once in 2^30. Each
// check needs its bytes; with fewer of them the answer is true.
bool may_be_obfuscation_handshake(std::span<const std::uint8_t> prefix) noexcept;

// ---------------------------------------------------------------------------
// FakeTLS connection (client side of the proxy)
// ---------------------------------------------------------------------------

class FakeTlsConnection {
 public:
  struct Config {
    std::array<std::uint8_t, 16> secret{};
    RandomFn random;   // required
    ClockFn clock;     // defaults to system time
    bool enforce_time_skew{true};
    std::uint32_t skew_seconds{120};
    // When set, the ClientHello must carry this exact SNI (ASCII case-insensitive).
    std::optional<std::string> expected_server_name;
    std::size_t max_client_hello{kFakeTlsMaxClientHello};
    std::size_t max_record_body{kFakeTlsMaxRecordBody};
    std::size_t max_pending_plaintext{1u << 20};
    // Upper bound of the random Secure padding send_transport_message() adds
    // (clamped to kSecureMaxPadding). 3 restores the historical 0..3.
    std::size_t secure_max_padding{kSecureMaxPadding};
    ServerHelloOptions server_hello;
    // Raw obfuscated2 stream, no TLS layer (a WEB proxy logical stream): the
    // connection starts in State::Obfuscation, feed() takes the 64-byte init
    // and then plain AES-CTR ciphertext, send()/send_transport_message()
    // append ciphertext without record headers and leave open_record at
    // kNoOpenRecord. The ClientHello fields above are unused.
    bool raw_obfuscation{false};
    // Raw mode only: also accept the intermediate tag (0xeeeeeeee) besides
    // secure (0xdddddddd). A `dd` secret mode forbids it.
    bool allow_intermediate{false};
  };

  enum class State { ClientHello, Obfuscation, Ready, Closed, Failed };

  explicit FakeTlsConnection(Config config);
  ~FakeTlsConnection();
  FakeTlsConnection(FakeTlsConnection&&) noexcept;
  FakeTlsConnection& operator=(FakeTlsConnection&&) noexcept;
  FakeTlsConnection(const FakeTlsConnection&) = delete;
  FakeTlsConnection& operator=(const FakeTlsConnection&) = delete;

  // Consumes wire bytes. On ClientHello completion, appends the ServerHello to
  // to_client. Once ready, decrypted MTProto transport bytes are appended to
  // plaintext_out. Both output vectors are append-only; drain them per call.
  // Arbitrarily large recv() batches are accepted; only unconsumed partial-record
  // residue is bounded by Config limits. Returns ProtocolError on failure.
  //
  // Replay order: after the feed that first produces a ServerHello (state becomes
  // Obfuscation), check client_hello().canonical_hmac against the replay cache
  // BEFORE sending to_client or forwarding any plaintext_out. If it is a replay,
  // discard both and close. NEVER key the replay cache on client_hello().digest:
  // digest[28..31] is XORed with the client timestamp and is malleable within
  // the skew window. Do not use replay_key() before Ready: it is all-zero until
  // the obfuscation handshake has been parsed.
  Status feed(std::span<const std::uint8_t> wire, std::vector<std::uint8_t>& to_client,
              std::vector<std::uint8_t>& plaintext_out);
  Status feed(std::span<const std::uint8_t> wire, std::vector<std::uint8_t>& to_client,
              UninitBytes& plaintext_out);

  // Accepts a ClientHello that the caller already authenticated via
  // validate_client_hello(), skipping redundant parsing and HMAC verification.
  // Checks expected_server_name (when configured), appends ServerHello to
  // to_client (using hmac_key when non-null), and transitions to Obfuscation.
  Status accept_validated_hello(ClientHelloInfo info, std::vector<std::uint8_t>& to_client,
                                const crypto::HmacSha256Key* hmac_key = nullptr);

  // Encrypts and TLS-frames payload for the client, appending to to_client.
  // Splits into application-data records of at most kFakeTlsServerRecordBody.
  //
  // Record coalescing: when @p open_record is non-null and holds the offset of
  // the last ApplicationData record header in @p to_client (kNoOpenRecord when
  // there is none), bytes are first appended to that record's body until it
  // reaches kFakeTlsServerRecordBody, then new records follow. On return it
  // names the last record written. AES-CTR is a continuous stream, so the
  // client decodes extended and fresh records identically; this only removes
  // per-message record headers.
  static constexpr std::size_t kNoOpenRecord = static_cast<std::size_t>(-1);
  Status send(std::span<const std::uint8_t> plaintext, std::vector<std::uint8_t>& to_client,
              std::size_t* open_record = nullptr);
  Status send(std::span<const std::uint8_t> plaintext, UninitBytes& to_client,
              std::size_t* open_record = nullptr);

  // Fused transport framing + TLS record encoding: equivalent to
  // encode_transport_message(tag, payload, tmp, &random) followed by
  // send(tmp, to_client) — byte-identical on the wire for the same random
  // stream — but encrypts the intermediate transport header, payload and
  // padding directly into the TLS record body in a single AES-CTR pass.
  Status send_transport_message(ProtoTag tag, std::span<const std::uint8_t> payload,
                                std::vector<std::uint8_t>& to_client, const RandomFn& random,
                                std::size_t* open_record = nullptr);
  Status send_transport_message(ProtoTag tag, std::span<const std::uint8_t> payload,
                                UninitBytes& to_client, const RandomFn& random,
                                std::size_t* open_record = nullptr);

  State state() const;
  ProtoTag proto_tag() const;
  std::int16_t dc_id() const;
  const ClientHelloInfo& client_hello() const;
  // SHA-256(raw obfuscation handshake[8..56]); all-zero until state()==Ready.
  // Prefer client_hello().canonical_hmac for the TLS replay decision; in raw
  // mode this is the only replay key.
  std::array<std::uint8_t, 32> replay_key() const;
  std::string_view error() const;
  // Allocated capacity (bytes), not length, for aggregate budget accounting.
  std::size_t retained_bytes() const;
  // Releases empty reassembly buffers without touching pending bytes or the
  // crypto state.
  void release_idle();

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

// ---------------------------------------------------------------------------
// MTProto client transport framing (intermediate / padded intermediate)
// ---------------------------------------------------------------------------

class TransportDecoder {
 public:
  struct Config {
    ProtoTag tag{ProtoTag::Secure};
    // Per-message bound. The runtime must size this together with the ME budget,
    // keeping max_message + 96 <= MiddleEndConfig::max_frame (96 = RPC_PROXY_REQ
    // header + ad-tag block + ME frame overhead). A forged 4-byte header can
    // buffer up to max_message before rejection; account using retained_bytes().
    std::size_t max_message{4u << 20};
  };
  struct Message {
    std::vector<std::uint8_t> data;  // 4-byte aligned, non-empty
    bool quick_ack{false};
  };

  explicit TransportDecoder(Config config);  // throws for Abridged
  // Appends complete messages to out; unconsumed bytes stay buffered.
  Status feed(std::span<const std::uint8_t> wire, std::vector<Message>& out);
  // Zero-copy incremental decode: invokes on_message(payload, quick_ack) for
  // each complete frame without allocating a Message vector. Once ProtocolError
  // is returned, the decoder is terminal and later calls return ProtocolError.
  template <typename Callback>
  Status feed_each(std::span<const std::uint8_t> wire, Callback&& on_message);
  std::size_t buffered() const;
  std::size_t retained_bytes() const;  // allocated capacity, not length
  // Releases an empty reassembly buffer; a partially buffered frame is kept.
  void release_idle();

 private:
  static std::uint32_t read_u32_le(std::span<const std::uint8_t> src, std::size_t off) noexcept {
    return static_cast<std::uint32_t>(src[off]) |
           (static_cast<std::uint32_t>(src[off + 1]) << 8) |
           (static_cast<std::uint32_t>(src[off + 2]) << 16) |
           (static_cast<std::uint32_t>(src[off + 3]) << 24);
  }
  bool payload_keep_length(std::size_t len, std::size_t& keep) const noexcept {
    keep = len;
    if (tag_ == ProtoTag::Secure) {
      keep -= len % 4;  // padded intermediate: receiver truncates padding
      return keep != 0;
    }
    return len % 4 == 0;
  }

  static void reserve_buffer_growing(UninitBytes& b, std::size_t needed) {
    if (needed <= b.capacity()) return;
    constexpr std::size_t kMaxSlack = 128u * 1024u;
    const std::size_t grown = b.capacity() + b.capacity() / 2;
    b.reserve(std::max(needed, std::min(grown, needed + kMaxSlack)));
  }

  UninitBytes buffer_;
  std::uint32_t max_message_;
  ProtoTag tag_;
  bool failed_{false};
};

template <typename Callback>
Status TransportDecoder::feed_each(std::span<const std::uint8_t> wire, Callback&& on_message) {
  if (failed_) return Status::ProtocolError;
  bool emitted = false;

  if (!buffer_.empty() && !wire.empty()) {
    if (buffer_.size() < 4) {
      const std::size_t take = std::min(4u - buffer_.size(), wire.size());
      const std::size_t old = buffer_.size();
      reserve_buffer_growing(buffer_, old + take);
      buffer_.resize(old + take);
      std::memcpy(buffer_.data() + old, wire.data(), take);
      wire = wire.subspan(take);
      if (buffer_.size() < 4) return Status::NeedMoreData;
    }
    const std::uint32_t word = read_u32_le(buffer_, 0);
    const std::size_t len = word & 0x7fffffffu;
    if (len == 0 || len > max_message_) {
      failed_ = true;
      return Status::ProtocolError;
    }
    const std::size_t need = 4u + len - buffer_.size();
    const std::size_t take = std::min(need, wire.size());
    const std::size_t old = buffer_.size();
    reserve_buffer_growing(buffer_, old + take);
    buffer_.resize(old + take);
    std::memcpy(buffer_.data() + old, wire.data(), take);
    wire = wire.subspan(take);
    if (buffer_.size() < 4u + len) return Status::NeedMoreData;

    std::size_t keep = 0;
    if (!payload_keep_length(len, keep)) {
      failed_ = true;
      return Status::ProtocolError;
    }
    const bool quick_ack = (word & 0x80000000u) != 0;
    on_message(std::span<const std::uint8_t>(buffer_).subspan(4, keep), quick_ack);
    emitted = true;
    buffer_.clear();
    if (buffer_.capacity() > 512u * 1024u) UninitBytes().swap(buffer_);
  }

  if (buffer_.empty()) {
    std::size_t pos = 0;
    while (wire.size() - pos >= 4) {
      const std::uint32_t word = read_u32_le(wire, pos);
      const std::size_t len = word & 0x7fffffffu;
      if (len == 0 || len > max_message_) {
        failed_ = true;
        const std::size_t rem = wire.size() - pos;
        buffer_.resize(rem);
        std::memcpy(buffer_.data(), wire.data() + pos, rem);
        return Status::ProtocolError;
      }
      if (wire.size() - pos - 4 < len) break;

      std::size_t keep = 0;
      if (!payload_keep_length(len, keep)) {
        failed_ = true;
        const std::size_t rem = wire.size() - pos;
        buffer_.resize(rem);
        std::memcpy(buffer_.data(), wire.data() + pos, rem);
        return Status::ProtocolError;
      }
      const bool quick_ack = (word & 0x80000000u) != 0;
      on_message(wire.subspan(pos + 4, keep), quick_ack);
      emitted = true;
      pos += 4u + len;
    }
    if (pos < wire.size()) {
      const std::size_t rem = wire.size() - pos;
      reserve_buffer_growing(buffer_, rem);
      buffer_.resize(rem);
      std::memcpy(buffer_.data(), wire.data() + pos, rem);
    }
  }

  return emitted ? Status::Ok : Status::NeedMoreData;
}

// Appends one framed server->client message. For Secure, 0..kSecureMaxPadding
// random padding bytes are added when `random` is non-null (zero otherwise).
void encode_transport_message(ProtoTag tag, std::span<const std::uint8_t> data,
                              std::vector<std::uint8_t>& out, const RandomFn* random = nullptr);
void encode_quick_ack(ProtoTag tag, std::array<std::uint8_t, 4> confirm,
                      std::vector<std::uint8_t>& out);

// ---------------------------------------------------------------------------
// Telegram Middle-End session (one shared ME TCP connection)
// ---------------------------------------------------------------------------

struct AdTag {
  std::array<std::uint8_t, kAdTagSize> bytes{};
  friend bool operator==(const AdTag&, const AdTag&) = default;
};

struct MiddleEndConfig {
  std::vector<std::uint8_t> secret;  // global ME secret, owned
  Endpoint server;                   // ME address/port (DC endpoint)
  // Source address/port of this ME TCP connection. This is KDF material and
  // must stay the outbound socket endpoint: its ephemeral port is part of the
  // AES key derivation, so it is NOT what Telegram may be told about the proxy.
  Endpoint local;
  // Proxy listener endpoint advertised to ME in RPC_PROXY_REQ "our_addr".
  // Deliberately separate from `local`: Telegram must see the address/port that
  // clients actually connect to (e.g. 443), not the ME socket's ephemeral
  // source port. The address family may differ from the transport (the wire
  // form supports IPv4-mapped and native IPv6); the port must be non-zero.
  Endpoint advertised;
  AdTag ad_tag;                      // all-zero = no tag (RPC_PROXY_REQ omits the tag block)
  RandomFn random;                   // required
  ClockFn clock;                     // defaults to system time
  // RPC_HANDSHAKE process_id material (12-byte process ids, same layout as
  // Telegram's struct process_id: *reversed* IPv4 octets (host-order u32),
  // port16 LE, pid16 LE, utime32 LE).
  // sender_pid = `local` (the outbound ME/KDF socket tuple) + these values;
  // peer_pid = the ME endpoint with
  // wildcard pid/time. `advertised` is only our_addr in RPC_PROXY_REQ.
  // Zero means "derive": pid16 from getpid(), time from clock(). Tests set both
  // explicitly for known-byte vectors.
  std::uint16_t process_id{0};
  std::uint32_t process_time{0};
  // Per-frame ceiling. Size TransportDecoder::max_message so that
  // max_message + 96 <= max_frame. One feed may transiently hold up to
  // 2*(max_frame+64) while complete frames are demultiplexed; residue after
  // demux is bounded by max_frame+64.
  std::size_t max_frame{kMiddleEndDefaultMaxFrame};
};

class MiddleEndSession {
 public:
  using ConnId = std::array<std::uint8_t, 8>;

  class Sink {
   public:
    virtual ~Sink() = default;
    // All callbacks are synchronous and non-reentrant: do not call feed(),
    // encode_*(), or destroy the session from a callback. A thrown exception
    // marks the shared ME session terminal Failed ("sink threw").
    // conn_data from RPC_PROXY_ANS, already stripped of the 16-byte header.
    virtual void on_proxy_payload(const ConnId& conn_id, std::span<const std::uint8_t> payload) = 0;
    // 4-byte confirm from RPC_SIMPLE_ACK. The runtime reverses it for abridged.
    virtual void on_quick_ack(const ConnId&, std::array<std::uint8_t, 4>) {}
    // The ME peer closed ONE logical connection; the shared transport stays open.
    virtual void on_remote_close(const ConnId&) {}
    // RPC_PONG keepalive answer carrying the 8-byte id we sent in RPC_PING.
    virtual void on_pong(std::int64_t) {}
    // feed() has to encrypt an answer while frames of Sealing::later are still
    // in the clear: pass them to seal() now. The only call allowed from here.
    virtual void on_seal_needed() {}
  };

  // Bounded, monotonic counters for inbound RPC control constructors. They make
  // it observable which close constructors Telegram actually sends; a malformed
  // RPC_CLOSE_CONN is ignored (counted) instead of failing the shared transport.
  struct ControlCounters {
    std::uint64_t close_conn{0};  // inbound RPC_CLOSE_CONN, well formed
    std::uint64_t close_ext{0};   // inbound RPC_CLOSE_EXT
    std::uint64_t malformed{0};   // recognized control type with a bad length
    std::uint64_t unknown{0};     // unrecognized RPC constructors
    // RPC_HANDSHAKE answers that carried unknown HIGH flag bits. Such bits are
    // ignored for forward compatibility; only `flags & 0xff` is rejected,
    // but counted so a new ME flag is observable. Not published to metrics yet.
    std::uint64_t handshake_unknown_flags{0};
  };

  enum class State { Nonce, Handshake, Ready, Closed, Failed };

  struct ClientRequest {
    ConnId conn_id{};
    Endpoint peer;  // MTProto client address as seen by the proxy
    ProtoTag proto_tag{ProtoTag::Secure};
    std::span<const std::uint8_t> payload;  // non-empty, 4-byte aligned
    bool quick_ack{false};
  };

  // When a frame is encrypted. A frame encoded with `later` is appended in the
  // clear and has to go through seal() before it is sent: the CBC stream of
  // one ME connection cannot be split, but seal() runs several of them side by
  // side. Until then no frame can be encoded with `now` (std::logic_error).
  enum class Sealing : std::uint8_t { now, later };

  MiddleEndSession(MiddleEndConfig config, std::unique_ptr<Sink> sink);
  ~MiddleEndSession();
  MiddleEndSession(MiddleEndSession&&) noexcept;
  MiddleEndSession& operator=(MiddleEndSession&&) noexcept;
  MiddleEndSession(const MiddleEndSession&) = delete;
  MiddleEndSession& operator=(const MiddleEndSession&) = delete;

  // Initial RPC_NONCE request frame (plain, seq -2). Call once, write it to ME.
  std::vector<std::uint8_t> start();

  // Consumes ME wire bytes. After the plaintext RPC_NONCE answer, `to_me`
  // receives the AES-CBC encrypted RPC_HANDSHAKE request (seq -1) exactly once;
  // the handshake answer is encrypted too. Events are delivered to the Sink.
  Status feed(std::span<const std::uint8_t> wire, std::vector<std::uint8_t>& to_me);

  // Wraps one client MTProto message in RPC_PROXY_REQ + ad-tag + ME framing and
  // appends the encrypted frame to to_me. dc_id from ObfuscationParams is
  // client-controlled: the runtime must map it through the configured signed DC
  // table (exact match, no fallback) and must own/validate conn_id and peer
  // (non-zero port, uniqueness). Never index arrays by dc_id. After the nonce
  // response, every frame including RPC_HANDSHAKE (seq -1) and later data is
  // AES-CBC encrypted.
  Status encode_client_message(std::span<const std::uint8_t> payload, const Endpoint& peer,
                               ProtoTag tag, bool quick_ack, std::vector<std::uint8_t>& to_me);
  // Same, with an explicit per-logical-client connection id (shared ME
  // multiplexing). A non-null, non-zero @p ad_tag replaces the session's tag
  // for this request only (per-user ad tag); null or all-zero uses the
  // session's.
  Status encode_client_message(const ConnId& conn_id, std::span<const std::uint8_t> payload,
                               const Endpoint& peer, ProtoTag tag, bool quick_ack,
                               std::vector<std::uint8_t>& to_me,
                               const AdTag* ad_tag = nullptr);
  // Same, with a precomputed 20-byte ME wire representation (Endpoint::wire20())
  // so hot callers avoid re-encoding the client address on every message.
  Status encode_client_message(const ConnId& conn_id, std::span<const std::uint8_t> payload,
                               std::span<const std::uint8_t, 20> peer_wire, ProtoTag proto_tag,
                               bool quick_ack, std::vector<std::uint8_t>& to_me,
                               const AdTag* ad_tag = nullptr, Sealing sealing = Sealing::now);
  // RPC_CLOSE_CONN (0x1fcf425d) for one logical connection; transport stays up.
  // This is the outgoing notification. Inbound RPC_CLOSE_CONN and RPC_CLOSE_EXT
  // are both delivered via Sink::on_remote_close and also do not close the
  // multiplexed transport.
  Status encode_close(const ConnId& conn_id, std::vector<std::uint8_t>& to_me,
                      Sealing sealing = Sealing::now);
  // RPC_PING (0x5730a2df) + ping_id for connection keepalive; transport stays up.
  Status encode_ping(std::int64_t ping_id, std::vector<std::uint8_t>& to_me);
  // Replaces the ad tag carried by every later RPC_PROXY_REQ (live ad-tag
  // override). An all-zero tag switches the session to no-tag (later
  // RPC_PROXY_REQ frames omit the TL_PROXY_TAG block).
  void set_ad_tag(const AdTag& tag);

  // One session's part of a seal() call.
  struct Unsealed {
    MiddleEndSession* session{nullptr};
    // Everything the session encoded with Sealing::later since its last seal(),
    // in that order and without gaps.
    std::span<std::uint8_t> frames;
  };
  // Encrypts those frames in place. A session whose frames do not add up to
  // unsealed_bytes(), or whose cipher fails, becomes Failed. The frames of a
  // session that is not ready() afterwards must not be sent; the other sessions
  // are not affected.
  static void seal(std::span<const Unsealed> batch) noexcept;
  std::size_t unsealed_bytes() const;

  State state() const;
  bool ready() const { return state() == State::Ready; }
  std::string_view error() const;
  const ConnId& conn_id() const;
  Sink* sink() const;
  std::int32_t write_seq() const;
  std::int32_t read_seq() const;
  const ControlCounters& control_counters() const;
  // Raw flags of the last RPC_HANDSHAKE answer (0 before one is parsed). Lets a
  // caller observe unknown high bits that were ignored, without publishing them
  // to metrics here.
  std::uint32_t handshake_flags() const;
  // Allocated capacity (bytes) of internal reassembly buffers, not length.
  // Buffers that become empty and exceed 64 KiB are released.
  std::size_t retained_bytes() const;

 private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::protocol
