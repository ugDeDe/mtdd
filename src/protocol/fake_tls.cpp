#include "mtdd/protocol.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <functional>
#include <optional>
#include <stdexcept>
#include <utility>
#include <variant>

namespace mtdd::protocol {
namespace {

constexpr std::uint16_t kPqGroup = 0x11ec;
constexpr std::uint16_t kX25519Group = 0x001d;

std::uint16_t be16(std::span<const std::uint8_t> b, std::size_t off) {
  return static_cast<std::uint16_t>((b[off] << 8) | b[off + 1]);
}
void wr16(std::uint8_t* b, std::size_t off, std::uint16_t v) noexcept {
  b[off] = static_cast<std::uint8_t>(v >> 8);
  b[off + 1] = static_cast<std::uint8_t>(v);
}
void wr24(std::uint8_t* b, std::size_t off, std::uint32_t v) noexcept {
  b[off] = static_cast<std::uint8_t>(v >> 16);
  b[off + 1] = static_cast<std::uint8_t>(v >> 8);
  b[off + 2] = static_cast<std::uint8_t>(v);
}
std::uint32_t rd32(std::span<const std::uint8_t> b, std::size_t off) {
  return static_cast<std::uint32_t>(b[off]) |
         (static_cast<std::uint32_t>(b[off + 1]) << 8) |
         (static_cast<std::uint32_t>(b[off + 2]) << 16) |
         (static_cast<std::uint32_t>(b[off + 3]) << 24);
}
bool ascii_iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    auto lower = [](char c) {
      return static_cast<char>((c >= 'A' && c <= 'Z') ? c - 'A' + 'a' : c);
    };
    if (lower(a[i]) != lower(b[i])) return false;
  }
  return true;
}

// Capacity for `needed` bytes before any mutation (pre-crypto allocation
// guarantee). Answers are appended to one batch many times per ME read; an
// exact reserve() reallocated and copied the whole accumulated prefix on every
// append (quadratic). Grow by at least half, but never by more than 128 KiB of
// slack beyond what is needed.
template <typename Vec>
void reserve_growing(Vec& b, std::size_t needed) {
  if (needed <= b.capacity()) return;
  constexpr std::size_t kMaxSlack = 128u * 1024u;
  const std::size_t grown = b.capacity() + b.capacity() / 2;
  b.reserve(std::max(needed, std::min(grown, needed + kMaxSlack)));
}

void release_if_large(Bytes& b) {
  if (b.capacity() > 64u * 1024u && b.empty()) Bytes().swap(b);
}


std::int64_t system_now() {
  return std::chrono::duration_cast<std::chrono::seconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}
bool is_tls_version(std::span<const std::uint8_t> b) {
  return b.size() >= 3 && b[1] == 0x03 && (b[2] == 0x01 || b[2] == 0x03);
}
void append(Bytes& out, std::span<const std::uint8_t> b) { out.insert(out.end(), b.begin(), b.end()); }

bool reserved_nonce(std::span<const std::uint8_t> raw) {
  static constexpr std::array<std::array<std::uint8_t, 4>, 7> kBanned{{
      {{'H', 'E', 'A', 'D'}}, {{'P', 'O', 'S', 'T'}}, {{'G', 'E', 'T', ' '}},
      {{'O', 'P', 'T', 'I'}}, {{0xee, 0xee, 0xee, 0xee}}, {{0xdd, 0xdd, 0xdd, 0xdd}},
      {{0x16, 0x03, 0x01, 0x02}},
  }};
  if (raw[0] == 0xef) return true;
  std::array<std::uint8_t, 4> first{raw[0], raw[1], raw[2], raw[3]};
  for (const auto& b : kBanned) {
    if (first == b) return true;
  }
  return raw[4] == 0 && raw[5] == 0 && raw[6] == 0 && raw[7] == 0;
}

// Room left in the record that `open_record` names, or 0 when it is not the
// final, extendable ApplicationData record of `wire`.
template <typename Vec>
std::size_t open_record_room(const Vec& wire, const std::size_t* open_record,
                             std::size_t max_body) {
  if (open_record == nullptr || *open_record == FakeTlsConnection::kNoOpenRecord) return 0;
  const std::size_t header = *open_record;
  if (header > wire.size() || wire.size() - header < 5 || wire[header] != 0x17) return 0;
  const std::size_t length = (static_cast<std::size_t>(wire[header + 3]) << 8) | wire[header + 4];
  if (header + 5 + length != wire.size() || length >= max_body) return 0;
  return max_body - length;
}

template <typename Vec>
void grow_open_record(Vec& wire, std::size_t header, std::size_t added) {
  const std::size_t length =
      ((static_cast<std::size_t>(wire[header + 3]) << 8) | wire[header + 4]) + added;
  wire[header + 3] = static_cast<std::uint8_t>(length >> 8);
  wire[header + 4] = static_cast<std::uint8_t>(length);
}

}  // namespace

void ObfuscationParams::wipe() {
  crypto::secure_zero(decrypt_key);
  crypto::secure_zero(decrypt_iv);
  crypto::secure_zero(encrypt_key);
  crypto::secure_zero(encrypt_iv);
  tag = ProtoTag::Secure;
  dc_id = 0;
}

void ClientHelloInfo::wipe() {
  crypto::secure_zero(digest);
  crypto::secure_zero(canonical_hmac);
  crypto::secure_zero(session_id);
  crypto::secure_zero(secret);
  cipher = 0x1301;
  timestamp = 0;
  server_name.clear();
  server_name.shrink_to_fit();
  offers_pq = false;
  offers_x25519 = false;
  tls13_suites = 0;
}

namespace {

// Shared ClientHello validation. The structure (cipher suites, extensions,
// SNI) is checked first, so a malformed hello costs no HMAC at all and the
// caller can choose its candidate keys by SNI. `authenticate(input, digest,
// canonical, secret, server_name)` returns true when some key's HMAC over the
// canonical input matches the first 28 digest bytes, filling the canonical
// HMAC and that key's secret. skew_seconds == 0 accepts any timestamp.
template <typename Authenticate>
HelloStatus validate_hello_core(std::span<const std::uint8_t> record, std::int64_t now_unix,
                                std::uint32_t skew_seconds, ClientHelloInfo& out,
                                Authenticate&& authenticate) {
  out.wipe();
  if (record.size() < 5) return HelloStatus::NeedMoreData;
  if (record[0] != 0x16 || !is_tls_version(record)) return HelloStatus::NotTls;

  const std::size_t rec_len = be16(record, 3);
  if (rec_len < 100) return HelloStatus::Invalid;  // reference min_tls_client_hello_size
  if (record.size() < 5 + rec_len) return HelloStatus::NeedMoreData;
  if (record.size() != 5 + rec_len) return HelloStatus::Invalid;

  if (record[5] != 0x01) return HelloStatus::Invalid;  // ClientHello
  const std::size_t hs_len = (static_cast<std::size_t>(record[6]) << 16) |
                             (static_cast<std::size_t>(record[7]) << 8) | record[8];
  if (hs_len != rec_len - 4) return HelloStatus::Invalid;
  if (record.size() < 76) return HelloStatus::Invalid;

  const std::size_t sid_len = record[43];
  if (sid_len != 32) return HelloStatus::Invalid;
  if (record.size() < 44 + sid_len) return HelloStatus::Invalid;

  // Cipher suites: echo the first non-GREASE TLS 1.3 suite (unless the real
  // server is measured to pick another offered one); note every TLS 1.3 one.
  std::size_t pos = 44 + sid_len;
  if (pos + 2 > record.size()) return HelloStatus::Invalid;
  const std::size_t cs_len = be16(record, pos);
  pos += 2;
  if (cs_len == 0 || cs_len % 2 != 0 || pos + cs_len > record.size()) return HelloStatus::Invalid;
  std::uint16_t cipher = 0;
  std::uint8_t tls13_suites = 0;
  for (std::size_t i = 0; i < cs_len; i += 2) {
    const std::uint16_t suite = be16(record, pos + i);
    if ((suite & 0x0f0f) == 0x0a0a && (suite >> 8) == (suite & 0xff)) continue;  // RFC 8701 GREASE
    if (suite >= 0x1301 && suite <= 0x1305) {
      tls13_suites = static_cast<std::uint8_t>(tls13_suites | (1u << (suite - 0x1301)));
    }
    if (cipher == 0 && (suite == 0x1301 || suite == 0x1302 || suite == 0x1303)) cipher = suite;
  }
  if (cipher == 0) return HelloStatus::Invalid;  // no TLS 1.3 suite offered
  pos += cs_len;

  if (pos + 1 > record.size()) return HelloStatus::Invalid;
  const std::size_t comp_len = record[pos];
  if (comp_len == 0 || pos + 1 + comp_len > record.size()) return HelloStatus::Invalid;
  pos += 1 + comp_len;
  if (pos + 2 > record.size()) return HelloStatus::Invalid;
  const std::size_t ext_len = be16(record, pos);
  pos += 2;
  if (pos + ext_len != record.size()) return HelloStatus::Invalid;

  bool offers_pq = false;
  CertCompression cert_compression = CertCompression::none;
  bool seen_compression = false;
  bool offers_x25519 = false;
  std::string_view server_name;
  const std::size_t ext_end = pos + ext_len;
  while (pos + 4 <= ext_end) {
    const std::uint16_t type = be16(record, pos);
    const std::size_t len = be16(record, pos + 2);
    pos += 4;
    if (pos + len > ext_end) return HelloStatus::Invalid;
    if (type == 0x0033) {
      if (len < 2) return HelloStatus::Invalid;
      const std::size_t list_len = be16(record, pos);
      if (list_len != len - 2) return HelloStatus::Invalid;
      std::size_t kp = pos + 2;
      const std::size_t ks_end = pos + len;
      while (kp + 4 <= ks_end) {
        const std::uint16_t group = be16(record, kp);
        const std::size_t key_len = be16(record, kp + 2);
        if (kp + 4 + key_len > ks_end) return HelloStatus::Invalid;
        if (group == kPqGroup && key_len == kPqClientKeyShare) offers_pq = true;
        if (group == kX25519Group && key_len == 32) offers_x25519 = true;
        kp += 4 + key_len;
      }
      if (kp != ks_end) return HelloStatus::Invalid;
    } else if (type == 27) {  // compress_certificate (RFC 8879)
      if (seen_compression || len < 3 || len % 2 == 0 || record[pos] != len - 1) {
        return HelloStatus::Invalid;
      }
      seen_compression = true;
      for (std::size_t p = pos + 1; p < pos + len; p += 2) {
        const auto id = be16(record, p);
        if (id == 1 || id == 2) {
          cert_compression = static_cast<CertCompression>(id);
          break;
        }
      }
    } else if (type == 0x0000) {  // server_name
      if (len < 2) return HelloStatus::Invalid;
      const std::size_t list_len = be16(record, pos);
      if (list_len != len - 2) return HelloStatus::Invalid;
      std::size_t np = pos + 2;
      const std::size_t names_end = pos + len;
      while (np + 3 <= names_end) {
        const std::uint8_t name_type = record[np];
        const std::size_t name_len = be16(record, np + 1);
        np += 3;
        if (np + name_len > names_end) return HelloStatus::Invalid;
        if (name_type == 0 && server_name.empty() && name_len > 0) {
          if (std::find(record.begin() + static_cast<std::ptrdiff_t>(np),
                        record.begin() + static_cast<std::ptrdiff_t>(np + name_len), 0) !=
              record.begin() + static_cast<std::ptrdiff_t>(np + name_len)) {
            return HelloStatus::Invalid;
          }
          server_name =
              std::string_view(reinterpret_cast<const char*>(record.data() + np), name_len);
        }
        np += name_len;
      }
      if (np != names_end) return HelloStatus::Invalid;
    }
    pos += len;
  }
  if (pos != ext_end) return HelloStatus::Invalid;

  static constexpr std::array<std::uint8_t, 32> kZeros32{};
  std::array<std::uint8_t, 32> digest{};
  std::array<std::uint8_t, 32> canonical{};
  std::array<std::uint8_t, 16> secret{};
  struct Wipe {
    std::array<std::uint8_t, 32>& digest;
    std::array<std::uint8_t, 32>& canonical;
    std::array<std::uint8_t, 16>& secret;
    ~Wipe() {
      crypto::secure_zero(digest);
      crypto::secure_zero(canonical);
      crypto::secure_zero(secret);
    }
  } wipe_keys{digest, canonical, secret};

  std::copy_n(record.begin() + 11, 32, digest.begin());
  if (!authenticate(record.first(11), std::span<const std::uint8_t>(kZeros32), record.subspan(43),
                    digest, canonical, secret, std::string_view(server_name))) {
    return HelloStatus::Unauthenticated;
  }

  const std::uint32_t mask = (static_cast<std::uint32_t>(digest[28]) ^ canonical[28]) |
                             ((static_cast<std::uint32_t>(digest[29]) ^ canonical[29]) << 8) |
                             ((static_cast<std::uint32_t>(digest[30]) ^ canonical[30]) << 16) |
                             ((static_cast<std::uint32_t>(digest[31]) ^ canonical[31]) << 24);
  const std::int64_t diff = now_unix - static_cast<std::int64_t>(mask);
  if (skew_seconds != 0 && (diff < -static_cast<std::int64_t>(skew_seconds) ||
                            diff > static_cast<std::int64_t>(skew_seconds))) {
    // Only after the HMAC matched, and nothing else: the caller measures the
    // skew. Digest, key and canonical HMAC are wiped by wipe_keys.
    out.timestamp = mask;
    return HelloStatus::ClockSkew;
  }

  out.digest = digest;
  out.canonical_hmac = canonical;
  std::copy_n(record.begin() + 44, 32, out.session_id.begin());
  std::copy(secret.begin(), secret.end(), out.secret.begin());
  out.cipher = cipher;
  out.timestamp = mask;
  out.server_name.assign(server_name);
  out.offers_pq = offers_pq;
  out.cert_compression = cert_compression;
  out.offers_x25519 = offers_x25519;
  out.tls13_suites = tls13_suites;
  return HelloStatus::Ok;
}

bool hmac_prefix_matches(const std::array<std::uint8_t, 32>& digest,
                         const std::array<std::uint8_t, 32>& canonical) {
  return crypto::constant_time_equal(std::span<const std::uint8_t>(digest).first(28),
                                     std::span<const std::uint8_t>(canonical).first(28));
}

}  // namespace

HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  std::span<const std::uint8_t, 16> secret,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out) {
  return validate_hello_core(
      record, now_unix, skew_seconds, out,
      [&](std::span<const std::uint8_t> head, std::span<const std::uint8_t> zeros,
          std::span<const std::uint8_t> tail, const std::array<std::uint8_t, 32>& digest,
          std::array<std::uint8_t, 32>& canonical, std::array<std::uint8_t, 16>& matched,
          std::string_view) {
        const crypto::HmacSha256Key keyed(secret);
        canonical = keyed.mac(head, zeros, tail);
        if (!hmac_prefix_matches(digest, canonical)) {
          crypto::secure_zero(canonical);
          return false;
        }
        std::copy(secret.begin(), secret.end(), matched.begin());
        return true;
      });
}

HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  const HelloKeySelector& select_keys,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out, std::size_t& matched) {
  return validate_hello_core(
      record, now_unix, skew_seconds, out,
      [&](std::span<const std::uint8_t> head, std::span<const std::uint8_t> zeros,
          std::span<const std::uint8_t> tail, const std::array<std::uint8_t, 32>& digest,
          std::array<std::uint8_t, 32>& canonical, std::array<std::uint8_t, 16>& secret,
          std::string_view server_name) {
        const auto keys = select_keys(server_name);
        for (std::size_t index = 0; index < keys.size(); ++index) {
          if (keys[index] == nullptr) continue;
          canonical = keys[index]->mac(head, zeros, tail);
          if (!hmac_prefix_matches(digest, canonical)) continue;
          const auto key = keys[index]->key();
          std::copy(key.begin(), key.end(), secret.begin());
          matched = index;
          return true;
        }
        crypto::secure_zero(canonical);
        return false;
      });
}

HelloStatus validate_client_hello(std::span<const std::uint8_t> record,
                                  std::span<const crypto::HmacSha256Key* const> keys,
                                  std::int64_t now_unix, std::uint32_t skew_seconds,
                                  ClientHelloInfo& out, std::size_t& matched) {
  return validate_client_hello(
      record, HelloKeySelector([keys](std::string_view) { return keys; }), now_unix,
      skew_seconds, out, matched);
}

std::optional<std::string> client_hello_sni(std::span<const std::uint8_t> record) {
  if (record.size() < 9 || record[0] != 0x16) return std::nullopt;
  if (record[5] != 0x01) return std::nullopt;  // handshake ClientHello
  const std::size_t hs_len = (static_cast<std::size_t>(record[6]) << 16) |
                             (static_cast<std::size_t>(record[7]) << 8) | record[8];
  const std::size_t end = std::min(record.size(), 9U + hs_len);
  std::size_t pos = 9;
  if (pos + 34 > end) return std::nullopt;  // legacy_version + random
  pos += 34;
  if (pos >= end) return std::nullopt;  // session id
  pos += 1 + record[pos];
  if (pos + 2 > end) return std::nullopt;  // cipher suites
  pos += 2 + be16(record, pos);
  if (pos >= end) return std::nullopt;  // compression methods
  pos += 1 + record[pos];
  if (pos + 2 > end) return std::nullopt;  // extensions length
  const std::size_t ext_end = std::min(end, pos + 2 + be16(record, pos));
  pos += 2;
  while (pos + 4 <= ext_end) {
    const std::uint16_t type = be16(record, pos);
    const std::size_t len = be16(record, pos + 2);
    pos += 4;
    if (pos + len > ext_end) return std::nullopt;
    if (type == 0x0000 && len >= 2) {  // server_name
      const std::size_t list_len = be16(record, pos);
      if (list_len != len - 2) return std::nullopt;
      std::size_t np = pos + 2;  // server_name_list length
      const std::size_t names_end = pos + len;
      while (np + 3 <= names_end) {
        const std::uint8_t name_type = record[np];
        const std::size_t name_len = be16(record, np + 1);
        np += 3;
        if (np + name_len > names_end) return std::nullopt;
        if (name_type == 0 && name_len > 0) {
          if (std::find(record.begin() + static_cast<std::ptrdiff_t>(np),
                        record.begin() + static_cast<std::ptrdiff_t>(np + name_len), 0) !=
              record.begin() + static_cast<std::ptrdiff_t>(np + name_len)) {
            return std::nullopt;
          }
          std::string name(reinterpret_cast<const char*>(record.data() + np), name_len);
          for (auto& c : name) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
          }
          return name;
        }
        np += name_len;
      }
      return std::nullopt;
    }
    pos += len;
  }
  return std::nullopt;
}

namespace {

// Uniform in the configured (or fallback) inclusive range, clamped to one
// legal record. The modulo bias over 2^32 is below 2^-17 for any range here.
std::size_t server_flight_length(const ServerHelloOptions& options, const RandomFn& random) {
  std::size_t lo = options.app_data_min;
  std::size_t hi = options.app_data_max;
  if (lo == 0 && hi == 0) {
    lo = kServerFlightFallbackMin;
    hi = kServerFlightFallbackMax;
  }
  lo = std::clamp(lo, kServerFlightMin, kServerFlightMax);
  hi = std::clamp(std::max(hi, lo), kServerFlightMin, kServerFlightMax);
  if (lo == hi) return lo;
  std::array<std::uint8_t, 4> draw{};
  random(draw);
  const std::uint32_t value = (static_cast<std::uint32_t>(draw[0]) << 24) |
                              (static_cast<std::uint32_t>(draw[1]) << 16) |
                              (static_cast<std::uint32_t>(draw[2]) << 8) | draw[3];
  return lo + value % (hi - lo + 1);
}

void build_server_hello_into(const ClientHelloInfo& info, const RandomFn& random,
                             const ServerHelloOptions& options,
                             const crypto::HmacSha256Key* hmac_key, Bytes& to_client) {
  if (!random) throw std::invalid_argument("build_server_hello requires a random source");
  std::array<std::uint8_t, 32> x25519{};
  if (options.x25519_public) {
    x25519 = *options.x25519_public;
  } else {
    std::array<std::uint8_t, 32> private_key{};
    random(private_key);
    x25519 = crypto::x25519_public_key(private_key);
    crypto::secure_zero(private_key);
  }
  const std::size_t flight = server_flight_length(options, random);
  // The answer the real server would give this ClientHello (see
  // ServerHelloOptions); unmeasured, the client's own first choices.
  const bool pq = info.offers_pq && !(options.decline_pq && info.offers_x25519);
  std::uint16_t cipher = info.cipher;
  if (options.cipher >= 0x1301 && options.cipher <= 0x1305 &&
      (info.tls13_suites & (1u << (options.cipher - 0x1301))) != 0) {
    cipher = options.cipher;
  }
  const std::size_t key_share_len = 4 + 4 + (pq ? kPqServerKeyShare : 32);
  const std::size_t sh_record = 81 + 6 + key_share_len;
  const std::size_t out_len = sh_record + 6 + 5 + flight;
  const std::size_t start = to_client.size();
  to_client.resize(start + out_len);
  std::uint8_t* const out = to_client.data() + start;

  out[0] = 0x16;
  out[1] = 0x03;
  out[2] = 0x03;
  wr16(out, 3, static_cast<std::uint16_t>(sh_record - 5));
  out[5] = 0x02;
  wr24(out, 6, static_cast<std::uint32_t>(sh_record - 9));
  out[9] = 0x03;
  out[10] = 0x03;
  // out[11..43] is already zeroed (server-random / HMAC placeholder).
  out[43] = 32;
  std::memcpy(out + 44, info.session_id.data(), info.session_id.size());
  wr16(out, 76, cipher);
  out[78] = 0;
  wr16(out, 79, static_cast<std::uint16_t>(6 + key_share_len));

  // Extensions: supported_versions then key_share, or the other way round.
  const std::size_t versions_at = options.key_share_first ? 81 + key_share_len : 81;
  const std::size_t share_at = options.key_share_first ? 81 : 87;
  const std::uint8_t supported_versions[6] = {0x00, 0x2b, 0x00, 0x02, 0x03, 0x04};
  std::memcpy(out + versions_at, supported_versions, sizeof(supported_versions));
  wr16(out, share_at, 0x0033);
  wr16(out, share_at + 2, static_cast<std::uint16_t>(key_share_len - 4));
  const std::size_t key = share_at + 8;
  if (!pq) {
    wr16(out, share_at + 4, kX25519Group);
    wr16(out, share_at + 6, 32);
    std::memcpy(out + key, x25519.data(), x25519.size());
  } else {
    wr16(out, share_at + 4, kPqGroup);
    wr16(out, share_at + 6, static_cast<std::uint16_t>(kPqServerKeyShare));
    // ML-KEM-768 ciphertext (random), then the X25519 share.
    std::span<std::uint8_t> ciphertext(out + key, kPqServerKeyShare - 32);
    random(ciphertext);
    std::memcpy(out + key + kPqServerKeyShare - 32, x25519.data(), x25519.size());
  }

  const std::size_t ccs = sh_record;
  const std::uint8_t ccs_bytes[6] = {0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
  std::memcpy(out + ccs, ccs_bytes, sizeof(ccs_bytes));
  const std::size_t ad = ccs + 6;
  out[ad] = 0x17;
  out[ad + 1] = 0x03;
  out[ad + 2] = 0x03;
  wr16(out, ad + 3, static_cast<std::uint16_t>(flight));
  std::span<std::uint8_t> cert(out + ad + 5, flight);
  random(cert);

  const std::span<const std::uint8_t> out_span(out, out_len);
  const auto digest = hmac_key != nullptr
                          ? hmac_key->mac(info.digest, out_span)
                          : crypto::hmac_sha256(info.secret, info.digest, out_span);
  std::memcpy(out + 11, digest.data(), digest.size());
}

}  // namespace

std::vector<std::uint8_t> build_server_hello(const ClientHelloInfo& info, const RandomFn& random,
                                             const ServerHelloOptions& options,
                                             const crypto::HmacSha256Key* hmac_key) {
  Bytes out;
  build_server_hello_into(info, random, options, hmac_key, out);
  return out;
}

namespace {

ObfuscationStatus parse_obfuscation_impl(std::span<const std::uint8_t> handshake,
                                         std::span<const std::uint8_t, 16> secret,
                                         ObfuscationParams& out,
                                         std::optional<crypto::AesCtr>* out_decryptor) {
  out.wipe();
  if (handshake.size() < kObfuscationHandshakeSize) return ObfuscationStatus::NeedMoreData;
  const auto raw = handshake.first(kObfuscationHandshakeSize);
  if (reserved_nonce(raw)) return ObfuscationStatus::ReservedNonce;

  std::array<std::uint8_t, 48> key_input{};
  std::array<std::uint8_t, 32> dec_key{};
  std::array<std::uint8_t, 16> dec_iv{};
  std::array<std::uint8_t, kObfuscationHandshakeSize> plain{};
  std::array<std::uint8_t, 48> reversed{};
  std::array<std::uint8_t, 48> enc_input{};
  std::array<std::uint8_t, 32> enc_key{};
  std::array<std::uint8_t, 16> enc_iv{};
  struct Wipe {
    std::array<std::uint8_t, 48>& key_input;
    std::array<std::uint8_t, 32>& dec_key;
    std::array<std::uint8_t, 16>& dec_iv;
    std::array<std::uint8_t, kObfuscationHandshakeSize>& plain;
    std::array<std::uint8_t, 48>& reversed;
    std::array<std::uint8_t, 48>& enc_input;
    std::array<std::uint8_t, 32>& enc_key;
    std::array<std::uint8_t, 16>& enc_iv;
    ~Wipe() {
      crypto::secure_zero(key_input);
      crypto::secure_zero(dec_key);
      crypto::secure_zero(dec_iv);
      crypto::secure_zero(plain);
      crypto::secure_zero(reversed);
      crypto::secure_zero(enc_input);
      crypto::secure_zero(enc_key);
      crypto::secure_zero(enc_iv);
    }
  } wipe{key_input, dec_key, dec_iv, plain, reversed, enc_input, enc_key, enc_iv};

  std::copy_n(raw.begin() + 8, 32, key_input.begin());
  std::copy(secret.begin(), secret.end(), key_input.begin() + 32);
  dec_key = crypto::sha256(key_input);
  std::copy_n(raw.begin() + 40, 16, dec_iv.begin());

  crypto::AesCtr ctr(dec_key, dec_iv);
  ctr.apply(raw, plain);

  const std::uint32_t tag_u32 = rd32(plain, 56);
  const auto tag = proto_tag_from_u32(tag_u32);
  const auto dc = static_cast<std::int16_t>(static_cast<std::uint16_t>(plain[60]) |
                                            (static_cast<std::uint16_t>(plain[61]) << 8));

  if (!tag) return ObfuscationStatus::Invalid;
  if (*tag == ProtoTag::Abridged) return ObfuscationStatus::UnsupportedTag;
  if (dc == 0) return ObfuscationStatus::Invalid;

  // Encrypt direction uses raw[8..56] reversed.
  for (std::size_t i = 0; i < 48; ++i) {
    reversed[i] = raw[55 - i];
  }
  std::copy_n(reversed.begin(), 32, enc_input.begin());
  std::copy(secret.begin(), secret.end(), enc_input.begin() + 32);
  enc_key = crypto::sha256(enc_input);
  std::copy_n(reversed.begin() + 32, 16, enc_iv.begin());

  out.decrypt_key = dec_key;
  out.decrypt_iv = dec_iv;
  out.encrypt_key = enc_key;
  out.encrypt_iv = enc_iv;
  out.tag = *tag;
  out.dc_id = dc;
  if (out_decryptor != nullptr) {
    *out_decryptor = std::move(ctr);
  }
  return ObfuscationStatus::Ok;
}

}  // namespace

ObfuscationStatus parse_obfuscation_handshake(std::span<const std::uint8_t> handshake,
                                              std::span<const std::uint8_t, 16> secret,
                                              ObfuscationParams& out) {
  return parse_obfuscation_impl(handshake, secret, out, nullptr);
}

std::array<std::uint8_t, 32> obfuscation_replay_key(std::span<const std::uint8_t> handshake) {
  if (handshake.size() < 56) throw std::invalid_argument("obfuscation handshake too short");
  return crypto::sha256(handshake.subspan(8, 48));
}

bool may_be_obfuscation_handshake(std::span<const std::uint8_t> prefix) noexcept {
  if (prefix.empty()) return true;
  if (prefix[0] == 0xef) return false;
  if (prefix.size() < 4) return true;
  // Request methods a client never sends (reserved_nonce has the ones it
  // draws again), and the start of the HTTP/2 connection preface.
  static constexpr std::array<std::array<std::uint8_t, 4>, 6> kForeign{{
      {{'P', 'U', 'T', ' '}}, {{'D', 'E', 'L', 'E'}}, {{'C', 'O', 'N', 'N'}},
      {{'P', 'A', 'T', 'C'}}, {{'T', 'R', 'A', 'C'}}, {{'P', 'R', 'I', ' '}},
  }};
  const std::array<std::uint8_t, 4> first{prefix[0], prefix[1], prefix[2], prefix[3]};
  for (const auto& foreign : kForeign) {
    if (first == foreign) return false;
  }
  if (prefix.size() < 8) {
    // reserved_nonce() reads bytes 4..7 too: pad them with a non-zero byte
    // so only the four leading bytes decide here.
    std::array<std::uint8_t, 8> head{prefix[0], prefix[1], prefix[2], prefix[3], 1, 1, 1, 1};
    return !reserved_nonce(head);
  }
  return !reserved_nonce(prefix.first(8));
}

constexpr std::size_t kTlsHeaderSize = 5;

struct FakeTlsConnection::Impl {
  // Handshake configuration/ClientHello and active AES-CTR relay ciphers are
  // mutually exclusive phases, so storing them in a variant shrinks every live
  // connection without extra heap allocations.
  struct HandshakeState {
    Config cfg;
    ClientHelloInfo hello;

    explicit HandshakeState(Config config) : cfg(std::move(config)) {}
    ~HandshakeState() { crypto::secure_zero(cfg.secret); }
    HandshakeState(HandshakeState&&) noexcept = default;
    HandshakeState& operator=(HandshakeState&&) noexcept = default;
  };
  struct RelayState {
    crypto::AesCtr decryptor;
    crypto::AesCtr encryptor;
  };

  std::uint32_t max_record_body{static_cast<std::uint32_t>(kFakeTlsMaxRecordBody)};
  std::uint32_t max_pending_plaintext{1u << 20};
  std::uint32_t secure_max_padding{static_cast<std::uint32_t>(kSecureMaxPadding)};
  FakeTlsConnection::State state{FakeTlsConnection::State::ClientHello};
  // The key material belongs to the temporary handshake params. Only the
  // negotiated transport and signed DC survive after the ciphers are keyed.
  ProtoTag transport_tag{ProtoTag::Secure};
  std::int16_t transport_dc{0};
  bool raw_obfuscation{false};
  bool seen_ccs{false};
  // Cold/rarely-populated state kept out-of-line so idle connections stay small.
  struct FramingBuffers {
    Bytes tls_wire;
    Bytes stream;
    ~FramingBuffers() {
      crypto::secure_zero(tls_wire);
      crypto::secure_zero(stream);
    }
  };
  std::unique_ptr<std::string> error;
  std::unique_ptr<FramingBuffers> bufs;
  std::unique_ptr<std::array<std::uint8_t, 32>> replay;
  // Box HandshakeState so RelayState (2 x 80 B AesCtr) sets the variant size.
  std::variant<std::monostate, std::unique_ptr<HandshakeState>, RelayState> phase;

  FramingBuffers& ensure_bufs() {
    if (!bufs) bufs = std::make_unique<FramingBuffers>();
    return *bufs;
  }
  Bytes& tls_wire() { return ensure_bufs().tls_wire; }
  Bytes& stream() { return ensure_bufs().stream; }
  bool tls_wire_empty() const noexcept { return !bufs || bufs->tls_wire.empty(); }
  bool stream_empty() const noexcept { return !bufs || bufs->stream.empty(); }
  std::size_t tls_wire_size() const noexcept { return bufs ? bufs->tls_wire.size() : 0; }
  std::size_t stream_size() const noexcept { return bufs ? bufs->stream.size() : 0; }

  ~Impl() = default;

  Status fail(std::string msg) {
    error = std::make_unique<std::string>(std::move(msg));
    state = State::Failed;
    transport_tag = ProtoTag::Secure;
    transport_dc = 0;
    phase.emplace<std::monostate>();
    bufs.reset();
    return Status::ProtocolError;
  }

  // Validates a TLS record header (>= 5 bytes) and returns its body length.
  Status record_header(std::span<const std::uint8_t> header, std::size_t& len) {
    if (!is_tls_version(header.first(3))) return fail("bad TLS record version");
    len = be16(header, 3);
    if (len == 0 || len > max_record_body) return fail("bad TLS record length");
    return Status::Ok;
  }

  template <typename OutVec>
  Status decrypt_append(std::span<const std::uint8_t> cipher, OutVec& plaintext_out,
                        bool& progress) {
    if (cipher.empty()) return Status::Ok;
    if (cipher.size() > max_pending_plaintext ||
        plaintext_out.size() > max_pending_plaintext - cipher.size()) {
      return fail("plaintext output limit exceeded");
    }
    auto& relay = std::get<RelayState>(phase);
    const std::size_t old = plaintext_out.size();
    plaintext_out.resize(old + cipher.size());
    try {
      relay.decryptor.apply(cipher, std::span<std::uint8_t>(plaintext_out).subspan(old));
    } catch (...) {
      crypto::secure_zero(std::span<std::uint8_t>(plaintext_out).subspan(old));
      plaintext_out.resize(old);
      fail("FakeTLS decryption failure");
      throw;
    }
    progress = true;
    return Status::Ok;
  }

  // One complete record (header + body) after the obfuscation handshake.
  // Application data is decrypted straight from the record into
  // plaintext_out: no copy of the ciphertext into tls_wire/stream first.
  template <typename OutVec>
  Status consume_ready_record(std::span<const std::uint8_t> record, OutVec& plaintext_out,
                              bool& progress) {
    const auto body = record.subspan(kTlsHeaderSize);
    switch (record[0]) {
      case 0x17:
        return decrypt_append(body, plaintext_out, progress);
      case 0x15:
        state = State::Closed;
        return Status::Closed;
      default:
        return fail("unexpected TLS record type");
    }
  }

  // Ready-state input. Whole records are parsed directly from the caller's
  // span (normally the reactor's recv buffer); only an incomplete trailing
  // record is buffered in tls_wire, and is completed from the next input
  // first. Ciphertext is never copied before decryption.
  template <typename OutVec>
  Status feed_ready(std::span<const std::uint8_t> wire, OutVec& plaintext_out, bool& progress) {
    if (!tls_wire_empty()) {
      auto& tw = tls_wire();
      while (!tw.empty() && !wire.empty()) {
        std::size_t need = 0;
        if (tw.size() < kTlsHeaderSize) {
          need = kTlsHeaderSize - tw.size();
        } else {
          std::size_t len = 0;
          if (const Status st = record_header(tw, len); st != Status::Ok) return st;
          need = kTlsHeaderSize + len - tw.size();
        }
        const std::size_t take = std::min(need, wire.size());
        append(tw, wire.first(take));
        wire = wire.subspan(take);
        if (tw.size() < kTlsHeaderSize) break;
        std::size_t len = 0;
        if (const Status st = record_header(tw, len); st != Status::Ok) return st;
        if (tw.size() < kTlsHeaderSize + len) continue;
        const Status st = consume_ready_record(tw, plaintext_out, progress);
        tw.clear();
        if (st != Status::Ok) return st;
      }
    }
    std::size_t pos = 0;
    while (wire.size() - pos >= kTlsHeaderSize) {
      std::size_t len = 0;
      if (const Status st = record_header(wire.subspan(pos), len); st != Status::Ok) return st;
      if (wire.size() - pos < kTlsHeaderSize + len) break;
      const Status st = consume_ready_record(wire.subspan(pos, kTlsHeaderSize + len), plaintext_out,
                                             progress);
      if (st != Status::Ok) return st;
      pos += kTlsHeaderSize + len;
    }
    if (pos < wire.size()) {
      auto& tw = tls_wire();
      append(tw, wire.subspan(pos));
      release_if_large(tw);
    } else if (!tls_wire_empty()) {
      release_if_large(bufs->tls_wire);
    }
    return Status::Ok;
  }

  // Parses the 64-byte obfuscated2 init from a caller-provided span and keys
  // the ciphers. FakeTLS serves only the secure tag and skips the SHA-256
  // obfuscation replay key (TLS authenticates/deduplicates via ClientHello HMAC).
  Status take_obfuscation_span(std::span<const std::uint8_t> init, bool& progress) {
    if (init.size() < kObfuscationHandshakeSize) return Status::NeedMoreData;
    auto* hs_ptr = std::get_if<std::unique_ptr<HandshakeState>>(&phase);
    if (!hs_ptr || !*hs_ptr) return fail("invalid handshake state");
    auto& hs = *hs_ptr;
    ObfuscationParams params;
    std::optional<crypto::AesCtr> parsed_decryptor;
    const auto st = parse_obfuscation_impl(init, hs->cfg.secret, params, &parsed_decryptor);
    if (st == ObfuscationStatus::NeedMoreData) return Status::NeedMoreData;
    if (st != ObfuscationStatus::Ok) {
      return fail(st == ObfuscationStatus::UnsupportedTag ? "unsupported transport tag"
                                                          : "invalid obfuscation handshake");
    }
    const bool intermediate_ok = raw_obfuscation && hs->cfg.allow_intermediate;
    if (params.tag != ProtoTag::Secure &&
        !(params.tag == ProtoTag::Intermediate && intermediate_ok)) {
      return fail(raw_obfuscation
                      ? "unsupported transport tag for this secret mode"
                      : "unsupported transport tag: only secure/padded-intermediate is served over FakeTLS");
    }
    crypto::AesCtr encryptor(params.encrypt_key, params.encrypt_iv);
    if (raw_obfuscation) {
      replay = std::make_unique<std::array<std::uint8_t, 32>>(
          obfuscation_replay_key(init.first(kObfuscationHandshakeSize)));
    }
    transport_tag = params.tag;
    transport_dc = params.dc_id;
    phase.emplace<RelayState>(std::move(*parsed_decryptor), std::move(encryptor));
    state = State::Ready;
    progress = true;
    return Status::Ok;
  }

  // Parses the 64-byte obfuscated2 init at the front of `stream` and keys the
  // ciphers.
  Status take_obfuscation(bool& progress) {
    if (stream_size() < kObfuscationHandshakeSize) return Status::NeedMoreData;
    auto& strm = stream();
    const Status st = take_obfuscation_span(strm, progress);
    if (st != Status::Ok) return st;
    crypto::secure_zero(std::span<std::uint8_t>(strm).first(kObfuscationHandshakeSize));
    strm.erase(strm.begin(),
               strm.begin() + static_cast<std::ptrdiff_t>(kObfuscationHandshakeSize));
    return Status::Ok;
  }

  template <typename OutVec>
  Status flush_stream(OutVec& plaintext_out, bool& progress) {
    if (state == State::Obfuscation && stream_size() >= kObfuscationHandshakeSize) {
      const Status st = take_obfuscation(progress);
      if (st != Status::Ok && st != Status::NeedMoreData) return st;
    }
    if (state == State::Ready && !stream_empty()) {
      auto& strm = bufs->stream;
      const Status st = decrypt_append(strm, plaintext_out, progress);
      if (st != Status::Ok) return st;
      crypto::secure_zero(strm);
      strm.clear();
      release_if_large(strm);
    }
    return Status::Ok;
  }

  // Raw mode: the init, then AES-CTR ciphertext decrypted straight from `wire`
  // into plaintext_out (no copy of the ciphertext).
  template <typename OutVec>
  Status feed_raw(std::span<const std::uint8_t> wire, OutVec& plaintext_out) {
    bool progress = false;
    if (state == State::Obfuscation) {
      auto& strm = stream();
      const std::size_t take = std::min(kObfuscationHandshakeSize - strm.size(), wire.size());
      append(strm, wire.first(take));
      wire = wire.subspan(take);
      if (strm.size() < kObfuscationHandshakeSize) return Status::NeedMoreData;
      if (const Status st = take_obfuscation(progress); st != Status::Ok) return st;
      release_if_large(strm);
    }
    if (state == State::Ready && !wire.empty()) {
      if (const Status st = decrypt_append(wire, plaintext_out, progress); st != Status::Ok) {
        return st;
      }
    }
    return progress ? Status::Ok : Status::NeedMoreData;
  }

  // Consume every complete TLS record currently buffered. The caller bounds the
  // *residue* after this returns, so a recv() batch can contain many records.
  template <typename OutVec>
  Status consume_tls_records(bool& progress, std::vector<std::uint8_t>& to_client,
                             OutVec& plaintext_out) {
    auto& tw = tls_wire();
    std::size_t pos = 0;
    while (tw.size() - pos >= kTlsHeaderSize) {
      const std::uint8_t type = tw[pos];
      if (!is_tls_version(std::span<const std::uint8_t>(tw).subspan(pos, 3))) {
        return fail("bad TLS record version");
      }
      const std::size_t len = be16(tw, pos + 3);
      if (len == 0 || len > max_record_body) return fail("bad TLS record length");
      if (state == State::ClientHello) {
        auto& hs_state = *std::get<std::unique_ptr<HandshakeState>>(phase);
        if (type != 0x16) return fail("expected TLS ClientHello");
        if (len > hs_state.cfg.max_client_hello) return fail("ClientHello too large");
      }
      if (tw.size() - pos < kTlsHeaderSize + len) break;

      const auto record = std::span<const std::uint8_t>(tw).subspan(pos, kTlsHeaderSize + len);
      if (state == State::ClientHello) {
        auto& hs_state = *std::get<std::unique_ptr<HandshakeState>>(phase);
        const auto hs = validate_client_hello(
            record, hs_state.cfg.secret, hs_state.cfg.clock(),
            hs_state.cfg.enforce_time_skew ? hs_state.cfg.skew_seconds : 0, hs_state.hello);
        if (hs == HelloStatus::ClockSkew) return fail("ClientHello clock skew");
        if (hs == HelloStatus::Unauthenticated) return fail("ClientHello authentication failed");
        if (hs != HelloStatus::Ok) return fail("invalid ClientHello");
        if (hs_state.cfg.expected_server_name &&
            !ascii_iequals(hs_state.hello.server_name, *hs_state.cfg.expected_server_name)) {
          return fail("ClientHello SNI mismatch");
        }
        build_server_hello_into(hs_state.hello, hs_state.cfg.random, hs_state.cfg.server_hello,
                                nullptr, to_client);
        state = State::Obfuscation;
        progress = true;
      } else if (state == State::Ready) {
        const Status st = consume_ready_record(record, plaintext_out, progress);
        if (st == Status::Closed) {
          pos += kTlsHeaderSize + len;
          tw.erase(tw.begin(), tw.begin() + static_cast<std::ptrdiff_t>(pos));
          release_if_large(tw);
          return Status::Closed;
        }
        if (st != Status::Ok) return st;
      } else if (type == 0x15) {
        pos += kTlsHeaderSize + len;
        tw.erase(tw.begin(), tw.begin() + static_cast<std::ptrdiff_t>(pos));
        release_if_large(tw);
        if (const Status fst = flush_stream(plaintext_out, progress); fst != Status::Ok) return fst;
        state = State::Closed;
        return Status::Closed;
      } else if (type == 0x14) {
        if (len != 1 || record[kTlsHeaderSize] != 0x01) {
          return fail("invalid ChangeCipherSpec");
        }
        if (seen_ccs) {
          return fail("duplicate ChangeCipherSpec");
        }
        seen_ccs = true;
      } else if (type == 0x17) {
        auto& strm = stream();
        if (strm.size() + len > max_pending_plaintext + kObfuscationHandshakeSize) {
          return fail("TLS plaintext buffering limit exceeded");
        }
        append(strm, record.subspan(kTlsHeaderSize));
        if (const Status fst = flush_stream(plaintext_out, progress); fst != Status::Ok) return fst;
      } else {
        return fail("unexpected TLS record type");
      }
      pos += kTlsHeaderSize + len;
    }
    if (pos) tw.erase(tw.begin(), tw.begin() + static_cast<std::ptrdiff_t>(pos));
    release_if_large(tw);
    return Status::Ok;
  }
  template <typename OutVec>
  Status feed_impl(std::span<const std::uint8_t> wire, std::vector<std::uint8_t>& to_client,
                   OutVec& plaintext_out) {
    if (state == State::Failed) return Status::ProtocolError;
    if (state == State::Closed) return Status::Closed;
    if (raw_obfuscation) return feed_raw(wire, plaintext_out);

    // Relay hot path: records straight from `wire`, bodies decrypted directly
    // into plaintext_out (see feed_ready).
    if (state == State::Ready && stream_empty()) {
      bool progress = false;
      const Status st = feed_ready(wire, plaintext_out, progress);
      if (st != Status::Ok) return st;
      return progress ? Status::Ok : Status::NeedMoreData;
    }

    // Obfuscation fast path: when no partial bytes are buffered, parse CCS +
    // complete AppData holding the 64-byte init directly from `wire` and
    // decrypt any trailing MTProto bytes straight into plaintext_out without
    // allocating FramingBuffers.
    bool progress = false;
    if (state == State::Obfuscation && tls_wire_empty() && stream_empty()) {
      while (state == State::Obfuscation && wire.size() >= kTlsHeaderSize) {
        std::size_t len = 0;
        if (const Status st = record_header(wire.first(kTlsHeaderSize), len); st != Status::Ok) {
          return st;
        }
        if (wire.size() < kTlsHeaderSize + len) break;
        const auto record = wire.first(kTlsHeaderSize + len);
        const std::uint8_t type = record[0];
        if (type == 0x14) {
          if (len != 1 || record[kTlsHeaderSize] != 0x01) {
            return fail("invalid ChangeCipherSpec");
          }
          if (seen_ccs) {
            return fail("duplicate ChangeCipherSpec");
          }
          seen_ccs = true;
          wire = wire.subspan(kTlsHeaderSize + len);
        } else if (type == 0x17) {
          const auto body = record.subspan(kTlsHeaderSize);
          if (body.size() < kObfuscationHandshakeSize) break;
          if (const Status st =
                  take_obfuscation_span(body.first(kObfuscationHandshakeSize), progress);
              st != Status::Ok) {
            return st;
          }
          if (body.size() > kObfuscationHandshakeSize) {
            if (const Status dst =
                    decrypt_append(body.subspan(kObfuscationHandshakeSize), plaintext_out, progress);
                dst != Status::Ok) {
              return dst;
            }
          }
          wire = wire.subspan(kTlsHeaderSize + len);
          if (!wire.empty()) {
            if (const Status rst = feed_ready(wire, plaintext_out, progress); rst != Status::Ok) {
              return rst;
            }
          }
          return progress ? Status::Ok : Status::NeedMoreData;
        } else if (type == 0x15) {
          state = State::Closed;
          return Status::Closed;
        } else {
          return fail("unexpected TLS record type");
        }
      }
      if (wire.empty()) return progress ? Status::Ok : Status::NeedMoreData;
    }

    // Feed arbitrarily large recv() batches in bounded internal chunks. The
    // aggregate check is on the unconsumed residue after complete records are
    // parsed, never on the caller's input span.
    constexpr std::size_t kChunk = 16 * 1024;
    const auto* hs_ptr = std::get_if<std::unique_ptr<HandshakeState>>(&phase);
    const std::size_t residue_limit =
        (hs_ptr && *hs_ptr ? (*hs_ptr)->cfg.max_client_hello : 0) + max_record_body + kTlsHeaderSize;
    for (std::size_t off = 0; off < wire.size(); off += kChunk) {
      append(tls_wire(), wire.subspan(off, std::min(kChunk, wire.size() - off)));
      const Status st = consume_tls_records(progress, to_client, plaintext_out);
      if (st != Status::Ok) return st;
      if (tls_wire_size() > residue_limit) {
        return fail("TLS record buffering limit exceeded");
      }
      if (!tls_wire_empty()) release_if_large(bufs->tls_wire);
    }

    if (const Status fst = flush_stream(plaintext_out, progress); fst != Status::Ok) return fst;
    return progress ? Status::Ok : Status::NeedMoreData;
  }

  template <typename OutVec>
  Status send_impl(std::span<const std::uint8_t> plaintext, OutVec& to_client,
                   std::size_t* open_record) {
    if (state != State::Ready) return Status::ProtocolError;
    constexpr std::size_t kMaxBody = kFakeTlsServerRecordBody;
    const std::size_t records = plaintext.size() / kMaxBody + (plaintext.size() % kMaxBody != 0);
    const std::size_t available = to_client.max_size() - to_client.size();
    if (plaintext.size() > available || records > (available - plaintext.size()) / kTlsHeaderSize) {
      throw std::length_error("FakeTLS output too large");
    }
    Bytes alias_copy;
    const std::less<const std::uint8_t*> before;
    if (!plaintext.empty() && !to_client.empty() &&
        before(plaintext.data(), to_client.data() + to_client.size()) &&
        before(to_client.data(), plaintext.data() + plaintext.size())) {
      alias_copy.assign(plaintext.begin(), plaintext.end());
      plaintext = alias_copy;
    }

    const std::size_t orig_size = to_client.size();
    const std::size_t orig_open = open_record ? *open_record : kNoOpenRecord;
    bool grew_open = false;
    std::uint8_t orig_open_hi = 0;
    std::uint8_t orig_open_lo = 0;

    auto& relay = std::get<RelayState>(phase);
    if (raw_obfuscation) {
      reserve_growing(to_client, orig_size + plaintext.size());
      try {
        if (open_record) *open_record = kNoOpenRecord;
        to_client.resize(orig_size + plaintext.size());
        relay.encryptor.apply(plaintext, std::span<std::uint8_t>(to_client).subspan(orig_size));
      } catch (...) {
        if (to_client.size() > orig_size) {
          crypto::secure_zero(std::span<std::uint8_t>(to_client).subspan(orig_size));
          to_client.resize(orig_size);
        }
        if (open_record) *open_record = orig_open;
        fail("FakeTLS encryption failure");
        throw;
      }
      return Status::Ok;
    }
    reserve_growing(to_client, orig_size + plaintext.size() + records * kTlsHeaderSize);
    try {
      std::size_t off = 0;
      if (const std::size_t room = open_record_room(to_client, open_record, kMaxBody);
          room != 0 && !plaintext.empty()) {
        const std::size_t n = std::min(room, plaintext.size());
        orig_open_hi = to_client[orig_open + 3];
        orig_open_lo = to_client[orig_open + 4];
        const std::size_t body_offset = to_client.size();
        to_client.resize(body_offset + n);
        relay.encryptor.apply(plaintext.first(n),
                              std::span<std::uint8_t>(to_client).subspan(body_offset, n));
        grow_open_record(to_client, *open_record, n);
        grew_open = true;
        off = n;
      }
      while (off < plaintext.size()) {
        const std::size_t n = std::min(kMaxBody, plaintext.size() - off);
        const std::size_t hdr_offset = to_client.size();
        if (open_record) *open_record = hdr_offset;
        to_client.resize(hdr_offset + kTlsHeaderSize + n);
        std::uint8_t* const hdr = to_client.data() + hdr_offset;
        hdr[0] = 0x17;
        hdr[1] = 0x03;
        hdr[2] = 0x03;
        hdr[3] = static_cast<std::uint8_t>(n >> 8);
        hdr[4] = static_cast<std::uint8_t>(n);
        relay.encryptor.apply(plaintext.subspan(off, n),
                              std::span<std::uint8_t>(hdr + kTlsHeaderSize, n));
        off += n;
      }
    } catch (...) {
      if (to_client.size() > orig_size) {
        crypto::secure_zero(std::span<std::uint8_t>(to_client).subspan(orig_size));
        to_client.resize(orig_size);
      }
      if (grew_open) {
        to_client[orig_open + 3] = orig_open_hi;
        to_client[orig_open + 4] = orig_open_lo;
      }
      if (open_record) *open_record = orig_open;
      fail("FakeTLS encryption failure");
      throw;
    }
    return Status::Ok;
  }

  template <typename OutVec>
  Status send_transport_message_impl(ProtoTag tag, std::span<const std::uint8_t> payload,
                                     OutVec& to_client, const RandomFn& random,
                                     std::size_t* open_record) {
    // Same validation order and messages as encode_transport_message() + send().
    if (tag == ProtoTag::Abridged) throw std::invalid_argument("abridged transport is not supported");
    if (payload.empty() || payload.size() % 4 != 0) {
      throw std::invalid_argument("transport payload must be non-empty and 4-byte aligned");
    }
    if (state != State::Ready) return Status::ProtocolError;

    std::size_t padding = 0;
    std::array<std::uint8_t, kSecureMaxPadding> pad;
    if (tag == ProtoTag::Secure && random) {
      std::uint8_t r = 0;
      random(std::span<std::uint8_t>(&r, 1));
      padding = r % (secure_padding_limit(payload.size(), secure_max_padding) + 1);
      if (padding) random(std::span<std::uint8_t>(pad).first(padding));
    }

    if (payload.size() > 0x7fffffffu - padding) {
      throw std::length_error("transport frame exceeds 31-bit length limit");
    }

    Bytes alias_copy;
    const std::less<const std::uint8_t*> before;
    if (!to_client.empty() && before(payload.data(), to_client.data() + to_client.size()) &&
        before(to_client.data(), payload.data() + payload.size())) {
      alias_copy.assign(payload.begin(), payload.end());
      payload = alias_copy;
    }

    const std::size_t frame_size = 4 + payload.size() + padding;
    constexpr std::size_t kMaxBody = kFakeTlsServerRecordBody;
    const std::size_t records = frame_size / kMaxBody + (frame_size % kMaxBody != 0);
    const std::size_t available = to_client.max_size() - to_client.size();
    if (frame_size > available || records > (available - frame_size) / kTlsHeaderSize) {
      throw std::length_error("FakeTLS output too large");
    }

    const std::size_t orig_size = to_client.size();
    const std::size_t orig_open = open_record ? *open_record : kNoOpenRecord;
    bool grew_open = false;
    std::uint8_t orig_open_hi = 0;
    std::uint8_t orig_open_lo = 0;

    reserve_growing(to_client, orig_size + frame_size +
                                   (raw_obfuscation ? std::size_t{0} : records * kTlsHeaderSize));

    auto& relay = std::get<RelayState>(phase);
    // Single-pass encryption directly from [u32 len][payload][padding] into
    // `to_client` (zero-copy; with UninitBytes also zero-memset).
    const std::array<std::uint8_t, 4> length_bytes{
        static_cast<std::uint8_t>(payload.size() + padding),
        static_cast<std::uint8_t>((payload.size() + padding) >> 8),
        static_cast<std::uint8_t>((payload.size() + padding) >> 16),
        static_cast<std::uint8_t>((payload.size() + padding) >> 24)};
    const auto encrypt_frame_range = [&](std::size_t begin, std::size_t count) {
      const std::size_t len_end = length_bytes.size();
      const std::size_t payload_end = len_end + payload.size();
      const std::size_t frame_end = payload_end + padding;
      std::size_t pos = begin;
      std::size_t remaining = count;
      const std::size_t out_start = to_client.size();
      to_client.resize(out_start + count);
      // For a small, unsplit frame one CTR call costs less than separate
      // updates for the length, payload and padding.
      if (count == frame_size && payload.size() <= 256) {
        auto body = std::span<std::uint8_t>(to_client).subspan(out_start);
        std::memcpy(body.data(), length_bytes.data(), len_end);
        std::memcpy(body.data() + len_end, payload.data(), payload.size());
        if (padding) std::memcpy(body.data() + payload_end, pad.data(), padding);
        relay.encryptor.apply(body, body);
        return;
      }
      std::size_t dst_off = 0;
      while (remaining != 0 && pos < frame_end) {
        std::span<const std::uint8_t> src;
        if (pos < len_end) {
          const std::size_t take = std::min(remaining, len_end - pos);
          src = std::span<const std::uint8_t>(length_bytes).subspan(pos, take);
        } else if (pos < payload_end) {
          const std::size_t take = std::min(remaining, payload_end - pos);
          src = payload.subspan(pos - len_end, take);
        } else {
          const std::size_t take = std::min(remaining, frame_end - pos);
          src = std::span<const std::uint8_t>(pad).subspan(pos - payload_end, take);
        }
        relay.encryptor.apply(
            src, std::span<std::uint8_t>(to_client).subspan(out_start + dst_off, src.size()));
        pos += src.size();
        dst_off += src.size();
        remaining -= src.size();
      }
    };

    try {
      if (raw_obfuscation) {
        if (open_record) *open_record = kNoOpenRecord;
        encrypt_frame_range(0, frame_size);
        return Status::Ok;
      }
      std::size_t off = 0;
      if (const std::size_t room = open_record_room(to_client, open_record, kMaxBody); room != 0) {
        const std::size_t n = std::min(room, frame_size);
        orig_open_hi = to_client[orig_open + 3];
        orig_open_lo = to_client[orig_open + 4];
        encrypt_frame_range(0, n);
        grow_open_record(to_client, *open_record, n);
        grew_open = true;
        off = n;
      }
      while (off < frame_size) {
        const std::size_t n = std::min(kMaxBody, frame_size - off);
        const std::size_t hdr_offset = to_client.size();
        if (open_record) *open_record = hdr_offset;
        to_client.resize(hdr_offset + kTlsHeaderSize);
        std::uint8_t* const hdr = to_client.data() + hdr_offset;
        hdr[0] = 0x17;
        hdr[1] = 0x03;
        hdr[2] = 0x03;
        hdr[3] = static_cast<std::uint8_t>(n >> 8);
        hdr[4] = static_cast<std::uint8_t>(n);
        encrypt_frame_range(off, n);
        off += n;
      }
    } catch (...) {
      if (to_client.size() > orig_size) {
        crypto::secure_zero(std::span<std::uint8_t>(to_client).subspan(orig_size));
        to_client.resize(orig_size);
      }
      if (grew_open) {
        to_client[orig_open + 3] = orig_open_hi;
        to_client[orig_open + 4] = orig_open_lo;
      }
      if (open_record) *open_record = orig_open;
      fail("FakeTLS encryption failure");
      throw;
    }
    return Status::Ok;
  }
};

FakeTlsConnection::FakeTlsConnection(Config config) {
  struct ConfigCleaner {
    Config& cfg;
    ~ConfigCleaner() { crypto::secure_zero(cfg.secret); }
  } cleaner{config};
  if (!config.random) throw std::invalid_argument("FakeTlsConnection requires a random source");
  if (!config.clock) config.clock = &system_now;
  impl_ = std::make_unique<Impl>();
  impl_->max_record_body = static_cast<std::uint32_t>(config.max_record_body);
  impl_->max_pending_plaintext = static_cast<std::uint32_t>(config.max_pending_plaintext);
  impl_->secure_max_padding = static_cast<std::uint32_t>(config.secure_max_padding);
  impl_->raw_obfuscation = config.raw_obfuscation;
  if (impl_->raw_obfuscation) impl_->state = State::Obfuscation;
  impl_->phase.emplace<std::unique_ptr<Impl::HandshakeState>>(
      std::make_unique<Impl::HandshakeState>(std::move(config)));
}

FakeTlsConnection::~FakeTlsConnection() = default;
FakeTlsConnection::FakeTlsConnection(FakeTlsConnection&&) noexcept = default;
FakeTlsConnection& FakeTlsConnection::operator=(FakeTlsConnection&&) noexcept = default;

Status FakeTlsConnection::feed(std::span<const std::uint8_t> wire,
                               std::vector<std::uint8_t>& to_client,
                               std::vector<std::uint8_t>& plaintext_out) {
  return impl_->feed_impl(wire, to_client, plaintext_out);
}

Status FakeTlsConnection::feed(std::span<const std::uint8_t> wire,
                               std::vector<std::uint8_t>& to_client,
                               UninitBytes& plaintext_out) {
  return impl_->feed_impl(wire, to_client, plaintext_out);
}

Status FakeTlsConnection::accept_validated_hello(ClientHelloInfo info,
                                                 std::vector<std::uint8_t>& to_client,
                                                 const crypto::HmacSha256Key* hmac_key) {
  auto& s = *impl_;
  if (s.state != State::ClientHello) return Status::ProtocolError;
  auto& hs = *std::get<std::unique_ptr<Impl::HandshakeState>>(s.phase);
  if (hs.cfg.expected_server_name &&
      !ascii_iequals(info.server_name, *hs.cfg.expected_server_name)) {
    return s.fail("ClientHello SNI mismatch");
  }
  hs.hello = std::move(info);
  build_server_hello_into(hs.hello, hs.cfg.random, hs.cfg.server_hello, hmac_key, to_client);
  s.state = State::Obfuscation;
  return Status::Ok;
}

Status FakeTlsConnection::send(std::span<const std::uint8_t> plaintext,
                               std::vector<std::uint8_t>& to_client, std::size_t* open_record) {
  return impl_->send_impl(plaintext, to_client, open_record);
}

Status FakeTlsConnection::send(std::span<const std::uint8_t> plaintext, UninitBytes& to_client,
                               std::size_t* open_record) {
  return impl_->send_impl(plaintext, to_client, open_record);
}

Status FakeTlsConnection::send_transport_message(ProtoTag tag,
                                                 std::span<const std::uint8_t> payload,
                                                 std::vector<std::uint8_t>& to_client,
                                                 const RandomFn& random,
                                                 std::size_t* open_record) {
  return impl_->send_transport_message_impl(tag, payload, to_client, random, open_record);
}

Status FakeTlsConnection::send_transport_message(ProtoTag tag,
                                                 std::span<const std::uint8_t> payload,
                                                 UninitBytes& to_client, const RandomFn& random,
                                                 std::size_t* open_record) {
  return impl_->send_transport_message_impl(tag, payload, to_client, random, open_record);
}

FakeTlsConnection::State FakeTlsConnection::state() const { return impl_->state; }
ProtoTag FakeTlsConnection::proto_tag() const { return impl_->transport_tag; }
std::int16_t FakeTlsConnection::dc_id() const { return impl_->transport_dc; }
const ClientHelloInfo& FakeTlsConnection::client_hello() const {
  if (const auto* hs = std::get_if<std::unique_ptr<Impl::HandshakeState>>(&impl_->phase);
      hs && *hs) {
    return (*hs)->hello;
  }
  static const ClientHelloInfo kEmpty{};
  return kEmpty;
}
std::array<std::uint8_t, 32> FakeTlsConnection::replay_key() const {
  return impl_->replay ? *impl_->replay : std::array<std::uint8_t, 32>{};
}
std::string_view FakeTlsConnection::error() const {
  return impl_->error ? std::string_view(*impl_->error) : std::string_view{};
}
void FakeTlsConnection::release_idle() {
  if (!impl_) return;
  if (impl_->bufs) {
    if (impl_->bufs->tls_wire.empty() && impl_->bufs->stream.empty()) {
      impl_->bufs.reset();
    } else {
      if (impl_->bufs->tls_wire.empty() && impl_->bufs->tls_wire.capacity() != 0) {
        Bytes().swap(impl_->bufs->tls_wire);
      }
      if (impl_->bufs->stream.empty() && impl_->bufs->stream.capacity() != 0) {
        Bytes().swap(impl_->bufs->stream);
      }
    }
  }
  impl_->replay.reset();
  if (auto* relay = std::get_if<Impl::RelayState>(&impl_->phase)) {
    relay->decryptor.release_idle();
    relay->encryptor.release_idle();
  }
}

std::size_t FakeTlsConnection::retained_bytes() const {
  if (!impl_ || !impl_->bufs) return 0;
  return impl_->bufs->tls_wire.capacity() + impl_->bufs->stream.capacity();
}

}  // namespace mtdd::protocol
