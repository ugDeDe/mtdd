#include "mtdd/protocol.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

#if defined(__x86_64__) || defined(__i386__)
#include <immintrin.h>
#endif

namespace mtdd::protocol {
namespace {

[[noreturn]] void throw_openssl_error(const char* what) {
  std::string msg = std::string("openssl: ") + what;
  const unsigned long err = ERR_get_error();
  if (err != 0) {
    char buf[256]{};
    ERR_error_string_n(err, buf, sizeof(buf));
    msg += ": ";
    msg += buf;
  }
  ERR_clear_error();
  throw std::runtime_error(std::move(msg));
}

bool rand_bytes_chunked(std::span<std::uint8_t> out) {
  constexpr std::size_t kMaxChunk = std::size_t{1} << 30;
  std::size_t off = 0;
  while (off < out.size()) {
    const std::size_t chunk = std::min(out.size() - off, kMaxChunk);
    if (RAND_bytes(out.data() + off, static_cast<int>(chunk)) != 1) {
      return false;
    }
    off += chunk;
  }
  return true;
}

}  // namespace

RandomFn buffered_random() {
  struct Pool {
    std::array<std::uint8_t, 16384> bytes{};
    std::size_t used{16384};
    ~Pool() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
  };
  auto pool = std::make_shared<Pool>();
  return [pool](std::span<std::uint8_t> out) {
    if (out.empty()) return;
    if (out.size() > 4096) {
      if (!rand_bytes_chunked(out)) {
        throw_openssl_error("RAND_bytes failed");
      }
      return;
    }
    if (pool->bytes.size() - pool->used < out.size()) {
      if (!rand_bytes_chunked(pool->bytes)) {
        OPENSSL_cleanse(pool->bytes.data(), pool->bytes.size());
        pool->used = pool->bytes.size();
        throw_openssl_error("RAND_bytes failed");
      }
      pool->used = 0;
    }
    std::memcpy(out.data(), pool->bytes.data() + pool->used, out.size());
    // Served bytes are erased so the block never hands out a value twice.
    OPENSSL_cleanse(pool->bytes.data() + pool->used, out.size());
    pool->used += out.size();
  };
}

RandomFn system_random() {
  return [](std::span<std::uint8_t> out) {
    if (out.empty()) return;
    if (!rand_bytes_chunked(out)) {
      throw_openssl_error("RAND_bytes failed");
    }
  };
}

namespace crypto {
namespace {

[[noreturn]] void fail(const char* what) { throw_openssl_error(what); }

int update_size(std::size_t size, std::size_t headroom = 0) {
  if (size > static_cast<std::size_t>(std::numeric_limits<int>::max()) - headroom)
    throw std::length_error("AES update exceeds EVP int size limit");
  return static_cast<int>(size);
}

// Explicitly fetched algorithms. The legacy EVP_sha256()/EVP_aes_256_ctr()
// handles make OpenSSL 3 look the implementation up again on every init,
// which costs as much as hashing a short message. A failed fetch clears the
// error queue and falls back to the legacy handle, so behavior never depends
// on the provider setup.
const EVP_MD* sha256_md() {
  static const EVP_MD* const md = [] {
    const EVP_MD* fetched = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    if (fetched != nullptr) return fetched;
    ERR_clear_error();
    return EVP_sha256();
  }();
  return md;
}

const EVP_MD* sha1_md() {
  static const EVP_MD* const md = [] {
    const EVP_MD* fetched = EVP_MD_fetch(nullptr, "SHA1", nullptr);
    if (fetched != nullptr) return fetched;
    ERR_clear_error();
    return EVP_sha1();
  }();
  return md;
}

const EVP_MD* md5_md() {
  static const EVP_MD* const md = [] {
    const EVP_MD* fetched = EVP_MD_fetch(nullptr, "MD5", nullptr);
    if (fetched != nullptr) return fetched;
    ERR_clear_error();
    return EVP_md5();
  }();
  return md;
}

const EVP_CIPHER* aes_256_ctr_cipher() {
  static const EVP_CIPHER* const cipher = [] {
    const EVP_CIPHER* fetched = EVP_CIPHER_fetch(nullptr, "AES-256-CTR", nullptr);
    if (fetched != nullptr) return fetched;
    ERR_clear_error();
    return EVP_aes_256_ctr();
  }();
  return cipher;
}

const EVP_CIPHER* aes_256_cbc_cipher() {
  static const EVP_CIPHER* const cipher = [] {
    const EVP_CIPHER* fetched = EVP_CIPHER_fetch(nullptr, "AES-256-CBC", nullptr);
    if (fetched != nullptr) return fetched;
    ERR_clear_error();
    return EVP_aes_256_cbc();
  }();
  return cipher;
}

// One digest context per thread, reused by sha256/sha1/md5/HMAC so hot-path
// hashing and MAC verification perform zero heap allocations.
EVP_MD_CTX* scratch_md_ctx() {
  struct Holder {
    EVP_MD_CTX* ctx{EVP_MD_CTX_new()};
    ~Holder() { EVP_MD_CTX_free(ctx); }
  };
  thread_local Holder holder;
  if (holder.ctx == nullptr) fail("EVP_MD_CTX_new");
  return holder.ctx;
}

template <std::size_t N>
std::array<std::uint8_t, N> digest_fixed(const EVP_MD* md, std::span<const std::uint8_t> data,
                                         const char* what) {
  EVP_MD_CTX* ctx = scratch_md_ctx();
  std::array<std::uint8_t, N> out{};
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  (data.empty() || EVP_DigestUpdate(ctx, data.data(), data.size()) == 1) &&
                  EVP_DigestFinal_ex(ctx, out.data(), &len) == 1 && len == out.size();
  if (!ok) {
    EVP_MD_CTX_reset(ctx);
    fail(what);
  }
  return out;
}

}  // namespace

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data) {
  return digest_fixed<32>(sha256_md(), data, "sha256");
}

std::array<std::uint8_t, 20> sha1(std::span<const std::uint8_t> data) {
  return digest_fixed<20>(sha1_md(), data, "sha1");
}

std::array<std::uint8_t, 16> md5(std::span<const std::uint8_t> data) {
  return digest_fixed<16>(md5_md(), data, "md5");
}

std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key,
                                         std::span<const std::uint8_t> data) {
  return hmac_sha256(key, {}, data);
}

std::array<std::uint8_t, 32> hmac_sha256(std::span<const std::uint8_t> key,
                                         std::span<const std::uint8_t> prefix,
                                         std::span<const std::uint8_t> data) {
  // RFC 2104 over prefix || data: a key longer than the block is hashed first.
  std::array<std::uint8_t, 32> hashed_key{};
  if (key.size() > 64) {
    hashed_key = sha256(key);
    key = hashed_key;
  }
  std::array<std::uint8_t, 64> ipad{};
  std::array<std::uint8_t, 64> opad{};
  ipad.fill(0x36);
  opad.fill(0x5c);
  for (std::size_t i = 0; i < key.size(); ++i) {
    ipad[i] = static_cast<std::uint8_t>(ipad[i] ^ key[i]);
    opad[i] = static_cast<std::uint8_t>(opad[i] ^ key[i]);
  }
  EVP_MD_CTX* ctx = scratch_md_ctx();
  const EVP_MD* md = sha256_md();
  std::array<std::uint8_t, 32> inner{};
  std::array<std::uint8_t, 32> out{};
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, ipad.data(), ipad.size()) == 1 &&
                  (prefix.empty() || EVP_DigestUpdate(ctx, prefix.data(), prefix.size()) == 1) &&
                  (data.empty() || EVP_DigestUpdate(ctx, data.data(), data.size()) == 1) &&
                  EVP_DigestFinal_ex(ctx, inner.data(), &len) == 1 && len == inner.size() &&
                  EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, opad.data(), opad.size()) == 1 &&
                  EVP_DigestUpdate(ctx, inner.data(), inner.size()) == 1 &&
                  EVP_DigestFinal_ex(ctx, out.data(), &len) == 1 && len == out.size();
  secure_zero(hashed_key);
  secure_zero(ipad);
  secure_zero(opad);
  secure_zero(inner);
  if (!ok) {
    EVP_MD_CTX_reset(ctx);
    fail("hmac");
  }
  return out;
}

HmacSha256Key::HmacSha256Key(std::span<const std::uint8_t, 16> key) : valid_(true) {
  std::copy(key.begin(), key.end(), key_.begin());
  ipad_.fill(0x36);
  opad_.fill(0x5c);
  for (std::size_t i = 0; i < key.size(); ++i) {
    ipad_[i] = static_cast<std::uint8_t>(ipad_[i] ^ key[i]);
    opad_[i] = static_cast<std::uint8_t>(opad_[i] ^ key[i]);
  }
}

HmacSha256Key::~HmacSha256Key() {
  secure_zero(ipad_);
  secure_zero(opad_);
  secure_zero(key_);
  valid_ = false;
}

HmacSha256Key::HmacSha256Key(HmacSha256Key&& other) noexcept
    : ipad_(other.ipad_), opad_(other.opad_), key_(other.key_), valid_(other.valid_) {
  secure_zero(other.ipad_);
  secure_zero(other.opad_);
  secure_zero(other.key_);
  other.valid_ = false;
}

HmacSha256Key& HmacSha256Key::operator=(HmacSha256Key&& other) noexcept {
  if (this != &other) {
    ipad_ = other.ipad_;
    opad_ = other.opad_;
    key_ = other.key_;
    valid_ = other.valid_;
    secure_zero(other.ipad_);
    secure_zero(other.opad_);
    secure_zero(other.key_);
    other.valid_ = false;
  }
  return *this;
}

std::array<std::uint8_t, 32> HmacSha256Key::mac(std::span<const std::uint8_t> data) const {
  return mac(data, {}, {});
}

std::array<std::uint8_t, 32> HmacSha256Key::mac(std::span<const std::uint8_t> a,
                                                std::span<const std::uint8_t> b,
                                                std::span<const std::uint8_t> c) const {
  if (!valid_) fail("hmac key moved-from");
  EVP_MD_CTX* ctx = scratch_md_ctx();
  const EVP_MD* md = sha256_md();
  std::array<std::uint8_t, 32> inner{};
  std::array<std::uint8_t, 32> out{};
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, ipad_.data(), ipad_.size()) == 1 &&
                  (a.empty() || EVP_DigestUpdate(ctx, a.data(), a.size()) == 1) &&
                  (b.empty() || EVP_DigestUpdate(ctx, b.data(), b.size()) == 1) &&
                  (c.empty() || EVP_DigestUpdate(ctx, c.data(), c.size()) == 1) &&
                  EVP_DigestFinal_ex(ctx, inner.data(), &len) == 1 && len == inner.size() &&
                  EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, opad_.data(), opad_.size()) == 1 &&
                  EVP_DigestUpdate(ctx, inner.data(), inner.size()) == 1 &&
                  EVP_DigestFinal_ex(ctx, out.data(), &len) == 1 && len == out.size();
  secure_zero(inner);
  if (!ok) {
    EVP_MD_CTX_reset(ctx);
    fail("hmac");
  }
  return out;
}

namespace {

constexpr std::uint32_t kCrc32Poly = 0xedb88320u;

using Crc32Table = std::array<std::array<std::uint32_t, 256>, 8>;

const Crc32Table& crc32_table() {
  static constexpr Crc32Table table = [] {
    Crc32Table t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
      std::uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1u) ? (kCrc32Poly ^ (c >> 1u)) : (c >> 1u);
      t[0][i] = c;
    }
    for (std::size_t slice = 1; slice < t.size(); ++slice) {
      for (std::size_t i = 0; i < 256; ++i) {
        const auto c = t[slice - 1][i];
        t[slice][i] = t[0][c & 0xffu] ^ (c >> 8u);
      }
    }
    return t;
  }();
  return table;
}

std::uint32_t crc32_portable_impl(std::span<const std::uint8_t> data) {
  const auto& table = crc32_table();
  std::uint32_t c = 0xffffffffu;
  // Slicing-by-8, with explicit little-endian byte assembly: no host-endian,
  // alignment or aliasing dependency, and never read beyond the span's tail.
  while (data.size() >= 8) {
    c ^= static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8u) |
         (static_cast<std::uint32_t>(data[2]) << 16u) |
         (static_cast<std::uint32_t>(data[3]) << 24u);
    c = table[7][c & 0xffu] ^ table[6][(c >> 8u) & 0xffu] ^
        table[5][(c >> 16u) & 0xffu] ^ table[4][c >> 24u] ^
        table[3][data[4]] ^ table[2][data[5]] ^ table[1][data[6]] ^ table[0][data[7]];
    data = data.subspan(8);
  }
  for (auto b : data) c = table[0][(c ^ b) & 0xffu] ^ (c >> 8u);
  return c ^ 0xffffffffu;
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_PCLMUL_CRC32 1

__attribute__((target("pclmul,sse4.1"))) inline __m128i crc32_fold128(
    __m128i x, __m128i k, __m128i data_block) noexcept {
  const __m128i lo = _mm_clmulepi64_si128(x, k, 0x00);
  const __m128i hi = _mm_clmulepi64_si128(x, k, 0x11);
  return _mm_xor_si128(_mm_xor_si128(lo, hi), data_block);
}

// Reflected IEEE 802.3 CRC-32 (0xEDB88320) via PCLMULQDQ folding + Barrett
// reduction (Intel whitepaper "Fast CRC Computation for Generic Polynomials
// Using PCLMULQDQ Instruction"). Precondition: data.size() >= 64.
__attribute__((target("pclmul,sse4.1"))) std::uint32_t crc32_pclmul(
    std::span<const std::uint8_t> data) {
  const std::uint8_t* const p = data.data();
  const std::size_t n = data.size();

  __m128i x0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
  __m128i x1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16));
  __m128i x2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 32));
  __m128i x3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 48));
  x0 = _mm_xor_si128(x0, _mm_set_epi64x(0LL, 0xffffffffLL));

  // 512-bit fold: lo = reflect(x^544 mod P, 32)<<1, hi = reflect(x^480 mod P, 32)<<1.
  const __m128i k512 = _mm_set_epi64x(0x1c6e41596LL, 0x154442bd4LL);
  std::size_t off = 64;
  while (n - off >= 64) {
    x0 = crc32_fold128(x0, k512, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off)));
    x1 = crc32_fold128(x1, k512, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off + 16)));
    x2 = crc32_fold128(x2, k512, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off + 32)));
    x3 = crc32_fold128(x3, k512, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off + 48)));
    off += 64;
  }

  // 128-bit fold: lo = reflect(x^160 mod P, 32)<<1, hi = reflect(x^96 mod P, 32)<<1.
  const __m128i k128 = _mm_set_epi64x(0x0ccaa009eLL, 0x1751997d0LL);
  x1 = crc32_fold128(x0, k128, x1);
  x2 = crc32_fold128(x1, k128, x2);
  x3 = crc32_fold128(x2, k128, x3);

  while (n - off >= 16) {
    x3 = crc32_fold128(x3, k128, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off)));
    off += 16;
  }

  // Fold 128 bits -> 64 bits (96-bit then 64-bit constants).
  const __m128i mask32 = _mm_set_epi64x(0LL, 0xffffffffLL);
  __m128i t = _mm_xor_si128(_mm_clmulepi64_si128(x3, k128, 0x10), _mm_srli_si128(x3, 8));
  const __m128i k64 = _mm_set_epi64x(0LL, 0x163cd6124LL);
  t = _mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(t, mask32), k64, 0x00),
                    _mm_srli_si128(t, 4));

  // Barrett reduction 64 bits -> 32 bits: lo = mu_ref, hi = P_ref.
  const __m128i kbar = _mm_set_epi64x(0x1db710641LL, 0x1f7011641LL);
  const __m128i q = _mm_and_si128(_mm_clmulepi64_si128(_mm_and_si128(t, mask32), kbar, 0x00),
                                  mask32);
  const __m128i r = _mm_xor_si128(_mm_clmulepi64_si128(q, kbar, 0x10), t);
  std::uint32_t crc = static_cast<std::uint32_t>(_mm_extract_epi32(r, 1));

  // Finish remaining 0..15 tail bytes.
  const auto& table = crc32_table();
  for (std::size_t i = off; i < n; ++i) {
    crc = table[0][(crc ^ p[i]) & 0xffu] ^ (crc >> 8u);
  }
  return crc ^ 0xffffffffu;
}

bool cpu_has_pclmul_sse41() {
  static const bool supported =
      (__builtin_cpu_supports("pclmul") != 0) && (__builtin_cpu_supports("sse4.1") != 0);
  return supported;
}
#else
#define MTDD_HAVE_PCLMUL_CRC32 0
#endif

}  // namespace

std::uint32_t crc32(std::span<const std::uint8_t> data) {
  // IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320), as used by MTProxy RPC.
#if MTDD_HAVE_PCLMUL_CRC32
  if (data.size() >= 64 && cpu_has_pclmul_sse41()) return crc32_pclmul(data);
#endif
  return crc32_portable_impl(data);
}

bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
  if (a.size() != b.size()) return false;
  if (a.empty()) return true;
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void secure_zero(std::span<std::uint8_t> data) {
  if (!data.empty()) OPENSSL_cleanse(data.data(), data.size());
}

void secure_zero(void* data, std::size_t size) {
  if (size) OPENSSL_cleanse(data, size);
}

namespace {

// Constant-time Curve25519 fixed-base scalar multiplication over F_(2^255 - 19)
// using 5-limb radix-2^51 arithmetic and a precomputed 32x8 radix-16 basepoint
// table (ref10 comb method), followed by Edwards-to-Montgomery conversion
// u = (Z + Y) / (Z - Y) mod (2^255 - 19).
constexpr std::uint64_t kMask51 = (std::uint64_t{1} << 51) - 1;
constexpr std::uint64_t kTwoP0 = (std::uint64_t{2} << 51) - 38;
constexpr std::uint64_t kTwoP1 = (std::uint64_t{2} << 51) - 2;

#if defined(__SIZEOF_INT128__)
__extension__ using u128 = unsigned __int128;

inline u128 mul64(std::uint64_t a, std::uint64_t b) noexcept {
  return static_cast<u128>(a) * static_cast<u128>(b);
}
inline std::uint64_t u128_lo51(u128 v) noexcept {
  return static_cast<std::uint64_t>(v) & kMask51;
}
inline std::uint64_t u128_shr51(u128 v) noexcept {
  return static_cast<std::uint64_t>(v >> 51);
}
#else
struct u128 {
  std::uint64_t lo{0};
  std::uint64_t hi{0};
  u128& operator+=(const u128& o) noexcept {
    const std::uint64_t nlo = lo + o.lo;
    hi += o.hi + (nlo < lo ? 1u : 0u);
    lo = nlo;
    return *this;
  }
  u128& operator+=(std::uint64_t v) noexcept {
    const std::uint64_t nlo = lo + v;
    hi += (nlo < lo ? 1u : 0u);
    lo = nlo;
    return *this;
  }
};

inline u128 mul64(std::uint64_t a, std::uint64_t b) noexcept {
  const std::uint64_t a0 = a & 0xffffffffu;
  const std::uint64_t a1 = a >> 32;
  const std::uint64_t b0 = b & 0xffffffffu;
  const std::uint64_t b1 = b >> 32;
  const std::uint64_t p00 = a0 * b0;
  const std::uint64_t p01 = a0 * b1;
  const std::uint64_t p10 = a1 * b0;
  const std::uint64_t p11 = a1 * b1;
  const std::uint64_t mid = (p00 >> 32) + (p01 & 0xffffffffu) + (p10 & 0xffffffffu);
  return u128{(p00 & 0xffffffffu) | (mid << 32), p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32)};
}
inline std::uint64_t u128_lo51(u128 v) noexcept { return v.lo & kMask51; }
inline std::uint64_t u128_shr51(u128 v) noexcept { return (v.lo >> 51) | (v.hi << 13); }
#endif

struct Fe {
  std::array<std::uint64_t, 5> v{};
};

inline Fe fe_zero() noexcept { return Fe{{0, 0, 0, 0, 0}}; }
inline Fe fe_one() noexcept { return Fe{{1, 0, 0, 0, 0}}; }

inline void fe_reduce(Fe& x) noexcept {
  std::uint64_t c = x.v[0] >> 51;
  x.v[0] &= kMask51;
  x.v[1] += c;
  c = x.v[1] >> 51;
  x.v[1] &= kMask51;
  x.v[2] += c;
  c = x.v[2] >> 51;
  x.v[2] &= kMask51;
  x.v[3] += c;
  c = x.v[3] >> 51;
  x.v[3] &= kMask51;
  x.v[4] += c;
  c = x.v[4] >> 51;
  x.v[4] &= kMask51;
  x.v[0] += c * 19;
}

inline Fe fe_add(const Fe& a, const Fe& b) noexcept {
  Fe r{{a.v[0] + b.v[0], a.v[1] + b.v[1], a.v[2] + b.v[2], a.v[3] + b.v[3], a.v[4] + b.v[4]}};
  fe_reduce(r);
  return r;
}

inline Fe fe_sub(const Fe& a, const Fe& b) noexcept {
  Fe r{{a.v[0] + kTwoP0 - b.v[0], a.v[1] + kTwoP1 - b.v[1], a.v[2] + kTwoP1 - b.v[2],
        a.v[3] + kTwoP1 - b.v[3], a.v[4] + kTwoP1 - b.v[4]}};
  fe_reduce(r);
  return r;
}

inline Fe fe_neg(const Fe& a) noexcept { return fe_sub(fe_zero(), a); }

inline Fe fe_mul(const Fe& a, const Fe& b) noexcept {
  const std::uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
  const std::uint64_t b0 = b.v[0], b1 = b.v[1], b2 = b.v[2], b3 = b.v[3], b4 = b.v[4];
  const std::uint64_t b1_19 = b1 * 19;
  const std::uint64_t b2_19 = b2 * 19;
  const std::uint64_t b3_19 = b3 * 19;
  const std::uint64_t b4_19 = b4 * 19;

  u128 t0 = mul64(a0, b0);
  t0 += mul64(a1, b4_19);
  t0 += mul64(a2, b3_19);
  t0 += mul64(a3, b2_19);
  t0 += mul64(a4, b1_19);

  u128 t1 = mul64(a0, b1);
  t1 += mul64(a1, b0);
  t1 += mul64(a2, b4_19);
  t1 += mul64(a3, b3_19);
  t1 += mul64(a4, b2_19);

  u128 t2 = mul64(a0, b2);
  t2 += mul64(a1, b1);
  t2 += mul64(a2, b0);
  t2 += mul64(a3, b4_19);
  t2 += mul64(a4, b3_19);

  u128 t3 = mul64(a0, b3);
  t3 += mul64(a1, b2);
  t3 += mul64(a2, b1);
  t3 += mul64(a3, b0);
  t3 += mul64(a4, b4_19);

  u128 t4 = mul64(a0, b4);
  t4 += mul64(a1, b3);
  t4 += mul64(a2, b2);
  t4 += mul64(a3, b1);
  t4 += mul64(a4, b0);

  Fe r{};
  r.v[0] = u128_lo51(t0);
  t1 += u128_shr51(t0);
  r.v[1] = u128_lo51(t1);
  t2 += u128_shr51(t1);
  r.v[2] = u128_lo51(t2);
  t3 += u128_shr51(t2);
  r.v[3] = u128_lo51(t3);
  t4 += u128_shr51(t3);
  r.v[4] = u128_lo51(t4);
  std::uint64_t c = u128_shr51(t4) * 19;
  r.v[0] += c;
  c = r.v[0] >> 51;
  r.v[0] &= kMask51;
  r.v[1] += c;
  return r;
}

inline Fe fe_sq(const Fe& a) noexcept {
  const std::uint64_t a0 = a.v[0], a1 = a.v[1], a2 = a.v[2], a3 = a.v[3], a4 = a.v[4];
  const std::uint64_t a0_2 = a0 * 2;
  const std::uint64_t a1_2 = a1 * 2;
  const std::uint64_t a1_38 = a1 * 38;
  const std::uint64_t a2_38 = a2 * 38;
  const std::uint64_t a3_19 = a3 * 19;
  const std::uint64_t a3_38 = a3 * 38;
  const std::uint64_t a4_19 = a4 * 19;

  u128 t0 = mul64(a0, a0);
  t0 += mul64(a1_38, a4);
  t0 += mul64(a2_38, a3);

  u128 t1 = mul64(a0_2, a1);
  t1 += mul64(a2_38, a4);
  t1 += mul64(a3_19, a3);

  u128 t2 = mul64(a0_2, a2);
  t2 += mul64(a1, a1);
  t2 += mul64(a3_38, a4);

  u128 t3 = mul64(a0_2, a3);
  t3 += mul64(a1_2, a2);
  t3 += mul64(a4_19, a4);

  u128 t4 = mul64(a0_2, a4);
  t4 += mul64(a1_2, a3);
  t4 += mul64(a2, a2);

  Fe r{};
  r.v[0] = u128_lo51(t0);
  t1 += u128_shr51(t0);
  r.v[1] = u128_lo51(t1);
  t2 += u128_shr51(t1);
  r.v[2] = u128_lo51(t2);
  t3 += u128_shr51(t2);
  r.v[3] = u128_lo51(t3);
  t4 += u128_shr51(t3);
  r.v[4] = u128_lo51(t4);
  std::uint64_t c = u128_shr51(t4) * 19;
  r.v[0] += c;
  c = r.v[0] >> 51;
  r.v[0] &= kMask51;
  r.v[1] += c;
  return r;
}

inline Fe fe_sq2(const Fe& a) noexcept {
  const Fe s = fe_sq(a);
  return fe_add(s, s);
}

inline Fe fe_sq_n(Fe x, int count) noexcept {
  for (int i = 0; i < count; ++i) x = fe_sq(x);
  return x;
}

// Computes z^(p - 2) = z^(2^255 - 21) mod p (maps 0 -> 0).
Fe fe_invert(const Fe& z) noexcept {
  const Fe z2 = fe_sq(z);
  const Fe z9 = fe_mul(fe_sq_n(z2, 2), z);
  const Fe z11 = fe_mul(z9, z2);
  const Fe z_5_0 = fe_mul(fe_sq(z11), z9);
  const Fe z_10_0 = fe_mul(fe_sq_n(z_5_0, 5), z_5_0);
  const Fe z_20_0 = fe_mul(fe_sq_n(z_10_0, 10), z_10_0);
  const Fe z_40_0 = fe_mul(fe_sq_n(z_20_0, 20), z_20_0);
  const Fe z_50_0 = fe_mul(fe_sq_n(z_40_0, 10), z_10_0);
  const Fe z_100_0 = fe_mul(fe_sq_n(z_50_0, 50), z_50_0);
  const Fe z_200_0 = fe_mul(fe_sq_n(z_100_0, 100), z_100_0);
  const Fe z_250_0 = fe_mul(fe_sq_n(z_200_0, 50), z_50_0);
  return fe_mul(fe_sq_n(z_250_0, 5), z11);
}

std::array<std::uint8_t, 32> fe_tobytes(const Fe& h) noexcept {
  std::uint64_t t[5] = {h.v[0], h.v[1], h.v[2], h.v[3], h.v[4]};
  for (int pass = 0; pass < 2; ++pass) {
    std::uint64_t c = t[0] >> 51;
    t[0] &= kMask51;
    t[1] += c;
    c = t[1] >> 51;
    t[1] &= kMask51;
    t[2] += c;
    c = t[2] >> 51;
    t[2] &= kMask51;
    t[3] += c;
    c = t[3] >> 51;
    t[3] &= kMask51;
    t[4] += c;
    c = t[4] >> 51;
    t[4] &= kMask51;
    t[0] += c * 19;
  }
  // Canonical constant-time reduction mod p = 2^255 - 19: q == 1 iff T >= p.
  std::uint64_t q = (t[0] + 19) >> 51;
  q = (t[1] + q) >> 51;
  q = (t[2] + q) >> 51;
  q = (t[3] + q) >> 51;
  q = (t[4] + q) >> 51;
  t[0] += 19 * q;
  std::uint64_t c = t[0] >> 51;
  t[0] &= kMask51;
  t[1] += c;
  c = t[1] >> 51;
  t[1] &= kMask51;
  t[2] += c;
  c = t[2] >> 51;
  t[2] &= kMask51;
  t[3] += c;
  c = t[3] >> 51;
  t[3] &= kMask51;
  t[4] = (t[4] + c) & kMask51;

  const std::array<std::uint64_t, 4> words{
      t[0] | (t[1] << 51),
      (t[1] >> 13) | (t[2] << 38),
      (t[2] >> 26) | (t[3] << 25),
      (t[3] >> 39) | (t[4] << 12),
  };
  std::array<std::uint8_t, 32> out{};
  for (std::size_t i = 0; i < 4; ++i) {
    for (std::size_t b = 0; b < 8; ++b) {
      out[i * 8 + b] = static_cast<std::uint8_t>(words[i] >> (8 * b));
    }
  }
  return out;
}

struct GeP2 {
  Fe X, Y, Z;
};
struct GeP3 {
  Fe X, Y, Z, T;
};
struct GeP1P1 {
  Fe X, Y, Z, T;
};
struct GePrecomp {
  Fe y_plus_x, y_minus_x, xy2d;
};
struct GeCached {
  Fe Y_plus_X, Y_minus_X, Z, T2d;
};

inline GeP2 ge_p1p1_to_p2(const GeP1P1& r) noexcept {
  return GeP2{fe_mul(r.X, r.T), fe_mul(r.Y, r.Z), fe_mul(r.Z, r.T)};
}

inline GeP3 ge_p1p1_to_p3(const GeP1P1& r) noexcept {
  return GeP3{fe_mul(r.X, r.T), fe_mul(r.Y, r.Z), fe_mul(r.Z, r.T), fe_mul(r.X, r.Y)};
}

inline GeP2 ge_p3_to_p2(const GeP3& p) noexcept { return GeP2{p.X, p.Y, p.Z}; }

inline GeP1P1 ge_p2_dbl(const GeP2& p) noexcept {
  const Fe xx = fe_sq(p.X);
  const Fe yy = fe_sq(p.Y);
  const Fe b = fe_sq2(p.Z);
  const Fe t0 = fe_sq(fe_add(p.X, p.Y));
  const Fe yy_plus_xx = fe_add(yy, xx);
  const Fe yy_minus_xx = fe_sub(yy, xx);
  return GeP1P1{fe_sub(t0, yy_plus_xx), yy_plus_xx, yy_minus_xx, fe_sub(b, yy_minus_xx)};
}

inline GeP1P1 ge_add(const GeP3& p, const GeCached& q) noexcept {
  const Fe a = fe_mul(fe_add(p.Y, p.X), q.Y_plus_X);
  const Fe b = fe_mul(fe_sub(p.Y, p.X), q.Y_minus_X);
  const Fe c = fe_mul(q.T2d, p.T);
  const Fe zz = fe_mul(p.Z, q.Z);
  const Fe d_val = fe_add(zz, zz);
  return GeP1P1{fe_sub(a, b), fe_add(a, b), fe_add(d_val, c), fe_sub(d_val, c)};
}

inline GeP1P1 ge_madd(const GeP3& p, const GePrecomp& q) noexcept {
  const Fe a = fe_mul(fe_add(p.Y, p.X), q.y_plus_x);
  const Fe b = fe_mul(fe_sub(p.Y, p.X), q.y_minus_x);
  const Fe c = fe_mul(q.xy2d, p.T);
  const Fe d_val = fe_add(p.Z, p.Z);
  return GeP1P1{fe_sub(a, b), fe_add(a, b), fe_add(d_val, c), fe_sub(d_val, c)};
}

using Ed25519BaseTable = std::array<std::array<GePrecomp, 8>, 32>;

const Ed25519BaseTable& ed25519_base_table() {
  static const Ed25519BaseTable table = [] {
    // Standard Ed25519 basepoint B (RFC 8032 Section 5.1) and 2*d mod (2^255-19).
    constexpr Fe kBx{{0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL,
                      0x1ff60527118feULL, 0x216936d3cd6e5ULL}};
    constexpr Fe kBy{{0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL,
                      0x3333333333333ULL, 0x6666666666666ULL}};
    constexpr Fe kD2{{0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL,
                      0x6738cc7407977ULL, 0x2406d9dc56dffULL}};
    Ed25519BaseTable out{};
    GeP3 bi{kBx, kBy, fe_one(), fe_mul(kBx, kBy)};
    for (std::size_t i = 0; i < 32; ++i) {
      const GeCached bi_cached{fe_add(bi.Y, bi.X), fe_sub(bi.Y, bi.X), bi.Z, fe_mul(bi.T, kD2)};
      GeP3 cur = bi;
      for (std::size_t k = 0; k < 8; ++k) {
        const Fe zinv = fe_invert(cur.Z);
        const Fe x = fe_mul(cur.X, zinv);
        const Fe y = fe_mul(cur.Y, zinv);
        out[i][k] = GePrecomp{fe_add(y, x), fe_sub(y, x), fe_mul(fe_mul(x, y), kD2)};
        if (k < 7) cur = ge_p1p1_to_p3(ge_add(cur, bi_cached));
      }
      if (i < 31) {
        GeP2 p2 = ge_p3_to_p2(bi);
        for (int step = 0; step < 7; ++step) p2 = ge_p1p1_to_p2(ge_p2_dbl(p2));
        bi = ge_p1p1_to_p3(ge_p2_dbl(p2));
      }
    }
    return out;
  }();
  return table;
}

inline std::uint64_t ct_eq_mask(std::uint8_t a, std::uint8_t b) noexcept {
  const std::uint64_t x = static_cast<std::uint64_t>(a ^ b);
  const std::uint64_t is_zero = (x - 1u) >> 63;
  return 0u - is_zero;
}

inline void fe_cmov(Fe& dst, const Fe& src, std::uint64_t mask) noexcept {
  for (std::size_t i = 0; i < 5; ++i) {
    dst.v[i] ^= mask & (dst.v[i] ^ src.v[i]);
  }
}

inline void precomp_cmov(GePrecomp& dst, const GePrecomp& src, std::uint64_t mask) noexcept {
  fe_cmov(dst.y_plus_x, src.y_plus_x, mask);
  fe_cmov(dst.y_minus_x, src.y_minus_x, mask);
  fe_cmov(dst.xy2d, src.xy2d, mask);
}

GePrecomp select_precomp(const Ed25519BaseTable& table, std::size_t pos, std::int8_t b) noexcept {
  const std::uint8_t bu = static_cast<std::uint8_t>(b);
  const std::uint64_t bneg = static_cast<std::uint64_t>(bu >> 7u);
  const std::uint8_t neg_mask_u8 = static_cast<std::uint8_t>(0u - bneg);
  const std::uint8_t babs =
      static_cast<std::uint8_t>((bu ^ neg_mask_u8) + static_cast<std::uint8_t>(bneg));

  GePrecomp t{fe_one(), fe_one(), fe_zero()};
  for (std::uint8_t k = 1; k <= 8; ++k) {
    precomp_cmov(t, table[pos][k - 1], ct_eq_mask(babs, k));
  }
  GePrecomp neg_t{t.y_minus_x, t.y_plus_x, fe_neg(t.xy2d)};
  precomp_cmov(t, neg_t, 0u - bneg);
  secure_zero(&neg_t, sizeof(neg_t));
  return t;
}

}  // namespace

std::array<std::uint8_t, 32> x25519_public_key(std::span<const std::uint8_t, 32> private_key) {
  std::array<std::uint8_t, 32> e{};
  std::memcpy(e.data(), private_key.data(), e.size());
  // RFC 7748 Section 5 scalar clamping.
  e[0] &= 248u;
  e[31] &= 127u;
  e[31] |= 64u;

  std::array<std::int8_t, 64> digits{};
  for (std::size_t i = 0; i < 32; ++i) {
    digits[2 * i] = static_cast<std::int8_t>(e[i] & 0x0fu);
    digits[2 * i + 1] = static_cast<std::int8_t>(e[i] >> 4u);
  }
  std::int32_t carry = 0;
  for (std::size_t i = 0; i < 63; ++i) {
    const std::int32_t val = static_cast<std::int32_t>(digits[i]) + carry;
    carry = (val + 8) >> 4;
    digits[i] = static_cast<std::int8_t>(val - (carry << 4));
  }
  digits[63] = static_cast<std::int8_t>(static_cast<std::int32_t>(digits[63]) + carry);

  const auto& table = ed25519_base_table();
  GeP3 h{fe_zero(), fe_one(), fe_one(), fe_zero()};
  GePrecomp t{};
  for (std::size_t i = 1; i < 64; i += 2) {
    t = select_precomp(table, i / 2, digits[i]);
    h = ge_p1p1_to_p3(ge_madd(h, t));
  }
  GeP2 r = ge_p3_to_p2(h);
  r = ge_p1p1_to_p2(ge_p2_dbl(r));
  r = ge_p1p1_to_p2(ge_p2_dbl(r));
  r = ge_p1p1_to_p2(ge_p2_dbl(r));
  h = ge_p1p1_to_p3(ge_p2_dbl(r));
  for (std::size_t i = 0; i < 64; i += 2) {
    t = select_precomp(table, i / 2, digits[i]);
    h = ge_p1p1_to_p3(ge_madd(h, t));
  }

  // Birational map from twisted Edwards (X:Y:Z) to Montgomery u = (Z + Y) / (Z - Y).
  // When Z == Y (point at infinity), fe_invert(0) == 0 produces u == 0.
  Fe num = fe_add(h.Z, h.Y);
  Fe den = fe_sub(h.Z, h.Y);
  Fe inv_den = fe_invert(den);
  Fe u = fe_mul(num, inv_den);
  const auto out = fe_tobytes(u);

  secure_zero(e);
  secure_zero(digits.data(), digits.size());
  secure_zero(&t, sizeof(t));
  secure_zero(&h, sizeof(h));
  secure_zero(&r, sizeof(r));
  secure_zero(&num, sizeof(num));
  secure_zero(&den, sizeof(den));
  secure_zero(&inv_den, sizeof(inv_den));
  secure_zero(&u, sizeof(u));
  return out;
}

namespace {

// Reflected Castagnoli polynomial, as used by CRC-32C.
constexpr std::uint32_t kCrc32cPoly = 0x82f63b78u;

using Crc32cTable = std::array<std::array<std::uint32_t, 256>, 8>;

const Crc32cTable& crc32c_table() {
  static const Crc32cTable table = [] {
    Crc32cTable t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
      std::uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1u) ? (kCrc32cPoly ^ (c >> 1u)) : (c >> 1u);
      t[0][i] = c;
    }
    for (std::size_t slice = 1; slice < t.size(); ++slice) {
      for (std::size_t i = 0; i < 256; ++i) {
        const auto c = t[slice - 1][i];
        t[slice][i] = t[0][c & 0xffu] ^ (c >> 8u);
      }
    }
    return t;
  }();
  return table;
}

std::uint32_t crc32c_portable_impl(std::span<const std::uint8_t> data) {
  const auto& table = crc32c_table();
  std::uint32_t c = 0xffffffffu;
  // Same shape as crypto::crc32(): explicit little-endian assembly, no
  // host-endian or alignment dependency, never reads past the span's tail.
  while (data.size() >= 8) {
    c ^= static_cast<std::uint32_t>(data[0]) |
         (static_cast<std::uint32_t>(data[1]) << 8u) |
         (static_cast<std::uint32_t>(data[2]) << 16u) |
         (static_cast<std::uint32_t>(data[3]) << 24u);
    c = table[7][c & 0xffu] ^ table[6][(c >> 8u) & 0xffu] ^
        table[5][(c >> 16u) & 0xffu] ^ table[4][c >> 24u] ^
        table[3][data[4]] ^ table[2][data[5]] ^ table[1][data[6]] ^ table[0][data[7]];
    data = data.subspan(8);
  }
  for (auto b : data) c = table[0][(c ^ b) & 0xffu] ^ (c >> 8u);
  return c ^ 0xffffffffu;
}

#if (defined(__x86_64__) || defined(__i386__)) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_SSE42_CRC32C 1

#if defined(__x86_64__)
// Three-way parallel CRC-32C (the scheme of Mark Adler's crc32c.c): the crc32
// instruction has a latency of 3 cycles but a throughput of one per cycle, so
// one dependent chain runs at a third of the possible speed. Three independent
// chains over consecutive blocks are combined by shifting the earlier CRCs
// over the later blocks' length with zero-operator tables.
constexpr std::size_t kCrcLongBlock = 8192;
constexpr std::size_t kCrcShortBlock = 256;
using CrcShiftTable = std::array<std::array<std::uint32_t, 256>, 4>;

std::uint32_t gf2_matrix_times(const std::uint32_t* mat, std::uint32_t vec) {
  std::uint32_t sum = 0;
  while (vec != 0) {
    if ((vec & 1u) != 0) sum ^= *mat;
    vec >>= 1;
    ++mat;
  }
  return sum;
}

void gf2_matrix_square(std::uint32_t* square, const std::uint32_t* mat) {
  for (int n = 0; n < 32; ++n) square[n] = gf2_matrix_times(mat, mat[n]);
}

// Operator applying `len` zero bytes to a CRC; `len` is a power of two.
void crc32c_zeros_op(std::uint32_t* even, std::size_t len) {
  std::uint32_t odd[32];
  odd[0] = kCrc32cPoly;  // one zero bit
  std::uint32_t row = 1;
  for (int n = 1; n < 32; ++n) {
    odd[n] = row;
    row <<= 1;
  }
  gf2_matrix_square(even, odd);  // two zero bits
  gf2_matrix_square(odd, even);  // four zero bits
  do {
    gf2_matrix_square(even, odd);  // one zero byte, then 4, 16, ...
    len >>= 1;
    if (len == 0) return;
    gf2_matrix_square(odd, even);  // 2, 8, 32, ... zero bytes
    len >>= 1;
  } while (len != 0);
  for (int n = 0; n < 32; ++n) even[n] = odd[n];
}

CrcShiftTable crc32c_zeros(std::size_t len) {
  std::uint32_t op[32];
  crc32c_zeros_op(op, len);
  CrcShiftTable zeros{};
  for (std::uint32_t n = 0; n < 256; ++n) {
    zeros[0][n] = gf2_matrix_times(op, n);
    zeros[1][n] = gf2_matrix_times(op, n << 8);
    zeros[2][n] = gf2_matrix_times(op, n << 16);
    zeros[3][n] = gf2_matrix_times(op, n << 24);
  }
  return zeros;
}

std::uint32_t crc32c_shift(const CrcShiftTable& zeros, std::uint32_t crc) {
  return zeros[0][crc & 0xffu] ^ zeros[1][(crc >> 8) & 0xffu] ^ zeros[2][(crc >> 16) & 0xffu] ^
         zeros[3][crc >> 24];
}

const CrcShiftTable& crc32c_long_shift() {
  static const CrcShiftTable table = crc32c_zeros(kCrcLongBlock);
  return table;
}

const CrcShiftTable& crc32c_short_shift() {
  static const CrcShiftTable table = crc32c_zeros(kCrcShortBlock);
  return table;
}

std::uint64_t load_u64(const std::uint8_t* p) {
  std::uint64_t word = 0;
  std::memcpy(&word, p, sizeof(word));
  return word;
}

// `crc0` is the running (pre-inverted) state; returns it after `blocks` of
// three `block`-byte runs.
__attribute__((target("sse4.2"))) std::uint64_t crc32c_three_way(
    std::uint64_t crc0, const std::uint8_t*& next, std::size_t& len, std::size_t block,
    const CrcShiftTable& shift) {
  while (len >= 3 * block) {
    std::uint64_t crc1 = 0;
    std::uint64_t crc2 = 0;
    const std::uint8_t* const end = next + block;
    do {
      crc0 = _mm_crc32_u64(crc0, load_u64(next));
      crc1 = _mm_crc32_u64(crc1, load_u64(next + block));
      crc2 = _mm_crc32_u64(crc2, load_u64(next + 2 * block));
      next += 8;
    } while (next < end);
    crc0 = crc32c_shift(shift, static_cast<std::uint32_t>(crc0)) ^ crc1;
    crc0 = crc32c_shift(shift, static_cast<std::uint32_t>(crc0)) ^ crc2;
    next += 2 * block;
    len -= 3 * block;
  }
  return crc0;
}
#endif

// Only this function carries the sse4.2 target attribute, so the translation unit
// (and therefore the portable binary) never requires SSE4.2 to load.
// _mm_crc32_u64 exists only on x86-64; 32-bit x86 (__i386__) uses the 32-bit
// instruction. Long inputs are slower there, but the code builds and is correct.
__attribute__((target("sse4.2"))) std::uint32_t crc32c_sse42(
    std::span<const std::uint8_t> data) {
#if defined(__x86_64__)
  std::uint64_t c = 0xffffffffu;
  if (data.size() >= 3 * kCrcShortBlock) {
    const std::uint8_t* next = data.data();
    std::size_t len = data.size();
    c = crc32c_three_way(c, next, len, kCrcLongBlock, crc32c_long_shift());
    c = crc32c_three_way(c, next, len, kCrcShortBlock, crc32c_short_shift());
    data = data.subspan(data.size() - len);
  }
  while (data.size() >= 8) {
    std::uint64_t word = 0;
    std::memcpy(&word, data.data(), sizeof(word));
    c = static_cast<std::uint64_t>(_mm_crc32_u64(c, word));
    data = data.subspan(8);
  }
  std::uint32_t crc = static_cast<std::uint32_t>(c);
#else
  std::uint32_t crc = 0xffffffffu;
  while (data.size() >= 4) {
    std::uint32_t word = 0;
    std::memcpy(&word, data.data(), sizeof(word));
    crc = _mm_crc32_u32(crc, word);
    data = data.subspan(4);
  }
#endif
  if (data.size() >= 4) {
    std::uint32_t word = 0;
    std::memcpy(&word, data.data(), sizeof(word));
    crc = _mm_crc32_u32(crc, word);
    data = data.subspan(4);
  }
  if (data.size() >= 2) {
    std::uint16_t word = 0;
    std::memcpy(&word, data.data(), sizeof(word));
    crc = _mm_crc32_u16(crc, word);
    data = data.subspan(2);
  }
  if (!data.empty()) crc = _mm_crc32_u8(crc, data[0]);
  return ~crc;
}

bool cpu_has_sse42() {
  // __builtin_cpu_supports consults CPUID once and is thread-safe.
  static const bool supported = __builtin_cpu_supports("sse4.2") != 0;
  return supported;
}
#else
#define MTDD_HAVE_SSE42_CRC32C 0
#endif

}  // namespace

std::uint32_t crc32c_portable(std::span<const std::uint8_t> data) {
  return crc32c_portable_impl(data);
}

std::uint32_t crc32c(std::span<const std::uint8_t> data) {
#if MTDD_HAVE_SSE42_CRC32C
  if (cpu_has_sse42()) return crc32c_sse42(data);
#endif
  return crc32c_portable_impl(data);
}

namespace {

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_AESNI 1

bool cpu_has_aesni() {
  static const bool supported = __builtin_cpu_supports("aes") != 0;
  return supported;
}

inline std::uint64_t load_be64(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint64_t>(p[0]) << 56) |
         (static_cast<std::uint64_t>(p[1]) << 48) |
         (static_cast<std::uint64_t>(p[2]) << 40) |
         (static_cast<std::uint64_t>(p[3]) << 32) |
         (static_cast<std::uint64_t>(p[4]) << 24) |
         (static_cast<std::uint64_t>(p[5]) << 16) |
         (static_cast<std::uint64_t>(p[6]) << 8) |
         static_cast<std::uint64_t>(p[7]);
}

inline void store_be64(std::uint8_t* p, std::uint64_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 56);
  p[1] = static_cast<std::uint8_t>(v >> 48);
  p[2] = static_cast<std::uint8_t>(v >> 40);
  p[3] = static_cast<std::uint8_t>(v >> 32);
  p[4] = static_cast<std::uint8_t>(v >> 24);
  p[5] = static_cast<std::uint8_t>(v >> 16);
  p[6] = static_cast<std::uint8_t>(v >> 8);
  p[7] = static_cast<std::uint8_t>(v);
}

inline void inc_ctr128(std::uint64_t& hi, std::uint64_t& lo) noexcept {
  if (++lo == 0) ++hi;
}

inline void add_ctr128(std::uint8_t ctr[16], std::uint64_t delta) noexcept {
  std::uint64_t hi = load_be64(ctr);
  std::uint64_t lo = load_be64(ctr + 8);
  const std::uint64_t new_lo = lo + delta;
  if (new_lo < lo) ++hi;
  store_be64(ctr, hi);
  store_be64(ctr + 8, new_lo);
}

__attribute__((target("aes,sse2"))) inline __m128i aes256_assist1(
    __m128i t1, __m128i t2) noexcept {
  t2 = _mm_shuffle_epi32(t2, 0xff);
  __m128i t4 = _mm_slli_si128(t1, 4);
  t1 = _mm_xor_si128(t1, t4);
  t4 = _mm_slli_si128(t4, 4);
  t1 = _mm_xor_si128(t1, t4);
  t4 = _mm_slli_si128(t4, 4);
  t1 = _mm_xor_si128(t1, t4);
  return _mm_xor_si128(t1, t2);
}

__attribute__((target("aes,sse2"))) inline __m128i aes256_assist2(
    __m128i t1, __m128i t3) noexcept {
  __m128i t4 = _mm_aeskeygenassist_si128(t1, 0x00);
  const __m128i t2 = _mm_shuffle_epi32(t4, 0xaa);
  t4 = _mm_slli_si128(t3, 4);
  t3 = _mm_xor_si128(t3, t4);
  t4 = _mm_slli_si128(t4, 4);
  t3 = _mm_xor_si128(t3, t4);
  t4 = _mm_slli_si128(t4, 4);
  t3 = _mm_xor_si128(t3, t4);
  return _mm_xor_si128(t3, t2);
}

__attribute__((target("aes,sse2"))) inline void store_rk(std::uint8_t* rk_bytes,
                                                         std::size_t round, __m128i v) noexcept {
  _mm_storeu_si128(reinterpret_cast<__m128i*>(rk_bytes + round * 16), v);
}

__attribute__((target("aes,sse2"))) void aes256_expand_key_aesni(
    const std::uint8_t* key, std::uint8_t* rk_bytes) noexcept {
  __m128i t1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key));
  __m128i t3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key + 16));
  store_rk(rk_bytes, 0, t1);
  store_rk(rk_bytes, 1, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x01));
  store_rk(rk_bytes, 2, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 3, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x02));
  store_rk(rk_bytes, 4, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 5, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x04));
  store_rk(rk_bytes, 6, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 7, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x08));
  store_rk(rk_bytes, 8, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 9, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x10));
  store_rk(rk_bytes, 10, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 11, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x20));
  store_rk(rk_bytes, 12, t1);
  t3 = aes256_assist2(t1, t3);
  store_rk(rk_bytes, 13, t3);

  t1 = aes256_assist1(t1, _mm_aeskeygenassist_si128(t3, 0x40));
  store_rk(rk_bytes, 14, t1);
}

__attribute__((target("aes,sse2"))) inline __m128i load_rk(const std::uint8_t* rk_bytes,
                                                           std::size_t round) noexcept {
  return _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk_bytes + round * 16));
}

__attribute__((target("aes,sse2"))) inline __m128i make_ctr_block(std::uint64_t hi,
                                                                  std::uint64_t lo) noexcept {
  const std::uint64_t hi_be = __builtin_bswap64(hi);
  const std::uint64_t lo_be = __builtin_bswap64(lo);
  return _mm_set_epi64x(static_cast<long long>(lo_be), static_cast<long long>(hi_be));
}

__attribute__((target("aes,sse2"))) inline __m128i aes256_encrypt_block_aesni(
    const std::uint8_t* rk_bytes, __m128i block) noexcept {
  block = _mm_xor_si128(block, load_rk(rk_bytes, 0));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 1));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 2));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 3));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 4));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 5));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 6));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 7));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 8));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 9));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 10));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 11));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 12));
  block = _mm_aesenc_si128(block, load_rk(rk_bytes, 13));
  return _mm_aesenclast_si128(block, load_rk(rk_bytes, 14));
}

__attribute__((target("aes,sse2"))) inline void xor_store_block(
    const std::uint8_t* src, std::uint8_t* dst, __m128i ks) noexcept {
  const __m128i pt = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src));
  _mm_storeu_si128(reinterpret_cast<__m128i*>(dst), _mm_xor_si128(pt, ks));
}

__attribute__((target("aes,sse2"))) void aes256_ctr_fill_keystream_aesni(
    const std::uint8_t* rk_bytes, std::uint8_t ctr[16], std::uint8_t ks[16]) noexcept {
  std::uint64_t hi = load_be64(ctr);
  std::uint64_t lo = load_be64(ctr + 8);
  const __m128i block = aes256_encrypt_block_aesni(rk_bytes, make_ctr_block(hi, lo));
  inc_ctr128(hi, lo);
  store_be64(ctr, hi);
  store_be64(ctr + 8, lo);
  _mm_storeu_si128(reinterpret_cast<__m128i*>(ks), block);
}

__attribute__((target("aes,sse2"))) void aes256_ctr_apply_aesni(
    const std::uint8_t* rk_bytes, std::uint8_t ctr[16], std::uint8_t ks[16],
    std::uint8_t& ks_used, const std::uint8_t* in, std::uint8_t* out, std::size_t len) noexcept {
  std::size_t off = 0;
  if (ks_used < 16) {
    const std::size_t take = std::min(len, static_cast<std::size_t>(16u - ks_used));
    for (std::size_t i = 0; i < take; ++i) {
      out[i] = static_cast<std::uint8_t>(in[i] ^ ks[ks_used + i]);
    }
    ks_used = static_cast<std::uint8_t>(ks_used + take);
    off += take;
    if (off == len) return;
  }

  std::uint64_t hi = load_be64(ctr);
  std::uint64_t lo = load_be64(ctr + 8);

  while (len - off >= 128) {
    __m128i b0 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b1 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b2 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b3 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b4 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b5 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b6 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b7 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);

    const __m128i k0 = load_rk(rk_bytes, 0);
    b0 = _mm_xor_si128(b0, k0);
    b1 = _mm_xor_si128(b1, k0);
    b2 = _mm_xor_si128(b2, k0);
    b3 = _mm_xor_si128(b3, k0);
    b4 = _mm_xor_si128(b4, k0);
    b5 = _mm_xor_si128(b5, k0);
    b6 = _mm_xor_si128(b6, k0);
    b7 = _mm_xor_si128(b7, k0);

    for (std::size_t r = 1; r <= 13; ++r) {
      const __m128i kr = load_rk(rk_bytes, r);
      b0 = _mm_aesenc_si128(b0, kr);
      b1 = _mm_aesenc_si128(b1, kr);
      b2 = _mm_aesenc_si128(b2, kr);
      b3 = _mm_aesenc_si128(b3, kr);
      b4 = _mm_aesenc_si128(b4, kr);
      b5 = _mm_aesenc_si128(b5, kr);
      b6 = _mm_aesenc_si128(b6, kr);
      b7 = _mm_aesenc_si128(b7, kr);
    }

    const __m128i k14 = load_rk(rk_bytes, 14);
    b0 = _mm_aesenclast_si128(b0, k14);
    b1 = _mm_aesenclast_si128(b1, k14);
    b2 = _mm_aesenclast_si128(b2, k14);
    b3 = _mm_aesenclast_si128(b3, k14);
    b4 = _mm_aesenclast_si128(b4, k14);
    b5 = _mm_aesenclast_si128(b5, k14);
    b6 = _mm_aesenclast_si128(b6, k14);
    b7 = _mm_aesenclast_si128(b7, k14);

    xor_store_block(in + off, out + off, b0);
    xor_store_block(in + off + 16, out + off + 16, b1);
    xor_store_block(in + off + 32, out + off + 32, b2);
    xor_store_block(in + off + 48, out + off + 48, b3);
    xor_store_block(in + off + 64, out + off + 64, b4);
    xor_store_block(in + off + 80, out + off + 80, b5);
    xor_store_block(in + off + 96, out + off + 96, b6);
    xor_store_block(in + off + 112, out + off + 112, b7);
    off += 128;
  }

  while (len - off >= 64) {
    __m128i b0 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b1 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b2 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);
    __m128i b3 = make_ctr_block(hi, lo);
    inc_ctr128(hi, lo);

    const __m128i k0 = load_rk(rk_bytes, 0);
    b0 = _mm_xor_si128(b0, k0);
    b1 = _mm_xor_si128(b1, k0);
    b2 = _mm_xor_si128(b2, k0);
    b3 = _mm_xor_si128(b3, k0);

    for (std::size_t r = 1; r <= 13; ++r) {
      const __m128i kr = load_rk(rk_bytes, r);
      b0 = _mm_aesenc_si128(b0, kr);
      b1 = _mm_aesenc_si128(b1, kr);
      b2 = _mm_aesenc_si128(b2, kr);
      b3 = _mm_aesenc_si128(b3, kr);
    }

    const __m128i k14 = load_rk(rk_bytes, 14);
    b0 = _mm_aesenclast_si128(b0, k14);
    b1 = _mm_aesenclast_si128(b1, k14);
    b2 = _mm_aesenclast_si128(b2, k14);
    b3 = _mm_aesenclast_si128(b3, k14);

    xor_store_block(in + off, out + off, b0);
    xor_store_block(in + off + 16, out + off + 16, b1);
    xor_store_block(in + off + 32, out + off + 32, b2);
    xor_store_block(in + off + 48, out + off + 48, b3);
    off += 64;
  }

  while (len - off >= 16) {
    const __m128i b0 = aes256_encrypt_block_aesni(rk_bytes, make_ctr_block(hi, lo));
    inc_ctr128(hi, lo);
    xor_store_block(in + off, out + off, b0);
    off += 16;
  }

  const std::size_t tail = len - off;
  if (tail != 0) {
    const __m128i block = aes256_encrypt_block_aesni(rk_bytes, make_ctr_block(hi, lo));
    inc_ctr128(hi, lo);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(ks), block);
    for (std::size_t i = 0; i < tail; ++i) {
      out[off + i] = static_cast<std::uint8_t>(in[off + i] ^ ks[i]);
    }
    ks_used = static_cast<std::uint8_t>(tail);
  }

  store_be64(ctr, hi);
  store_be64(ctr + 8, lo);
}

#else
#define MTDD_HAVE_AESNI 0
#endif

}  // namespace

AesCtr::AesCtr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv) {
#if MTDD_HAVE_AESNI
  if (cpu_has_aesni()) {
    aes256_expand_key_aesni(key.data(), round_keys_.data());
    std::memcpy(counter_.data(), iv.data(), counter_.size());
    ks_used_ = 16;
    use_aesni_ = true;
    active_ = true;
    return;
  }
#endif
  ctx_ = EVP_CIPHER_CTX_new();
  if (!ctx_) fail("EVP_CIPHER_CTX_new");
  if (EVP_EncryptInit_ex(ctx_, aes_256_ctr_cipher(), nullptr, key.data(), iv.data()) != 1) {
    EVP_CIPHER_CTX_free(ctx_);
    ctx_ = nullptr;
    fail("aes-256-ctr init");
  }
  active_ = true;
}

AesCtr::~AesCtr() {
  EVP_CIPHER_CTX_free(ctx_);
  secure_zero(round_keys_);
  secure_zero(counter_);
  secure_zero(keystream_);
  ks_used_ = 16;
  use_aesni_ = false;
  active_ = false;
}

AesCtr::AesCtr(AesCtr&& other) noexcept
    : round_keys_(other.round_keys_),
      counter_(other.counter_),
      keystream_(other.keystream_),
      ctx_(std::exchange(other.ctx_, nullptr)),
      ks_used_(std::exchange(other.ks_used_, std::uint8_t{16})),
      use_aesni_(std::exchange(other.use_aesni_, false)),
      active_(std::exchange(other.active_, false)) {
  secure_zero(other.round_keys_);
  secure_zero(other.counter_);
  secure_zero(other.keystream_);
}

AesCtr& AesCtr::operator=(AesCtr&& other) noexcept {
  if (this != &other) {
    EVP_CIPHER_CTX_free(ctx_);
    round_keys_ = other.round_keys_;
    counter_ = other.counter_;
    keystream_ = other.keystream_;
    ctx_ = std::exchange(other.ctx_, nullptr);
    ks_used_ = std::exchange(other.ks_used_, std::uint8_t{16});
    use_aesni_ = std::exchange(other.use_aesni_, false);
    active_ = std::exchange(other.active_, false);
    secure_zero(other.round_keys_);
    secure_zero(other.counter_);
    secure_zero(other.keystream_);
  }
  return *this;
}

void AesCtr::apply(std::span<std::uint8_t> data) {
  if (data.empty()) return;
  if (!active_) fail("aes-256-ctr moved-from");
  const int size = update_size(data.size());
#if MTDD_HAVE_AESNI
  if (use_aesni_) {
    aes256_ctr_apply_aesni(round_keys_.data(), counter_.data(), keystream_.data(), ks_used_,
                           data.data(), data.data(), data.size());
    return;
  }
#endif
  int out_len = 0;
  // CTR has no buffered partial output; EVP permits exact input/output aliasing.
  if (EVP_EncryptUpdate(ctx_, data.data(), &out_len, data.data(), size) != 1 || out_len != size) {
    fail("aes-256-ctr update");
  }
}

void AesCtr::apply(std::span<const std::uint8_t> in, std::span<std::uint8_t> out) {
  if (in.size() != out.size()) throw std::invalid_argument("aes-256-ctr: in/out size mismatch");
  if (in.empty()) return;
  if (!active_) fail("aes-256-ctr moved-from");
  const int size = update_size(in.size());
#if MTDD_HAVE_AESNI
  if (use_aesni_) {
    aes256_ctr_apply_aesni(round_keys_.data(), counter_.data(), keystream_.data(), ks_used_,
                           in.data(), out.data(), in.size());
    return;
  }
#endif
  int out_len = 0;
  if (EVP_EncryptUpdate(ctx_, out.data(), &out_len, in.data(), size) != 1 || out_len != size) {
    fail("aes-256-ctr update");
  }
}

void AesCtr::skip(std::size_t bytes) {
  if (bytes == 0) return;
  if (!active_) fail("aes-256-ctr moved-from");
#if MTDD_HAVE_AESNI
  if (use_aesni_) {
    const std::size_t rem = static_cast<std::size_t>(16u - ks_used_);
    if (bytes <= rem) {
      ks_used_ = static_cast<std::uint8_t>(ks_used_ + bytes);
      return;
    }
    bytes -= rem;
    ks_used_ = 16;
    const std::size_t blocks = bytes / 16u;
    if (blocks != 0) {
      add_ctr128(counter_.data(), static_cast<std::uint64_t>(blocks));
    }
    const std::size_t tail = bytes % 16u;
    if (tail != 0) {
      aes256_ctr_fill_keystream_aesni(round_keys_.data(), counter_.data(), keystream_.data());
      ks_used_ = static_cast<std::uint8_t>(tail);
    }
    return;
  }
#endif
  std::array<std::uint8_t, 256> zeros{};
  while (bytes > 0) {
    const std::size_t n = std::min(bytes, zeros.size());
    apply(std::span<std::uint8_t>(zeros).first(n));
    bytes -= n;
  }
  secure_zero(zeros);
}

void AesCtr::wipe() {
  if (ctx_) {
    EVP_CIPHER_CTX_reset(ctx_);
  }
  secure_zero(round_keys_);
  secure_zero(counter_);
  secure_zero(keystream_);
  ks_used_ = 16;
  active_ = false;
}

AesCbc::AesCbc(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv)
    : ctx_(EVP_CIPHER_CTX_new()) {
  if (!ctx_) fail("EVP_CIPHER_CTX_new");
  std::copy(key.begin(), key.end(), key_.begin());
  std::copy(iv.begin(), iv.end(), iv_.begin());
}

AesCbc::~AesCbc() {
  EVP_CIPHER_CTX_free(ctx_);
  secure_zero(key_);
  secure_zero(iv_);
}

AesCbc::AesCbc(AesCbc&& other) noexcept
    : ctx_(std::exchange(other.ctx_, nullptr)),
      key_(other.key_),
      iv_(other.iv_),
      mode_(std::exchange(other.mode_, 0)) {
  secure_zero(other.key_);
  secure_zero(other.iv_);
}

AesCbc& AesCbc::operator=(AesCbc&& other) noexcept {
  if (this != &other) {
    EVP_CIPHER_CTX_free(ctx_);
    ctx_ = std::exchange(other.ctx_, nullptr);
    key_ = other.key_;
    iv_ = other.iv_;
    mode_ = std::exchange(other.mode_, 0);
    secure_zero(other.key_);
    secure_zero(other.iv_);
  }
  return *this;
}

void AesCbc::ensure(int requested) {
  if (!ctx_) fail("aes-256-cbc moved-from");
  if (mode_ == requested) return;
  if (mode_ != 0) throw std::logic_error("AES-CBC stream reused in both directions");
  if (EVP_CipherInit_ex(ctx_, aes_256_cbc_cipher(), nullptr, key_.data(), iv_.data(),
                        requested == 1 ? 1 : 0) != 1) {
    fail("aes-256-cbc init");
  }
  secure_zero(key_);
  secure_zero(iv_);
  if (EVP_CIPHER_CTX_set_padding(ctx_, 0) != 1) {
    EVP_CIPHER_CTX_reset(ctx_);
    fail("aes-256-cbc padding");
  }
  mode_ = requested;
}

void AesCbc::encrypt(std::span<std::uint8_t> data) {
  if (data.empty()) return;
  if (data.size() % 16 != 0) throw std::invalid_argument("AES-CBC input must be 16-byte aligned");
  // Leave one block of headroom for EVP's internal signed-int length arithmetic.
  const int size = update_size(data.size(), 16);
  ensure(1);
  int out_len = 0;
  // No padding and exclusively full-block calls mean EVP has no buffered tail.
  if (EVP_EncryptUpdate(ctx_, data.data(), &out_len, data.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc encrypt");
  }
}

void AesCbc::decrypt(std::span<std::uint8_t> data) {
  if (data.empty()) return;
  if (data.size() % 16 != 0) throw std::invalid_argument("AES-CBC input must be 16-byte aligned");
  const int size = update_size(data.size(), 16);
  ensure(2);
  int out_len = 0;
  if (EVP_DecryptUpdate(ctx_, data.data(), &out_len, data.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc decrypt");
  }
}

void AesCbc::decrypt(std::span<const std::uint8_t> src, std::span<std::uint8_t> dst) {
  if (src.size() != dst.size()) throw std::invalid_argument("AES-CBC src/dst size mismatch");
  if (src.empty()) return;
  if (src.size() % 16 != 0) throw std::invalid_argument("AES-CBC input must be 16-byte aligned");
  const int size = update_size(src.size(), 16);
  ensure(2);
  int out_len = 0;
  if (EVP_DecryptUpdate(ctx_, dst.data(), &out_len, src.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc decrypt");
  }
}

void AesCbc::wipe() {
  if (ctx_) {
    EVP_CIPHER_CTX_reset(ctx_);
  }
  secure_zero(key_);
  secure_zero(iv_);
  mode_ = 0;
}

}  // namespace crypto
}  // namespace mtdd::protocol
