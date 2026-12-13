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

std::uint32_t crc32(std::span<const std::uint8_t> data) {
  // IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320), as used by MTProxy RPC.
  static constexpr auto table = [] {
    std::array<std::array<std::uint32_t, 256>, 8> t{};
    for (std::uint32_t i = 0; i < 256; ++i) {
      std::uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1u) ? (0xedb88320u ^ (c >> 1u)) : (c >> 1u);
      t[0][i] = c;
    }
    for (std::size_t slice = 1; slice < t.size(); ++slice)
      for (std::size_t i = 0; i < 256; ++i) {
        const auto c = t[slice - 1][i];
        t[slice][i] = t[0][c & 0xffu] ^ (c >> 8u);
      }
    return t;
  }();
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

std::array<std::uint8_t, 32> x25519_public_key(std::span<const std::uint8_t, 32> private_key) {
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, private_key.data(),
                                   private_key.size()),
      &EVP_PKEY_free);
  std::array<std::uint8_t, 32> out{};
  std::size_t length = out.size();
  if (!key || EVP_PKEY_get_raw_public_key(key.get(), out.data(), &length) != 1 ||
      length != out.size()) {
    fail("X25519 public key derivation failed");
  }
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

AesCtr::AesCtr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv)
    : ctx_(EVP_CIPHER_CTX_new()) {
  if (!ctx_) fail("EVP_CIPHER_CTX_new");
  if (EVP_EncryptInit_ex(ctx_, aes_256_ctr_cipher(), nullptr, key.data(), iv.data()) != 1) {
    EVP_CIPHER_CTX_free(ctx_);
    ctx_ = nullptr;
    fail("aes-256-ctr init");
  }
}

AesCtr::~AesCtr() { EVP_CIPHER_CTX_free(ctx_); }

AesCtr::AesCtr(AesCtr&& other) noexcept : ctx_(std::exchange(other.ctx_, nullptr)) {}

AesCtr& AesCtr::operator=(AesCtr&& other) noexcept {
  if (this != &other) {
    EVP_CIPHER_CTX_free(ctx_);
    ctx_ = std::exchange(other.ctx_, nullptr);
  }
  return *this;
}

void AesCtr::apply(std::span<std::uint8_t> data) {
  if (data.empty()) return;
  if (!ctx_) fail("aes-256-ctr moved-from");
  const int size = update_size(data.size());
  int out_len = 0;
  // CTR has no buffered partial output; EVP permits exact input/output aliasing.
  if (EVP_EncryptUpdate(ctx_, data.data(), &out_len, data.data(), size) != 1 || out_len != size) {
    fail("aes-256-ctr update");
  }
}

void AesCtr::apply(std::span<const std::uint8_t> in, std::span<std::uint8_t> out) {
  if (in.size() != out.size()) throw std::invalid_argument("aes-256-ctr: in/out size mismatch");
  if (in.empty()) return;
  if (!ctx_) fail("aes-256-ctr moved-from");
  const int size = update_size(in.size());
  int out_len = 0;
  if (EVP_EncryptUpdate(ctx_, out.data(), &out_len, in.data(), size) != 1 || out_len != size) {
    fail("aes-256-ctr update");
  }
}

void AesCtr::skip(std::size_t bytes) {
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
