#include "mtdd/protocol.hpp"

#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <pthread.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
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

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
inline void fast_zero(void* data, std::size_t size) noexcept {
  if (size == 0) return;
  std::memset(data, 0, size);
  __asm__ __volatile__("" : : "r"(data) : "memory");
}
#else
inline void fast_zero(void* data, std::size_t size) noexcept {
  if (size != 0) OPENSSL_cleanse(data, size);
}
#endif

}  // namespace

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

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_SHANI 1

bool cpu_has_shani() {
  static const bool supported = (__builtin_cpu_supports("sha") != 0) &&
                                (__builtin_cpu_supports("sse4.1") != 0) &&
                                (__builtin_cpu_supports("ssse3") != 0);
  return supported;
}

constexpr std::array<std::uint32_t, 8> kSha256Init{
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
    0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

alignas(16) constexpr std::array<std::uint32_t, 64> kSha256K{
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

__attribute__((target("sha,sse4.1,ssse3"))) void sha256_compress_shani(
    std::uint32_t state[8], const std::uint8_t* data, std::size_t blocks) noexcept {
  const __m128i shuf_mask =
      _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
  __m128i tmp = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&state[0]));
  __m128i state1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&state[4]));
  tmp = _mm_shuffle_epi32(tmp, 0xB1);
  state1 = _mm_shuffle_epi32(state1, 0x1B);
  __m128i state0 = _mm_alignr_epi8(tmp, state1, 8);
  state1 = _mm_blend_epi16(state1, tmp, 0xF0);

  for (std::size_t blk = 0; blk < blocks; ++blk, data += 64) {
    const __m128i abef_save = state0;
    const __m128i cdgh_save = state1;

    // Rounds 0..3
    __m128i msg = _mm_shuffle_epi8(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 0)), shuf_mask);
    __m128i msg0 = msg;
    msg = _mm_add_epi32(msg, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[0])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    // Rounds 4..7
    msg = _mm_shuffle_epi8(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 16)), shuf_mask);
    __m128i msg1 = msg;
    msg = _mm_add_epi32(msg, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[4])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg0 = _mm_sha256msg1_epu32(msg0, msg1);

    // Rounds 8..11
    msg = _mm_shuffle_epi8(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 32)), shuf_mask);
    __m128i msg2 = msg;
    msg = _mm_add_epi32(msg, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[8])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg1 = _mm_sha256msg1_epu32(msg1, msg2);

    // Rounds 12..15
    msg = _mm_shuffle_epi8(
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + 48)), shuf_mask);
    __m128i msg3 = msg;
    msg = _mm_add_epi32(msg, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[12])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg3, msg2, 4);
    msg0 = _mm_add_epi32(msg0, tmp);
    msg0 = _mm_sha256msg2_epu32(msg0, msg3);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg2 = _mm_sha256msg1_epu32(msg2, msg3);

    // Rounds 16..19
    msg = _mm_add_epi32(msg0, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[16])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg0, msg3, 4);
    msg1 = _mm_add_epi32(msg1, tmp);
    msg1 = _mm_sha256msg2_epu32(msg1, msg0);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg3 = _mm_sha256msg1_epu32(msg3, msg0);

    // Rounds 20..23
    msg = _mm_add_epi32(msg1, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[20])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg1, msg0, 4);
    msg2 = _mm_add_epi32(msg2, tmp);
    msg2 = _mm_sha256msg2_epu32(msg2, msg1);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg0 = _mm_sha256msg1_epu32(msg0, msg1);

    // Rounds 24..27
    msg = _mm_add_epi32(msg2, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[24])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg2, msg1, 4);
    msg3 = _mm_add_epi32(msg3, tmp);
    msg3 = _mm_sha256msg2_epu32(msg3, msg2);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg1 = _mm_sha256msg1_epu32(msg1, msg2);

    // Rounds 28..31
    msg = _mm_add_epi32(msg3, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[28])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg3, msg2, 4);
    msg0 = _mm_add_epi32(msg0, tmp);
    msg0 = _mm_sha256msg2_epu32(msg0, msg3);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg2 = _mm_sha256msg1_epu32(msg2, msg3);

    // Rounds 32..35
    msg = _mm_add_epi32(msg0, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[32])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg0, msg3, 4);
    msg1 = _mm_add_epi32(msg1, tmp);
    msg1 = _mm_sha256msg2_epu32(msg1, msg0);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg3 = _mm_sha256msg1_epu32(msg3, msg0);

    // Rounds 36..39
    msg = _mm_add_epi32(msg1, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[36])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg1, msg0, 4);
    msg2 = _mm_add_epi32(msg2, tmp);
    msg2 = _mm_sha256msg2_epu32(msg2, msg1);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg0 = _mm_sha256msg1_epu32(msg0, msg1);

    // Rounds 40..43
    msg = _mm_add_epi32(msg2, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[40])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg2, msg1, 4);
    msg3 = _mm_add_epi32(msg3, tmp);
    msg3 = _mm_sha256msg2_epu32(msg3, msg2);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg1 = _mm_sha256msg1_epu32(msg1, msg2);

    // Rounds 44..47
    msg = _mm_add_epi32(msg3, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[44])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg3, msg2, 4);
    msg0 = _mm_add_epi32(msg0, tmp);
    msg0 = _mm_sha256msg2_epu32(msg0, msg3);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg2 = _mm_sha256msg1_epu32(msg2, msg3);

    // Rounds 48..51
    msg = _mm_add_epi32(msg0, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[48])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg0, msg3, 4);
    msg1 = _mm_add_epi32(msg1, tmp);
    msg1 = _mm_sha256msg2_epu32(msg1, msg0);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
    msg3 = _mm_sha256msg1_epu32(msg3, msg0);

    // Rounds 52..55
    msg = _mm_add_epi32(msg1, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[52])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg1, msg0, 4);
    msg2 = _mm_add_epi32(msg2, tmp);
    msg2 = _mm_sha256msg2_epu32(msg2, msg1);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    // Rounds 56..59
    msg = _mm_add_epi32(msg2, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[56])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    tmp = _mm_alignr_epi8(msg2, msg1, 4);
    msg3 = _mm_add_epi32(msg3, tmp);
    msg3 = _mm_sha256msg2_epu32(msg3, msg2);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    // Rounds 60..63
    msg = _mm_add_epi32(msg3, _mm_load_si128(reinterpret_cast<const __m128i*>(&kSha256K[60])));
    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
    msg = _mm_shuffle_epi32(msg, 0x0E);
    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

    state0 = _mm_add_epi32(state0, abef_save);
    state1 = _mm_add_epi32(state1, cdgh_save);
  }

  tmp = _mm_shuffle_epi32(state0, 0x1B);
  state1 = _mm_shuffle_epi32(state1, 0xB1);
  state0 = _mm_blend_epi16(tmp, state1, 0xF0);
  state1 = _mm_alignr_epi8(state1, tmp, 8);
  _mm_storeu_si128(reinterpret_cast<__m128i*>(&state[0]), state0);
  _mm_storeu_si128(reinterpret_cast<__m128i*>(&state[4]), state1);
}

// SHA-256 on V, which is one 32-bit word or a vector with one computation per
// lane. Generic code: inlined into a function compiled for AVX2 it uses AVX2.
typedef std::uint32_t U32x4 __attribute__((vector_size(16), may_alias));
typedef std::uint32_t U32x8 __attribute__((vector_size(32), may_alias));

// Words 0..15 are the message block; fills the rest and adds the constants.
template <class V>
[[gnu::always_inline]] inline void sha256_schedule(V* w) noexcept {
  for (std::size_t t = 16; t < 64; ++t) {
    const V early = w[t - 15];
    const V late = w[t - 2];
    w[t] = w[t - 16] + w[t - 7] +
           (((early >> 7) | (early << 25)) ^ ((early >> 18) | (early << 14)) ^ (early >> 3)) +
           (((late >> 17) | (late << 15)) ^ ((late >> 19) | (late << 13)) ^ (late >> 10));
  }
  for (std::size_t t = 0; t < 64; ++t) w[t] += kSha256K[t];
}

// The rounds of one block over `state`. Word t of the schedule is
// schedule[t * stride]: a V, or one word that all lanes share.
template <class V, class Word>
[[gnu::always_inline]] inline void sha256_rounds(V* state, const Word* schedule,
                                                 std::size_t stride) noexcept {
  V a = state[0], b = state[1], c = state[2], d = state[3];
  V e = state[4], f = state[5], g = state[6], h = state[7];
  for (std::size_t t = 0; t < 64; ++t) {
    const V first = h + schedule[t * stride] + (((f ^ g) & e) ^ g) +
                    (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7)));
    const V second = (((a ^ b) & (b ^ c)) ^ b) +
                     (((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10)));
    h = g;
    g = f;
    f = e;
    e = d + first;
    d = c;
    c = b;
    b = a;
    a = first + second;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

inline std::uint32_t load_be32(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) | (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) | static_cast<std::uint32_t>(p[3]);
}

inline void store_be32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v >> 24);
  p[1] = static_cast<std::uint8_t>(v >> 16);
  p[2] = static_cast<std::uint8_t>(v >> 8);
  p[3] = static_cast<std::uint8_t>(v);
}

void sha256_compress(std::uint32_t* state, const std::uint8_t* block) noexcept {
  if (cpu_has_shani()) {
    sha256_compress_shani(state, block, 1);
    return;
  }
  std::array<std::uint32_t, 64> w;
  for (std::size_t t = 0; t < 16; ++t) w[t] = load_be32(block + 4 * t);
  sha256_schedule(w.data());
  sha256_rounds(state, w.data(), 1);
  fast_zero(w.data(), sizeof(w));
}

struct Sha256ShaniState {
  std::array<std::uint32_t, 8> state;
  std::array<std::uint8_t, 64> buf;
  std::size_t buf_len{0};
  std::uint64_t total_bytes{0};

  explicit Sha256ShaniState(const std::array<std::uint32_t, 8>& init,
                            std::uint64_t init_bytes = 0) noexcept
      : state(init), total_bytes(init_bytes) {}

  void update(std::span<const std::uint8_t> data) noexcept {
    if (data.empty()) return;
    total_bytes += data.size();
    const std::uint8_t* p = data.data();
    std::size_t rem = data.size();
    if (buf_len != 0) {
      const std::size_t take = std::min(64u - buf_len, rem);
      std::memcpy(buf.data() + buf_len, p, take);
      buf_len += take;
      p += take;
      rem -= take;
      if (buf_len == 64) {
        sha256_compress_shani(state.data(), buf.data(), 1);
        buf_len = 0;
      }
    }
    if (rem >= 64) {
      const std::size_t blocks = rem / 64;
      sha256_compress_shani(state.data(), p, blocks);
      p += blocks * 64;
      rem -= blocks * 64;
    }
    if (rem != 0) {
      std::memcpy(buf.data(), p, rem);
      buf_len = rem;
    }
  }

  std::array<std::uint8_t, 32> finalize() noexcept {
    buf[buf_len++] = 0x80u;
    if (buf_len > 56) {
      if (buf_len < 64) std::memset(buf.data() + buf_len, 0, 64 - buf_len);
      sha256_compress_shani(state.data(), buf.data(), 1);
      std::memset(buf.data(), 0, 56);
    } else {
      std::memset(buf.data() + buf_len, 0, 56 - buf_len);
    }
    const std::uint64_t bits = total_bytes * 8u;
    for (std::size_t i = 0; i < 8; ++i) {
      buf[56 + i] = static_cast<std::uint8_t>(bits >> (56 - i * 8));
    }
    sha256_compress_shani(state.data(), buf.data(), 1);
    std::array<std::uint8_t, 32> out{};
    for (std::size_t i = 0; i < 8; ++i) {
      const std::uint32_t w = state[i];
      out[i * 4 + 0] = static_cast<std::uint8_t>(w >> 24);
      out[i * 4 + 1] = static_cast<std::uint8_t>(w >> 16);
      out[i * 4 + 2] = static_cast<std::uint8_t>(w >> 8);
      out[i * 4 + 3] = static_cast<std::uint8_t>(w);
    }
    fast_zero(buf.data(), buf.size());
    fast_zero(state.data(), state.size() * sizeof(std::uint32_t));
    buf_len = 0;
    return out;
  }
};

std::array<std::uint8_t, 32> hmac_sha256_from_midstates(
    const std::array<std::uint32_t, 8>& ipad_state,
    const std::array<std::uint32_t, 8>& opad_state,
    std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
    std::span<const std::uint8_t> c) noexcept {
  Sha256ShaniState inner(ipad_state, 64);
  inner.update(a);
  inner.update(b);
  inner.update(c);
  std::array<std::uint8_t, 32> inner_hash = inner.finalize();

  std::array<std::uint8_t, 64> outer_blk{};
  std::memcpy(outer_blk.data(), inner_hash.data(), 32);
  outer_blk[32] = 0x80u;
  // Total outer length = 64 (opad) + 32 (inner_hash) = 96 bytes = 768 bits = 0x0300.
  outer_blk[62] = 0x03u;
  outer_blk[63] = 0x00u;
  std::array<std::uint32_t, 8> outer_state = opad_state;
  sha256_compress_shani(outer_state.data(), outer_blk.data(), 1);
  fast_zero(inner_hash.data(), inner_hash.size());
  fast_zero(outer_blk.data(), outer_blk.size());

  std::array<std::uint8_t, 32> out{};
  for (std::size_t i = 0; i < 8; ++i) {
    const std::uint32_t w = outer_state[i];
    out[i * 4 + 0] = static_cast<std::uint8_t>(w >> 24);
    out[i * 4 + 1] = static_cast<std::uint8_t>(w >> 16);
    out[i * 4 + 2] = static_cast<std::uint8_t>(w >> 8);
    out[i * 4 + 3] = static_cast<std::uint8_t>(w);
  }
  fast_zero(outer_state.data(), outer_state.size() * sizeof(std::uint32_t));
  return out;
}
#else
#define MTDD_HAVE_SHANI 0
#endif

}  // namespace

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data) {
#if MTDD_HAVE_SHANI
  if (cpu_has_shani()) {
    Sha256ShaniState st(kSha256Init);
    st.update(data);
    return st.finalize();
  }
#endif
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
#if MTDD_HAVE_SHANI
  if (cpu_has_shani()) {
    std::array<std::uint32_t, 8> ipad_state = kSha256Init;
    std::array<std::uint32_t, 8> opad_state = kSha256Init;
    sha256_compress_shani(ipad_state.data(), ipad.data(), 1);
    sha256_compress_shani(opad_state.data(), opad.data(), 1);
    secure_zero(hashed_key);
    secure_zero(ipad);
    secure_zero(opad);
    auto out = hmac_sha256_from_midstates(ipad_state, opad_state, prefix, data, {});
    fast_zero(ipad_state.data(), ipad_state.size() * sizeof(std::uint32_t));
    fast_zero(opad_state.data(), opad_state.size() * sizeof(std::uint32_t));
    return out;
  }
#endif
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
#if MTDD_HAVE_SHANI
  std::array<std::uint8_t, 64> ipad{};
  std::array<std::uint8_t, 64> opad{};
  ipad.fill(0x36);
  opad.fill(0x5c);
  for (std::size_t i = 0; i < key.size(); ++i) {
    ipad[i] = static_cast<std::uint8_t>(ipad[i] ^ key[i]);
    opad[i] = static_cast<std::uint8_t>(opad[i] ^ key[i]);
  }
  ipad_state_ = kSha256Init;
  opad_state_ = kSha256Init;
  sha256_compress(ipad_state_.data(), ipad.data());
  sha256_compress(opad_state_.data(), opad.data());
  secure_zero(ipad);
  secure_zero(opad);
#endif
}

HmacSha256Key::~HmacSha256Key() {
  fast_zero(ipad_state_.data(), ipad_state_.size() * sizeof(std::uint32_t));
  fast_zero(opad_state_.data(), opad_state_.size() * sizeof(std::uint32_t));
  secure_zero(key_);
  valid_ = false;
}

HmacSha256Key::HmacSha256Key(HmacSha256Key&& other) noexcept
    : ipad_state_(other.ipad_state_),
      opad_state_(other.opad_state_),
      key_(other.key_),
      valid_(other.valid_) {
  fast_zero(other.ipad_state_.data(), other.ipad_state_.size() * sizeof(std::uint32_t));
  fast_zero(other.opad_state_.data(), other.opad_state_.size() * sizeof(std::uint32_t));
  secure_zero(other.key_);
  other.valid_ = false;
}

HmacSha256Key& HmacSha256Key::operator=(HmacSha256Key&& other) noexcept {
  if (this != &other) {
    ipad_state_ = other.ipad_state_;
    opad_state_ = other.opad_state_;
    key_ = other.key_;
    valid_ = other.valid_;
    fast_zero(other.ipad_state_.data(), other.ipad_state_.size() * sizeof(std::uint32_t));
    fast_zero(other.opad_state_.data(), other.opad_state_.size() * sizeof(std::uint32_t));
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
#if MTDD_HAVE_SHANI
  if (cpu_has_shani()) {
    return hmac_sha256_from_midstates(ipad_state_, opad_state_, a, b, c);
  }
#endif
  std::array<std::uint8_t, 64> ipad{};
  std::array<std::uint8_t, 64> opad{};
  ipad.fill(0x36);
  opad.fill(0x5c);
  for (std::size_t i = 0; i < key_.size(); ++i) {
    ipad[i] = static_cast<std::uint8_t>(ipad[i] ^ key_[i]);
    opad[i] = static_cast<std::uint8_t>(opad[i] ^ key_[i]);
  }
  EVP_MD_CTX* ctx = scratch_md_ctx();
  const EVP_MD* md = sha256_md();
  std::array<std::uint8_t, 32> inner{};
  std::array<std::uint8_t, 32> out{};
  unsigned int len = 0;
  const bool ok = EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, ipad.data(), ipad.size()) == 1 &&
                  (a.empty() || EVP_DigestUpdate(ctx, a.data(), a.size()) == 1) &&
                  (b.empty() || EVP_DigestUpdate(ctx, b.data(), b.size()) == 1) &&
                  (c.empty() || EVP_DigestUpdate(ctx, c.data(), c.size()) == 1) &&
                  EVP_DigestFinal_ex(ctx, inner.data(), &len) == 1 && len == inner.size() &&
                  EVP_DigestInit_ex(ctx, md, nullptr) == 1 &&
                  EVP_DigestUpdate(ctx, opad.data(), opad.size()) == 1 &&
                  EVP_DigestUpdate(ctx, inner.data(), inner.size()) == 1 &&
                  EVP_DigestFinal_ex(ctx, out.data(), &len) == 1 && len == out.size();
  secure_zero(ipad);
  secure_zero(opad);
  secure_zero(inner);
  if (!ok) {
    EVP_MD_CTX_reset(ctx);
    fail("hmac");
  }
  return out;
}

#if MTDD_HAVE_SHANI
// One message under many keys. Its schedule is the same for all of them, so it
// is expanded once; the rounds and the short outer hash then take several keys
// at a time.
struct HmacSha256Lanes {
  // 2,551 bytes: a ClientHello with post-quantum keys and ECH fits. A block
  // takes 320 bytes of stack, so longer messages are hashed key by key.
  static constexpr std::size_t kMaxBlocks = 40;
  static constexpr std::size_t kMaxMessage = kMaxBlocks * 64 - 9;
  static constexpr std::size_t kMaxLanes = 8;
  using Keys = std::array<const HmacSha256Key*, kMaxLanes>;
  using Macs = std::array<std::array<std::uint32_t, 8>, kMaxLanes>;

  struct Engine {
    std::size_t lanes;
    void (*expand)(const std::uint8_t* message, std::size_t blocks, std::uint32_t* schedule);
    void (*hash)(const std::uint32_t* schedule, std::size_t blocks, const Keys& keys, Macs& macs);
  };

  // --- Vectors without SHA instructions: a lane per key ---

  template <class V>
  [[gnu::always_inline]] static inline void expand(const std::uint8_t* message, std::size_t blocks,
                                                   std::uint32_t* schedule) noexcept {
    constexpr std::size_t kLanes = sizeof(V) / sizeof(std::uint32_t);
    static_assert(kMaxBlocks % kLanes == 0);
    for (std::size_t first = 0; first < blocks; first += kLanes) {  // here a lane is a block
      std::uint32_t* const w = schedule + first * 64;
      for (std::size_t lane = 0; lane < kLanes; ++lane) {
        // Lanes past the end repeat the last block; nobody reads them.
        const std::uint8_t* const block = message + std::min(first + lane, blocks - 1) * 64;
        for (std::size_t t = 0; t < 16; ++t) w[t * kLanes + lane] = load_be32(block + 4 * t);
      }
      sha256_schedule(reinterpret_cast<V*>(w));
    }
  }

  template <class V>
  [[gnu::always_inline]] static inline void hash(const std::uint32_t* schedule, std::size_t blocks,
                                                 const Keys& keys, Macs& macs) noexcept {
    constexpr std::size_t kLanes = sizeof(V) / sizeof(std::uint32_t);
    // sizeof, not alignof: that is 16 for both without -mavx.
    alignas(sizeof(V)) std::array<std::uint32_t, 8 * kLanes> state;
    alignas(sizeof(V)) std::array<std::uint32_t, 64 * kLanes> outer{};
    for (std::size_t word = 0; word < 8; ++word) {
      for (std::size_t lane = 0; lane < kLanes; ++lane) {
        state[word * kLanes + lane] = keys[lane]->ipad_state_[word];
      }
    }
    for (std::size_t block = 0; block < blocks; ++block) {
      sha256_rounds(reinterpret_cast<V*>(state.data()),
                    schedule + block / kLanes * kLanes * 64 + block % kLanes, kLanes);
    }
    // The inner hash and the padding of a 96-byte message.
    std::copy(state.begin(), state.end(), outer.begin());
    for (std::size_t lane = 0; lane < kLanes; ++lane) {
      outer[8 * kLanes + lane] = 0x80000000U;
      outer[15 * kLanes + lane] = 96 * 8;
    }
    sha256_schedule(reinterpret_cast<V*>(outer.data()));
    for (std::size_t word = 0; word < 8; ++word) {
      for (std::size_t lane = 0; lane < kLanes; ++lane) {
        state[word * kLanes + lane] = keys[lane]->opad_state_[word];
      }
    }
    sha256_rounds(reinterpret_cast<V*>(state.data()), reinterpret_cast<const V*>(outer.data()), 1);
    for (std::size_t word = 0; word < 8; ++word) {
      for (std::size_t lane = 0; lane < kLanes; ++lane) {
        macs[lane][word] = state[word * kLanes + lane];
      }
    }
    fast_zero(state.data(), sizeof(state));
    fast_zero(outer.data(), sizeof(outer));
  }

  static void expand4(const std::uint8_t* message, std::size_t blocks,
                      std::uint32_t* schedule) noexcept {
    expand<U32x4>(message, blocks, schedule);
  }
  static void hash4(const std::uint32_t* schedule, std::size_t blocks, const Keys& keys,
                    Macs& macs) noexcept {
    hash<U32x4>(schedule, blocks, keys, macs);
  }
  __attribute__((target("avx2"))) static void expand8(const std::uint8_t* message,
                                                      std::size_t blocks,
                                                      std::uint32_t* schedule) noexcept {
    expand<U32x8>(message, blocks, schedule);
  }
  __attribute__((target("avx2"))) static void hash8(const std::uint32_t* schedule,
                                                    std::size_t blocks, const Keys& keys,
                                                    Macs& macs) noexcept {
    hash<U32x8>(schedule, blocks, keys, macs);
  }

  // --- SHA instructions: two keys side by side ---
  // One such instruction takes four cycles, but the next may start after two:
  // a single key leaves half of the unit idle.

  __attribute__((target("sha,sse4.1,ssse3"))) static void expand_words(
      __m128i w0, __m128i w1, __m128i w2, __m128i w3, __m128i* schedule) noexcept {
    const auto* const constants = reinterpret_cast<const __m128i*>(kSha256K.data());
    for (std::size_t i = 0; i < 16; ++i) {
      _mm_store_si128(schedule + i, _mm_add_epi32(w0, _mm_load_si128(constants + i)));
      const __m128i sum =
          _mm_add_epi32(_mm_sha256msg1_epu32(w0, w1), _mm_alignr_epi8(w3, w2, 4));
      w0 = w1;
      w1 = w2;
      w2 = w3;
      w3 = _mm_sha256msg2_epu32(sum, w3);
    }
  }

  __attribute__((target("sha,sse4.1,ssse3"))) static void expand_shani(
      const std::uint8_t* message, std::size_t blocks, std::uint32_t* schedule) noexcept {
    const __m128i swap = _mm_set_epi64x(0x0c0d0e0f08090a0bLL, 0x0405060700010203LL);
    const auto* in = reinterpret_cast<const __m128i*>(message);
    auto* out = reinterpret_cast<__m128i*>(schedule);
    for (std::size_t block = 0; block < blocks; ++block, in += 4, out += 16) {
      expand_words(_mm_shuffle_epi8(_mm_loadu_si128(in), swap),
                   _mm_shuffle_epi8(_mm_loadu_si128(in + 1), swap),
                   _mm_shuffle_epi8(_mm_loadu_si128(in + 2), swap),
                   _mm_shuffle_epi8(_mm_loadu_si128(in + 3), swap), out);
    }
  }

  // Blocks of two messages, each under its own state; the messages may be one.
  __attribute__((target("sha,sse4.1,ssse3"))) static void rounds_shani(
      const std::array<std::uint32_t, 8>& from1, const std::array<std::uint32_t, 8>& from2,
      const __m128i* schedule1, const __m128i* schedule2, std::size_t blocks,
      __m128i* digests) noexcept {
    __m128i abef[2];
    __m128i cdgh[2];
    for (std::size_t key = 0; key < 2; ++key) {
      const auto* const words = reinterpret_cast<const __m128i*>((key == 0 ? from1 : from2).data());
      const __m128i cdab = _mm_shuffle_epi32(_mm_loadu_si128(words), 0xB1);
      const __m128i efgh = _mm_shuffle_epi32(_mm_loadu_si128(words + 1), 0x1B);
      abef[key] = _mm_alignr_epi8(cdab, efgh, 8);
      cdgh[key] = _mm_blend_epi16(efgh, cdab, 0xF0);
    }
    for (std::size_t block = 0; block < blocks; ++block, schedule1 += 16, schedule2 += 16) {
      __m128i abef1 = abef[0], cdgh1 = cdgh[0], abef2 = abef[1], cdgh2 = cdgh[1];
      for (std::size_t i = 0; i < 16; ++i) {
        const __m128i w1 = _mm_load_si128(schedule1 + i);
        const __m128i w2 = _mm_load_si128(schedule2 + i);
        cdgh1 = _mm_sha256rnds2_epu32(cdgh1, abef1, w1);
        cdgh2 = _mm_sha256rnds2_epu32(cdgh2, abef2, w2);
        abef1 = _mm_sha256rnds2_epu32(abef1, cdgh1, _mm_shuffle_epi32(w1, 0x0E));
        abef2 = _mm_sha256rnds2_epu32(abef2, cdgh2, _mm_shuffle_epi32(w2, 0x0E));
      }
      abef[0] = _mm_add_epi32(abef[0], abef1);
      cdgh[0] = _mm_add_epi32(cdgh[0], cdgh1);
      abef[1] = _mm_add_epi32(abef[1], abef2);
      cdgh[1] = _mm_add_epi32(cdgh[1], cdgh2);
    }
    for (std::size_t key = 0; key < 2; ++key) {
      const __m128i feba = _mm_shuffle_epi32(abef[key], 0x1B);
      const __m128i dchg = _mm_shuffle_epi32(cdgh[key], 0xB1);
      digests[2 * key] = _mm_blend_epi16(feba, dchg, 0xF0);
      digests[2 * key + 1] = _mm_alignr_epi8(dchg, feba, 8);
    }
  }

  __attribute__((target("sha,sse4.1,ssse3"))) static void hash_shani(
      const std::uint32_t* schedule, std::size_t blocks, const Keys& keys, Macs& macs) noexcept {
    const auto* const shared = reinterpret_cast<const __m128i*>(schedule);
    __m128i digests[4];
    __m128i outer[32];
    rounds_shani(keys[0]->ipad_state_, keys[1]->ipad_state_, shared, shared, blocks, digests);
    // The inner hash and the padding of a 96-byte message.
    const __m128i end = _mm_set_epi32(0, 0, 0, static_cast<int>(0x80000000U));
    const __m128i bits = _mm_set_epi32(96 * 8, 0, 0, 0);
    expand_words(digests[0], digests[1], end, bits, outer);
    expand_words(digests[2], digests[3], end, bits, outer + 16);
    rounds_shani(keys[0]->opad_state_, keys[1]->opad_state_, outer, outer + 16, 1, digests);
    for (std::size_t key = 0; key < 2; ++key) {
      auto* const words = reinterpret_cast<__m128i*>(macs[key].data());
      _mm_storeu_si128(words, digests[2 * key]);
      _mm_storeu_si128(words + 1, digests[2 * key + 1]);
    }
    fast_zero(digests, sizeof(digests));
    fast_zero(outer, sizeof(outer));
  }

  static const Engine& engine(std::size_t lanes) noexcept {
    static constexpr Engine two{2, expand_shani, hash_shani};
    static constexpr Engine four{4, expand4, hash4};
    static constexpr Engine eight{8, expand8, hash8};
    static const bool avx2 = __builtin_cpu_supports("avx2") != 0;
    if (cpu_has_shani() && lanes != 4 && lanes != 8) return two;
    return avx2 && lanes != 4 ? eight : four;
  }

  // find_hmac_key() from keys[next] on.
  static std::size_t find(const Engine& engine, std::span<const HmacSha256Key* const> keys,
                          std::size_t next, std::span<const std::uint8_t> a,
                          std::span<const std::uint8_t> b, std::span<const std::uint8_t> c,
                          std::span<const std::uint8_t, 28> expected,
                          std::array<std::uint8_t, 32>& mac) {
    alignas(32) std::array<std::uint32_t, kMaxBlocks * 64> schedule;
    const std::size_t size = a.size() + b.size() + c.size();
    const std::size_t blocks = (size + 9 + 63) / 64;
    {
      std::array<std::uint8_t, kMaxBlocks * 64> message;
      std::uint8_t* end = message.data();
      for (const auto part : {a, b, c}) end = std::copy(part.begin(), part.end(), end);
      *end++ = 0x80;
      std::fill(end, message.data() + blocks * 64, std::uint8_t{0});
      // The length counts the inner pad block in front of the message.
      store_be32(message.data() + blocks * 64 - 4, static_cast<std::uint32_t>((64 + size) * 8));
      engine.expand(message.data(), blocks, schedule.data());
    }
    std::array<std::uint32_t, 7> want;
    for (std::size_t word = 0; word < want.size(); ++word) {
      want[word] = load_be32(expected.data() + 4 * word);
    }

    Macs macs;
    std::size_t found = keys.size();
    while (found == keys.size()) {
      Keys group;
      std::array<std::size_t, kMaxLanes> index;
      std::size_t used = 0;
      for (; used < engine.lanes && next < keys.size(); ++next) {
        if (keys[next] == nullptr) continue;
        if (!keys[next]->valid_) fail("hmac key moved-from");
        group[used] = keys[next];
        index[used++] = next;
      }
      if (used == 0) break;
      for (std::size_t lane = used; lane < engine.lanes; ++lane) group[lane] = group[0];
      engine.hash(schedule.data(), blocks, group, macs);
      for (std::size_t lane = 0; lane < used; ++lane) {
        std::uint32_t difference = 0;
        for (std::size_t word = 0; word < want.size(); ++word) {
          difference |= macs[lane][word] ^ want[word];
        }
        if (difference != 0) continue;
        found = index[lane];
        for (std::size_t word = 0; word < 8; ++word) store_be32(&mac[4 * word], macs[lane][word]);
        break;
      }
    }
    fast_zero(macs.data(), sizeof(macs));
    return found;
  }
};
#endif

std::size_t find_hmac_key(std::span<const HmacSha256Key* const> keys,
                          std::span<const std::uint8_t> a, std::span<const std::uint8_t> b,
                          std::span<const std::uint8_t> c,
                          std::span<const std::uint8_t, 28> expected,
                          std::array<std::uint8_t, 32>& mac, std::size_t lanes) {
#if MTDD_HAVE_SHANI
  // Two keys are as fast one by one.
  const bool together = (lanes == 0 ? keys.size() > 2 : lanes != 1) &&
                        a.size() + b.size() + c.size() <= HmacSha256Lanes::kMaxMessage;
#else
  (void)lanes;
#endif
  for (std::size_t next = 0; next < keys.size(); ++next) {
    if (keys[next] == nullptr) continue;
    mac = keys[next]->mac(a, b, c);
    if (constant_time_equal(std::span<const std::uint8_t>(mac).first(28), expected)) return next;
#if MTDD_HAVE_SHANI
    if (together) {
      return HmacSha256Lanes::find(HmacSha256Lanes::engine(lanes), keys, next + 1, a, b, c,
                                   expected, mac);
    }
#endif
  }
  return keys.size();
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

std::uint32_t crc32_portable_impl(std::uint32_t prev, std::span<const std::uint8_t> data) {
  const auto& table = crc32_table();
  std::uint32_t c = ~prev;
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
    std::uint32_t prev, std::span<const std::uint8_t> data) {
  const std::uint8_t* const p = data.data();
  const std::size_t n = data.size();

  __m128i x0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p));
  __m128i x1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 16));
  __m128i x2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 32));
  __m128i x3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + 48));
  x0 = _mm_xor_si128(x0, _mm_set_epi64x(0LL, static_cast<long long>(static_cast<std::uint32_t>(~prev))));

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

__attribute__((target("vpclmulqdq,avx2,pclmul,sse4.1"), always_inline)) inline __m256i
crc_fold256_vpclmul(__m256i x, __m256i k, __m256i d) noexcept {
  return _mm256_xor_si256(
      _mm256_xor_si256(_mm256_clmulepi64_epi128(x, k, 0x00),
                       _mm256_clmulepi64_epi128(x, k, 0x11)),
      d);
}

// Reflected IEEE 802.3 CRC-32 (0xEDB88320) via 256-bit VPCLMULQDQ folding
// (128 bytes/iter) + Barrett reduction. Precondition: data.size() >= 128.
__attribute__((target("vpclmulqdq,avx2,pclmul,sse4.1"))) std::uint32_t crc32_vpclmul(
    std::uint32_t prev, std::span<const std::uint8_t> data) noexcept {
  const std::uint8_t* const p = data.data();
  const std::size_t n = data.size();

  // Verified Intel-paper folding constants for IEEE 802.3 polynomial 0x104C11DB7:
  // k1024: (t=992, t=1056), k512: (t=480, t=544), k256: (t=224, t=288), k128: (t=96, t=160).
  const __m256i k1024 =
      _mm256_set_epi64x(0x14a7fe880LL, 0x1e88ef372LL, 0x14a7fe880LL, 0x1e88ef372LL);
  const __m256i k512 =
      _mm256_set_epi64x(0x1c6e41596LL, 0x154442bd4LL, 0x1c6e41596LL, 0x154442bd4LL);
  const __m256i k256 =
      _mm256_set_epi64x(0x15a546366LL, 0x0f1da05aaLL, 0x15a546366LL, 0x0f1da05aaLL);
  const __m128i k128 = _mm_set_epi64x(0x0ccaa009eLL, 0x1751997d0LL);

  __m256i x0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
  __m256i x1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32));
  __m256i x2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64));
  __m256i x3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96));
  x0 = _mm256_xor_si256(
      x0, _mm256_set_epi64x(0, 0, 0, static_cast<long long>(static_cast<std::uint32_t>(~prev))));

  std::size_t off = 128;
  while (n - off >= 128) {
    x0 = crc_fold256_vpclmul(x0, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off)));
    x1 = crc_fold256_vpclmul(x1, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 32)));
    x2 = crc_fold256_vpclmul(x2, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 64)));
    x3 = crc_fold256_vpclmul(x3, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 96)));
    off += 128;
  }

  x2 = crc_fold256_vpclmul(x0, k512, x2);
  x3 = crc_fold256_vpclmul(x1, k512, x3);
  x3 = crc_fold256_vpclmul(x2, k256, x3);

  __m128i y = crc32_fold128(_mm256_castsi256_si128(x3), k128, _mm256_extracti128_si256(x3, 1));
  while (n - off >= 16) {
    y = crc32_fold128(y, k128, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off)));
    off += 16;
  }

  const __m128i mask32 = _mm_set_epi64x(0LL, 0xffffffffLL);
  __m128i t = _mm_xor_si128(_mm_clmulepi64_si128(y, k128, 0x10), _mm_srli_si128(y, 8));
  const __m128i k64 = _mm_set_epi64x(0LL, 0x163cd6124LL);
  t = _mm_xor_si128(_mm_clmulepi64_si128(_mm_and_si128(t, mask32), k64, 0x00),
                    _mm_srli_si128(t, 4));

  const __m128i kbar = _mm_set_epi64x(0x1db710641LL, 0x1f7011641LL);
  const __m128i q = _mm_and_si128(_mm_clmulepi64_si128(_mm_and_si128(t, mask32), kbar, 0x00),
                                  mask32);
  const __m128i r = _mm_xor_si128(_mm_clmulepi64_si128(q, kbar, 0x10), t);
  std::uint32_t crc = static_cast<std::uint32_t>(_mm_extract_epi32(r, 1));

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

bool cpu_has_vpclmul_avx2_sse41() {
  static const bool supported = (__builtin_cpu_supports("vpclmulqdq") != 0) &&
                                (__builtin_cpu_supports("avx2") != 0) &&
                                (__builtin_cpu_supports("pclmul") != 0) &&
                                (__builtin_cpu_supports("sse4.1") != 0);
  return supported;
}
#else
#define MTDD_HAVE_PCLMUL_CRC32 0
#endif

}  // namespace

std::uint32_t crc32_update(std::uint32_t prev, std::span<const std::uint8_t> data) {
  // IEEE 802.3 CRC-32 (reflected polynomial 0xEDB88320), as used by MTProxy RPC.
#if MTDD_HAVE_PCLMUL_CRC32
  if (data.size() >= 128 && cpu_has_vpclmul_avx2_sse41()) return crc32_vpclmul(prev, data);
  if (data.size() >= 64 && cpu_has_pclmul_sse41()) return crc32_pclmul(prev, data);
#endif
  return crc32_portable_impl(prev, data);
}

std::uint32_t crc32(std::span<const std::uint8_t> data) {
  return crc32_update(0, data);
}

bool constant_time_equal(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b) {
  if (a.size() != b.size()) return false;
  if (a.empty()) return true;
  return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

void secure_zero(std::span<std::uint8_t> data) {
  fast_zero(data.data(), data.size());
}

void secure_zero(void* data, std::size_t size) {
  fast_zero(data, size);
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

// A second precomputed table for 16 * 256^i * B eliminates the 4 point
// doublings between odd and even nibbles in fixed-base scalar multiplication.
struct Ed25519DualTable {
  Ed25519BaseTable even{};  // 256^i * B
  Ed25519BaseTable odd{};   // 16 * 256^i * B
};

const Ed25519DualTable& ed25519_dual_table() {
  static const Ed25519DualTable table = [] {
    constexpr Fe kBx{{0x62d608f25d51aULL, 0x412a4b4f6592aULL, 0x75b7171a4b31dULL,
                      0x1ff60527118feULL, 0x216936d3cd6e5ULL}};
    constexpr Fe kBy{{0x6666666666658ULL, 0x4ccccccccccccULL, 0x1999999999999ULL,
                      0x3333333333333ULL, 0x6666666666666ULL}};
    constexpr Fe kD2{{0x69b9426b2f159ULL, 0x35050762add7aULL, 0x3cf44c0038052ULL,
                      0x6738cc7407977ULL, 0x2406d9dc56dffULL}};
    Ed25519DualTable out{};
    auto fill_row = [&](std::array<GePrecomp, 8>& row, const GeP3& base) {
      const GeCached cached{fe_add(base.Y, base.X), fe_sub(base.Y, base.X), base.Z,
                            fe_mul(base.T, kD2)};
      GeP3 cur = base;
      for (std::size_t k = 0; k < 8; ++k) {
        const Fe zinv = fe_invert(cur.Z);
        const Fe x = fe_mul(cur.X, zinv);
        const Fe y = fe_mul(cur.Y, zinv);
        row[k] = GePrecomp{fe_add(y, x), fe_sub(y, x), fe_mul(fe_mul(x, y), kD2)};
        if (k < 7) cur = ge_p1p1_to_p3(ge_add(cur, cached));
      }
    };
    GeP3 bi{kBx, kBy, fe_one(), fe_mul(kBx, kBy)};
    for (std::size_t i = 0; i < 32; ++i) {
      fill_row(out.even[i], bi);
      GeP2 p2 = ge_p3_to_p2(bi);
      for (int step = 0; step < 3; ++step) p2 = ge_p1p1_to_p2(ge_p2_dbl(p2));
      const GeP3 bi16 = ge_p1p1_to_p3(ge_p2_dbl(p2));
      fill_row(out.odd[i], bi16);
      if (i < 31) {
        p2 = ge_p3_to_p2(bi16);
        for (int step = 0; step < 3; ++step) p2 = ge_p1p1_to_p2(ge_p2_dbl(p2));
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

GePrecomp select_precomp(const Ed25519BaseTable& table, std::size_t pos, std::int8_t b,
                         GePrecomp& neg_t) noexcept {
  const std::uint8_t bu = static_cast<std::uint8_t>(b);
  const std::uint64_t bneg = static_cast<std::uint64_t>(bu >> 7u);
  const std::uint8_t neg_mask_u8 = static_cast<std::uint8_t>(0u - bneg);
  const std::uint8_t babs =
      static_cast<std::uint8_t>((bu ^ neg_mask_u8) + static_cast<std::uint8_t>(bneg));

  GePrecomp t{fe_one(), fe_one(), fe_zero()};
  for (std::uint8_t k = 1; k <= 8; ++k) {
    precomp_cmov(t, table[pos][k - 1], ct_eq_mask(babs, k));
  }
  neg_t = GePrecomp{t.y_minus_x, t.y_plus_x, fe_neg(t.xy2d)};
  precomp_cmov(t, neg_t, 0u - bneg);
  return t;
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_AVX2_BMI2_X25519 1

bool cpu_has_avx2_bmi2() {
  static const bool supported =
      (__builtin_cpu_supports("avx2") != 0) && (__builtin_cpu_supports("bmi2") != 0);
  return supported;
}

struct alignas(32) GePrecompAvx2 {
  std::array<std::uint64_t, 16> v{};
};

struct Ed25519DualTableAvx2 {
  std::array<std::array<GePrecompAvx2, 8>, 32> even{};
  std::array<std::array<GePrecompAvx2, 8>, 32> odd{};
};

const Ed25519DualTableAvx2& ed25519_dual_table_avx2() {
  static const Ed25519DualTableAvx2 table = [] {
    const auto& src = ed25519_dual_table();
    Ed25519DualTableAvx2 out{};
    auto copy_half = [](std::array<std::array<GePrecompAvx2, 8>, 32>& dst,
                        const Ed25519BaseTable& from) {
      for (std::size_t i = 0; i < 32; ++i) {
        for (std::size_t k = 0; k < 8; ++k) {
          auto& d = dst[i][k].v;
          const auto& s = from[i][k];
          // One vector per field element, with the three tails in the fourth vector.
          for (std::size_t j = 0; j < 4; ++j) {
            d[j] = s.y_plus_x.v[j];
            d[4 + j] = s.y_minus_x.v[j];
            d[8 + j] = s.xy2d.v[j];
          }
          d[12] = s.y_plus_x.v[4];
          d[13] = s.y_minus_x.v[4];
          d[14] = s.xy2d.v[4];
        }
      }
    };
    copy_half(out.even, src.even);
    copy_half(out.odd, src.odd);
    return out;
  }();
  return table;
}

__attribute__((target("avx2,bmi2"))) inline Fe fe_add_lazy(const Fe& a, const Fe& b) noexcept {
  return Fe{{a.v[0] + b.v[0], a.v[1] + b.v[1], a.v[2] + b.v[2], a.v[3] + b.v[3], a.v[4] + b.v[4]}};
}

__attribute__((target("avx2,bmi2"))) inline Fe fe_sub_lazy(const Fe& a, const Fe& b) noexcept {
  return Fe{{a.v[0] + kTwoP0 - b.v[0], a.v[1] + kTwoP1 - b.v[1], a.v[2] + kTwoP1 - b.v[2],
             a.v[3] + kTwoP1 - b.v[3], a.v[4] + kTwoP1 - b.v[4]}};
}

__attribute__((target("avx2,bmi2"))) inline Fe fe_mul_lazy(const Fe& a, const Fe& b) noexcept {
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
  u128 wrap = mul64(u128_shr51(t4), 19u);
  wrap += r.v[0];
  r.v[0] = u128_lo51(wrap);
  r.v[1] += u128_shr51(wrap);
  return r;
}

__attribute__((target("avx2,bmi2"))) inline void select_precomp_avx2(
    const std::array<std::array<GePrecompAvx2, 8>, 32>& table, std::size_t pos, std::int8_t b,
    GePrecomp& t, Fe& neg_xy2d) noexcept {
  const std::uint8_t bu = static_cast<std::uint8_t>(b);
  const std::uint64_t bneg = static_cast<std::uint64_t>(bu >> 7u);
  const std::uint8_t neg_mask_u8 = static_cast<std::uint8_t>(0u - bneg);
  const std::uint8_t babs =
      static_cast<std::uint8_t>((bu ^ neg_mask_u8) + static_cast<std::uint8_t>(bneg));

  const __m256i vbabs = _mm256_set1_epi64x(static_cast<long long>(babs));
  const __m256i zmask = _mm256_cmpeq_epi64(vbabs, _mm256_setzero_si256());
  __m256i acc0 = _mm256_and_si256(zmask, _mm256_set_epi64x(0, 0, 0, 1));
  __m256i acc1 = acc0;
  __m256i acc2 = _mm256_setzero_si256();
  __m256i acc3 = _mm256_setzero_si256();

  // Scan all eight entries; unrolling makes each comparison and load offset constant.
#pragma GCC unroll 8
  for (std::uint8_t k = 1; k <= 8; ++k) {
    const __m256i m = _mm256_cmpeq_epi64(vbabs, _mm256_set1_epi64x(static_cast<long long>(k)));
    const std::uint64_t* const ptr = table[pos][k - 1].v.data();
    acc0 = _mm256_or_si256(acc0, _mm256_and_si256(m, _mm256_load_si256(reinterpret_cast<const __m256i*>(ptr + 0))));
    acc1 = _mm256_or_si256(acc1, _mm256_and_si256(m, _mm256_load_si256(reinterpret_cast<const __m256i*>(ptr + 4))));
    acc2 = _mm256_or_si256(acc2, _mm256_and_si256(m, _mm256_load_si256(reinterpret_cast<const __m256i*>(ptr + 8))));
    acc3 = _mm256_or_si256(acc3, _mm256_and_si256(m, _mm256_load_si256(reinterpret_cast<const __m256i*>(ptr + 12))));
  }

  alignas(32) std::array<std::uint64_t, 16> raw{};
  // For a negative digit swap Y+X and Y-X in registers, then negate xy2d below.
  const std::uint64_t nmask = 0u - bneg;
  const __m256i sign = _mm256_set1_epi64x(-static_cast<long long>(bneg));
  const __m256i swap = _mm256_and_si256(sign, _mm256_xor_si256(acc0, acc1));
  _mm256_store_si256(reinterpret_cast<__m256i*>(raw.data() + 0), _mm256_xor_si256(acc0, swap));
  _mm256_store_si256(reinterpret_cast<__m256i*>(raw.data() + 4), _mm256_xor_si256(acc1, swap));
  _mm256_store_si256(reinterpret_cast<__m256i*>(raw.data() + 8), acc2);
  _mm256_store_si256(reinterpret_cast<__m256i*>(raw.data() + 12), acc3);

  for (std::size_t j = 0; j < 4; ++j) {
    t.y_plus_x.v[j] = raw[j];
    t.y_minus_x.v[j] = raw[4 + j];
    t.xy2d.v[j] = raw[8 + j];
  }
  const auto tail_swap = nmask & (raw[12] ^ raw[13]);
  t.y_plus_x.v[4] = raw[12] ^ tail_swap;
  t.y_minus_x.v[4] = raw[13] ^ tail_swap;
  t.xy2d.v[4] = raw[14];
  neg_xy2d = fe_neg(t.xy2d);
  fe_cmov(t.xy2d, neg_xy2d, nmask);
  fast_zero(raw.data(), raw.size() * sizeof(std::uint64_t));
}

__attribute__((target("avx2,bmi2"), always_inline)) inline GeP1P1 ge_madd_lazy(
    const GeP3& p, const GePrecomp& q) noexcept {
  const Fe a = fe_mul_lazy(fe_add_lazy(p.Y, p.X), q.y_plus_x);
  const Fe b = fe_mul_lazy(fe_sub_lazy(p.Y, p.X), q.y_minus_x);
  const Fe c = fe_mul_lazy(q.xy2d, p.T);
  const Fe d_val = fe_add_lazy(p.Z, p.Z);
  return GeP1P1{fe_sub_lazy(a, b), fe_add_lazy(a, b), fe_add_lazy(d_val, c), fe_sub_lazy(d_val, c)};
}

__attribute__((target("avx2,bmi2"), always_inline)) inline void ge_madd_assign_lazy(
    GeP3& h, const GePrecomp& t) noexcept {
  const GeP1P1 r = ge_madd_lazy(h, t);
  // All inputs now live in r; write back directly without copying a temporary GeP3.
  h.X = fe_mul_lazy(r.X, r.T);
  h.Y = fe_mul_lazy(r.Y, r.Z);
  h.Z = fe_mul_lazy(r.Z, r.T);
  h.T = fe_mul_lazy(r.X, r.Y);
}

__attribute__((target("avx2,bmi2"))) void x25519_num_den_avx2(
    std::span<const std::uint8_t, 32> private_key, Fe& num, Fe& den) noexcept {
  std::array<std::uint8_t, 32> e{};
  std::memcpy(e.data(), private_key.data(), e.size());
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

  const auto& dual = ed25519_dual_table_avx2();
  GeP3 h{fe_zero(), fe_one(), fe_one(), fe_zero()};
  GePrecomp t{};
  Fe neg_xy2d{};
  for (std::size_t i = 0; i < 32; ++i) {
    select_precomp_avx2(dual.odd, i, digits[2 * i + 1], t, neg_xy2d);
    ge_madd_assign_lazy(h, t);
  }
  for (std::size_t i = 0; i < 31; ++i) {
    select_precomp_avx2(dual.even, i, digits[2 * i], t, neg_xy2d);
    ge_madd_assign_lazy(h, t);
  }
  select_precomp_avx2(dual.even, 31, digits[62], t, neg_xy2d);
  const GeP1P1 last = ge_madd_lazy(h, t);
  const Fe y = fe_mul_lazy(last.Y, last.Z);
  const Fe z = fe_mul_lazy(last.Z, last.T);
  num = fe_add(z, y);
  den = fe_sub(z, y);

  secure_zero(e);
  secure_zero(digits.data(), digits.size());
  secure_zero(&t, sizeof(t));
  secure_zero(&neg_xy2d, sizeof(neg_xy2d));
  secure_zero(&h, sizeof(h));
}

// Radix-2^64 path for CPUs with BMI2 (mulx) and ADX (adcx/adox). A field
// element is four 64-bit limbs holding any value below 2^256 (not necessarily
// below p); 2^256 == 38 (mod p) folds overflow back in. Arithmetic is
// straight-line asm, so there are no secret-dependent branches or addresses.
bool cpu_has_x25519_adx() {
  static const bool supported = [] {
    if (__builtin_cpu_supports("avx2") == 0 || __builtin_cpu_supports("bmi2") == 0) {
      return false;
    }
    unsigned eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx) == 0) return false;
    return (ebx & (1u << 19)) != 0;  // CPUID.(EAX=7,ECX=0):EBX.ADX
  }();
  return supported;
}

struct Fe64 {
  std::array<std::uint64_t, 4> v{};
};

// (a + b) mod 2^256 with the carry folded back as 38; result < 2^256.
inline Fe64 fe64_add(const Fe64& a, const Fe64& b) noexcept {
  std::uint64_t r0 = a.v[0], r1 = a.v[1], r2 = a.v[2], r3 = a.v[3], t = 0;
  __asm__(
      "addq 0(%[b]), %[r0]\n\t"
      "adcq 8(%[b]), %[r1]\n\t"
      "adcq 16(%[b]), %[r2]\n\t"
      "adcq 24(%[b]), %[r3]\n\t"
      "sbbq %[t], %[t]\n\t"
      "andl $38, %k[t]\n\t"
      "addq %[t], %[r0]\n\t"
      "adcq $0, %[r1]\n\t"
      "adcq $0, %[r2]\n\t"
      "adcq $0, %[r3]\n\t"
      "sbbq %[t], %[t]\n\t"
      "andl $38, %k[t]\n\t"
      "addq %[t], %[r0]\n\t"
      : [r0] "+&r"(r0), [r1] "+&r"(r1), [r2] "+&r"(r2), [r3] "+&r"(r3), [t] "=&r"(t)
      : [b] "r"(b.v.data()), "m"(b.v)
      : "cc");
  return Fe64{{r0, r1, r2, r3}};
}

// (a - b) mod 2^256 with the borrow folded back as -38; result < 2^256.
inline Fe64 fe64_sub(const Fe64& a, const Fe64& b) noexcept {
  std::uint64_t r0 = a.v[0], r1 = a.v[1], r2 = a.v[2], r3 = a.v[3], t = 0;
  __asm__(
      "subq 0(%[b]), %[r0]\n\t"
      "sbbq 8(%[b]), %[r1]\n\t"
      "sbbq 16(%[b]), %[r2]\n\t"
      "sbbq 24(%[b]), %[r3]\n\t"
      "sbbq %[t], %[t]\n\t"
      "andl $38, %k[t]\n\t"
      "subq %[t], %[r0]\n\t"
      "sbbq $0, %[r1]\n\t"
      "sbbq $0, %[r2]\n\t"
      "sbbq $0, %[r3]\n\t"
      "sbbq %[t], %[t]\n\t"
      "andl $38, %k[t]\n\t"
      "subq %[t], %[r0]\n\t"
      : [r0] "+&r"(r0), [r1] "+&r"(r1), [r2] "+&r"(r2), [r3] "+&r"(r3), [t] "=&r"(t)
      : [b] "r"(b.v.data()), "m"(b.v)
      : "cc");
  return Fe64{{r0, r1, r2, r3}};
}

// a * b, reduced to below 2^256. Rows 1..3 of the 4x4 schoolbook product run
// two independent carry chains (adcx on CF for low halves, adox on OF for high
// halves); the high 256 bits are then multiplied by 38 and folded in.
inline Fe64 fe64_mul(const Fe64& a, const Fe64& b) noexcept {
  std::array<std::uint64_t, 3> low{};
  std::uint64_t ra = 0, rb = 0, rc = 0, rd = 0, re = 0, lo = 0, hi = 0, z = 0;
  __asm__(
      // Row 0: r0..r4 = a * b0 in A, B, C, D, E.
      "movq 0(%[b]), %%rdx\n\t"
      "mulxq 0(%[a]), %[A], %[B]\n\t"
      "mulxq 8(%[a]), %[lo], %[C]\n\t"
      "addq %[lo], %[B]\n\t"
      "mulxq 16(%[a]), %[lo], %[D]\n\t"
      "adcq %[lo], %[C]\n\t"
      "mulxq 24(%[a]), %[lo], %[E]\n\t"
      "adcq %[lo], %[D]\n\t"
      "adcq $0, %[E]\n\t"
      "movq %[A], 0(%[t])\n\t"
      // Row 1: r1..r5 in B, C, D, E, A.
      "movq 8(%[b]), %%rdx\n\t"
      "xorl %k[z], %k[z]\n\t"
      "mulxq 0(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[B]\n\t"
      "adoxq %[hi], %[C]\n\t"
      "mulxq 8(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[C]\n\t"
      "adoxq %[hi], %[D]\n\t"
      "mulxq 16(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[D]\n\t"
      "adoxq %[hi], %[E]\n\t"
      "mulxq 24(%[a]), %[lo], %[A]\n\t"
      "adcxq %[lo], %[E]\n\t"
      "adoxq %[z], %[A]\n\t"
      "adcxq %[z], %[A]\n\t"
      "movq %[B], 8(%[t])\n\t"
      // Row 2: r2..r6 in C, D, E, A, B.
      "movq 16(%[b]), %%rdx\n\t"
      "xorl %k[z], %k[z]\n\t"
      "mulxq 0(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[C]\n\t"
      "adoxq %[hi], %[D]\n\t"
      "mulxq 8(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[D]\n\t"
      "adoxq %[hi], %[E]\n\t"
      "mulxq 16(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[E]\n\t"
      "adoxq %[hi], %[A]\n\t"
      "mulxq 24(%[a]), %[lo], %[B]\n\t"
      "adcxq %[lo], %[A]\n\t"
      "adoxq %[z], %[B]\n\t"
      "adcxq %[z], %[B]\n\t"
      "movq %[C], 16(%[t])\n\t"
      // Row 3: r3..r7 in D, E, A, B, C.
      "movq 24(%[b]), %%rdx\n\t"
      "xorl %k[z], %k[z]\n\t"
      "mulxq 0(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[D]\n\t"
      "adoxq %[hi], %[E]\n\t"
      "mulxq 8(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[E]\n\t"
      "adoxq %[hi], %[A]\n\t"
      "mulxq 16(%[a]), %[lo], %[hi]\n\t"
      "adcxq %[lo], %[A]\n\t"
      "adoxq %[hi], %[B]\n\t"
      "mulxq 24(%[a]), %[lo], %[C]\n\t"
      "adcxq %[lo], %[B]\n\t"
      "adoxq %[z], %[C]\n\t"
      "adcxq %[z], %[C]\n\t"
      // Fold: r0..r3 + 38 * (r4..r7) with r4 = E, r5 = A, r6 = B, r7 = C.
      "movl $38, %%edx\n\t"
      "xorl %k[z], %k[z]\n\t"
      "mulxq %[E], %[lo], %[E]\n\t"
      "adcxq 0(%[t]), %[lo]\n\t"
      "movq %[lo], 0(%[t])\n\t"
      "mulxq %[A], %[lo], %[A]\n\t"
      "adcxq 8(%[t]), %[lo]\n\t"
      "adoxq %[E], %[lo]\n\t"
      "movq %[lo], 8(%[t])\n\t"
      "mulxq %[B], %[lo], %[B]\n\t"
      "adcxq 16(%[t]), %[lo]\n\t"
      "adoxq %[A], %[lo]\n\t"
      "movq %[lo], 16(%[t])\n\t"
      "mulxq %[C], %[lo], %[C]\n\t"
      "adcxq %[D], %[lo]\n\t"
      "adoxq %[B], %[lo]\n\t"
      "adcxq %[z], %[C]\n\t"
      "adoxq %[z], %[C]\n\t"
      // C < 2^7 is the remaining top word; fold it, then the final carry.
      "imulq $38, %[C], %[C]\n\t"
      "movq 0(%[t]), %[D]\n\t"
      "movq 8(%[t]), %[E]\n\t"
      "movq 16(%[t]), %[A]\n\t"
      "addq %[C], %[D]\n\t"
      "adcq %[z], %[E]\n\t"
      "adcq %[z], %[A]\n\t"
      "adcq %[z], %[lo]\n\t"
      "sbbq %[B], %[B]\n\t"
      "andl $38, %k[B]\n\t"
      "addq %[B], %[D]\n\t"
      : [A] "=&r"(ra), [B] "=&r"(rb), [C] "=&r"(rc), [D] "=&r"(rd), [E] "=&r"(re),
        [lo] "=&r"(lo), [hi] "=&r"(hi), [z] "=&r"(z)
      : [a] "r"(a.v.data()), [b] "r"(b.v.data()), [t] "r"(low.data())
      : "rdx", "cc", "memory");
  return Fe64{{rd, re, ra, lo}};
}

inline void fe64_cmov(Fe64& dst, const Fe64& src, std::uint64_t mask) noexcept {
  for (std::size_t i = 0; i < 4; ++i) dst.v[i] ^= mask & (dst.v[i] ^ src.v[i]);
}

Fe64 fe64_from_fe(const Fe& a) noexcept {
  const auto bytes = fe_tobytes(a);
  Fe64 r{};
  for (std::size_t i = 0; i < 4; ++i) {
    for (std::size_t b = 0; b < 8; ++b) {
      r.v[i] |= static_cast<std::uint64_t>(bytes[i * 8 + b]) << (8 * b);
    }
  }
  return r;
}

inline Fe fe_from_fe64(const Fe64& a) noexcept {
  Fe r{{a.v[0] & kMask51, ((a.v[0] >> 51) | (a.v[1] << 13)) & kMask51,
        ((a.v[1] >> 38) | (a.v[2] << 26)) & kMask51, ((a.v[2] >> 25) | (a.v[3] << 39)) & kMask51,
        (a.v[3] >> 12) & kMask51}};
  r.v[0] += (a.v[3] >> 63) * 19;  // bit 255: 2^255 == 19 (mod p)
  return r;
}

// Canonical y+x, y-x, xy2d as 4-limb words: 96 bytes, three AVX2 vectors.
struct alignas(32) GePrecomp64 {
  std::array<std::uint64_t, 12> v{};
};

struct Ed25519DualTable64 {
  std::array<std::array<GePrecomp64, 8>, 32> even{};
  std::array<std::array<GePrecomp64, 8>, 32> odd{};
};

const Ed25519DualTable64& ed25519_dual_table64() {
  static const Ed25519DualTable64 table = [] {
    const auto& src = ed25519_dual_table();
    Ed25519DualTable64 out{};
    auto copy_half = [](std::array<std::array<GePrecomp64, 8>, 32>& dst,
                        const Ed25519BaseTable& from) {
      for (std::size_t i = 0; i < 32; ++i) {
        for (std::size_t k = 0; k < 8; ++k) {
          const Fe64 parts[3] = {fe64_from_fe(from[i][k].y_plus_x),
                                 fe64_from_fe(from[i][k].y_minus_x),
                                 fe64_from_fe(from[i][k].xy2d)};
          for (std::size_t f = 0; f < 3; ++f) {
            for (std::size_t j = 0; j < 4; ++j) dst[i][k].v[4 * f + j] = parts[f].v[j];
          }
        }
      }
    };
    copy_half(out.even, src.even);
    copy_half(out.odd, src.odd);
    return out;
  }();
  return table;
}

struct GePrecompFe64 {
  Fe64 y_plus_x, y_minus_x, xy2d;
};

// Constant-time lookup of b * table[pos] for b in [-8, 8]: every entry is
// loaded and masked, and a negative digit swaps y+x/y-x and negates xy2d.
__attribute__((target("avx2"), noinline)) void select_precomp64(
    const std::array<std::array<GePrecomp64, 8>, 32>& table, std::size_t pos, std::int8_t b,
    GePrecompFe64& t) noexcept {
  const std::uint8_t bu = static_cast<std::uint8_t>(b);
  const std::uint64_t bneg = static_cast<std::uint64_t>(bu >> 7u);
  const std::uint8_t neg_mask_u8 = static_cast<std::uint8_t>(0u - bneg);
  const std::uint8_t babs =
      static_cast<std::uint8_t>((bu ^ neg_mask_u8) + static_cast<std::uint8_t>(bneg));

  const __m256i vbabs = _mm256_set1_epi64x(static_cast<long long>(babs));
  const __m256i zmask = _mm256_cmpeq_epi64(vbabs, _mm256_setzero_si256());
  __m256i acc0 = _mm256_and_si256(zmask, _mm256_set_epi64x(0, 0, 0, 1));
  __m256i acc1 = acc0;
  __m256i acc2 = _mm256_setzero_si256();
#pragma GCC unroll 8
  for (std::uint8_t k = 1; k <= 8; ++k) {
    const __m256i m = _mm256_cmpeq_epi64(vbabs, _mm256_set1_epi64x(static_cast<long long>(k)));
    const auto* const ptr = reinterpret_cast<const __m256i*>(table[pos][k - 1].v.data());
    acc0 = _mm256_or_si256(acc0, _mm256_and_si256(m, _mm256_load_si256(ptr + 0)));
    acc1 = _mm256_or_si256(acc1, _mm256_and_si256(m, _mm256_load_si256(ptr + 1)));
    acc2 = _mm256_or_si256(acc2, _mm256_and_si256(m, _mm256_load_si256(ptr + 2)));
  }
  const __m256i sign = _mm256_set1_epi64x(-static_cast<long long>(bneg));
  const __m256i swap = _mm256_and_si256(sign, _mm256_xor_si256(acc0, acc1));
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(t.y_plus_x.v.data()),
                      _mm256_xor_si256(acc0, swap));
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(t.y_minus_x.v.data()),
                      _mm256_xor_si256(acc1, swap));
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(t.xy2d.v.data()), acc2);
  const Fe64 neg = fe64_sub(Fe64{}, t.xy2d);
  fe64_cmov(t.xy2d, neg, 0u - bneg);
}

struct GeP3Fe64 {
  Fe64 X, Y, Z, T;
};
struct GeP1P1Fe64 {
  Fe64 X, Y, Z, T;
};

inline GeP1P1Fe64 ge_madd64(const GeP3Fe64& p, const GePrecompFe64& q) noexcept {
  const Fe64 a = fe64_mul(fe64_add(p.Y, p.X), q.y_plus_x);
  const Fe64 b = fe64_mul(fe64_sub(p.Y, p.X), q.y_minus_x);
  const Fe64 c = fe64_mul(q.xy2d, p.T);
  const Fe64 d_val = fe64_add(p.Z, p.Z);
  return GeP1P1Fe64{fe64_sub(a, b), fe64_add(a, b), fe64_add(d_val, c), fe64_sub(d_val, c)};
}

__attribute__((target("avx2"))) inline void ge_madd_assign64(
    GeP3Fe64& h, const std::array<std::array<GePrecomp64, 8>, 32>& table, std::size_t pos,
    std::int8_t digit, GePrecompFe64& t) noexcept {
  select_precomp64(table, pos, digit, t);
  const GeP1P1Fe64 r = ge_madd64(h, t);
  h.X = fe64_mul(r.X, r.T);
  h.Y = fe64_mul(r.Y, r.Z);
  h.Z = fe64_mul(r.Z, r.T);
  h.T = fe64_mul(r.X, r.Y);
}

__attribute__((target("avx2"))) void x25519_num_den_adx(
    std::span<const std::uint8_t, 32> private_key, Fe& num, Fe& den) noexcept {
  std::array<std::uint8_t, 32> e{};
  std::memcpy(e.data(), private_key.data(), e.size());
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

  const auto& dual = ed25519_dual_table64();
  GeP3Fe64 h{Fe64{}, Fe64{{1, 0, 0, 0}}, Fe64{{1, 0, 0, 0}}, Fe64{}};
  GePrecompFe64 t{};
  for (std::size_t i = 0; i < 32; ++i) ge_madd_assign64(h, dual.odd, i, digits[2 * i + 1], t);
  for (std::size_t i = 0; i < 31; ++i) ge_madd_assign64(h, dual.even, i, digits[2 * i], t);
  select_precomp64(dual.even, 31, digits[62], t);
  // Only Y and Z of the last P3 are needed for u = (Z + Y) / (Z - Y).
  GeP1P1Fe64 last = ge_madd64(h, t);
  const Fe y = fe_from_fe64(fe64_mul(last.Y, last.Z));
  const Fe z = fe_from_fe64(fe64_mul(last.Z, last.T));
  num = fe_add(z, y);
  den = fe_sub(z, y);

  secure_zero(e);
  secure_zero(digits.data(), digits.size());
  secure_zero(&t, sizeof(t));
  secure_zero(&last, sizeof(last));
  secure_zero(&h, sizeof(h));
}

// 4-key AVX2 radix-2^25.5 path: runs four independent fixed-base Ed25519
// scalar multiplications in parallel across the four 64-bit lanes of __m256i.
// Requires only AVX2 (no BMI2 or ADX). Table lookups load all eight entries
// per row and select with register-only vpermd + masking (constant-time).
bool cpu_has_avx2() {
  static const bool supported = (__builtin_cpu_supports("avx2") != 0);
  return supported;
}

constexpr std::uint64_t kMask26 = (1ULL << 26) - 1;
constexpr std::uint64_t kMask25 = (1ULL << 25) - 1;
constexpr std::array<std::uint64_t, 10> kTwoP10{
    0x7ffffdaULL, 0x3fffffeULL, 0x7fffffeULL, 0x3fffffeULL, 0x7fffffeULL,
    0x3fffffeULL, 0x7fffffeULL, 0x3fffffeULL, 0x7fffffeULL, 0x3fffffeULL,
};

struct alignas(32) Ed25519RowX4 {
  std::array<std::array<std::uint32_t, 8>, 10> y_plus_x{};
  std::array<std::array<std::uint32_t, 8>, 10> y_minus_x{};
  std::array<std::array<std::uint32_t, 8>, 10> xy2d{};
};

struct Ed25519DualTableX4 {
  std::array<Ed25519RowX4, 32> even{};
  std::array<Ed25519RowX4, 32> odd{};
};

std::array<std::uint32_t, 10> fe_to_canon_fe10(const Fe& a) noexcept {
  const auto bytes = fe_tobytes(a);
  std::array<std::uint64_t, 4> w{};
  for (std::size_t i = 0; i < 4; ++i) {
    for (std::size_t b = 0; b < 8; ++b) {
      w[i] |= static_cast<std::uint64_t>(bytes[i * 8 + b]) << (8 * b);
    }
  }
  return {{
      static_cast<std::uint32_t>(w[0] & kMask26),
      static_cast<std::uint32_t>((w[0] >> 26) & kMask25),
      static_cast<std::uint32_t>(((w[0] >> 51) | (w[1] << 13)) & kMask26),
      static_cast<std::uint32_t>((w[1] >> 13) & kMask25),
      static_cast<std::uint32_t>((w[1] >> 38) & kMask26),
      static_cast<std::uint32_t>(w[2] & kMask25),
      static_cast<std::uint32_t>((w[2] >> 25) & kMask26),
      static_cast<std::uint32_t>(((w[2] >> 51) | (w[3] << 13)) & kMask25),
      static_cast<std::uint32_t>((w[3] >> 12) & kMask26),
      static_cast<std::uint32_t>((w[3] >> 38) & kMask25),
  }};
}

const Ed25519DualTableX4& ed25519_dual_table_x4() {
  static const Ed25519DualTableX4 table = [] {
    const auto& src = ed25519_dual_table();
    Ed25519DualTableX4 out{};
    auto fill_half = [](std::array<Ed25519RowX4, 32>& dst, const Ed25519BaseTable& from) {
      for (std::size_t i = 0; i < 32; ++i) {
        for (std::size_t k = 0; k < 8; ++k) {
          const auto ypx = fe_to_canon_fe10(from[i][k].y_plus_x);
          const auto ymx = fe_to_canon_fe10(from[i][k].y_minus_x);
          const auto xyd = fe_to_canon_fe10(from[i][k].xy2d);
          for (std::size_t j = 0; j < 10; ++j) {
            dst[i].y_plus_x[j][k] = ypx[j];
            dst[i].y_minus_x[j][k] = ymx[j];
            dst[i].xy2d[j][k] = xyd[j];
          }
        }
      }
    };
    fill_half(out.even, src.even);
    fill_half(out.odd, src.odd);
    return out;
  }();
  return table;
}

struct Fe10x4 {
  __m256i v[10]{};
};

struct GeP3X4 {
  Fe10x4 X, Y, Z, T;
};

struct GeP1P1X4 {
  Fe10x4 X, Y, Z, T;
};

struct GePrecompX4 {
  Fe10x4 y_plus_x, y_minus_x, xy2d;
};

__attribute__((target("avx2"), always_inline)) inline Fe10x4 fe10x4_zero() noexcept {
  const __m256i z = _mm256_setzero_si256();
  return Fe10x4{{z, z, z, z, z, z, z, z, z, z}};
}

__attribute__((target("avx2"), always_inline)) inline Fe10x4 fe10x4_one() noexcept {
  const __m256i z = _mm256_setzero_si256();
  return Fe10x4{{_mm256_set1_epi64x(1), z, z, z, z, z, z, z, z, z}};
}

__attribute__((target("avx2"), always_inline)) inline Fe10x4 fe10x4_add(
    const Fe10x4& a, const Fe10x4& b) noexcept {
  Fe10x4 r{};
  for (std::size_t j = 0; j < 10; ++j) r.v[j] = _mm256_add_epi64(a.v[j], b.v[j]);
  return r;
}

__attribute__((target("avx2"), always_inline)) inline Fe10x4 fe10x4_sub(
    const Fe10x4& a, const Fe10x4& b) noexcept {
  Fe10x4 r{};
  for (std::size_t j = 0; j < 10; ++j) {
    const __m256i bias = _mm256_set1_epi64x(static_cast<long long>(kTwoP10[j]));
    r.v[j] = _mm256_sub_epi64(_mm256_add_epi64(a.v[j], bias), b.v[j]);
  }
  return r;
}

__attribute__((target("avx2"), always_inline)) inline __m256i mul19_u64(__m256i x) noexcept {
  // Exact 64-bit x * 19 = (x << 4) + (x << 1) + x (safe for values >= 2^32).
  return _mm256_add_epi64(_mm256_add_epi64(_mm256_slli_epi64(x, 4), _mm256_slli_epi64(x, 1)), x);
}

// Row-wise 10x10 schoolbook multiply in radix 2^25.5 for four keys in parallel.
// Iterates over b[j] so the 10 accumulators t[0..9] fit in YMM registers and
// avoids spilling dozens of intermediate products.
// Preconditions: a limbs <= 4*2^26 (even) / <= 4*2^25 (odd),
//                b limbs <= 3*2^26 (even) / <= 3*2^25 (odd).
// Guarantees: all _mm256_mul_epu32 operands < 2^32, all accumulators < 2^63,
//             and output limbs <= 2^26 (even) / <= 2^25 (odd).
__attribute__((target("avx2"), noinline)) void fe10x4_mul_into(
    Fe10x4& out, const Fe10x4& a, const Fe10x4& b) noexcept {
  const __m256i v19 = _mm256_set1_epi64x(19);
  __m256i t[10];
  // j = 0: initialize t[0..9] = a[0..9] * b[0].
  {
    const __m256i b0 = b.v[0];
#pragma GCC unroll 10
    for (std::size_t i = 0; i < 10; ++i) t[i] = _mm256_mul_epu32(a.v[i], b0);
  }
  // j = 1..9: accumulate into t[(i + j) % 10].
  // For odd j and odd i, multiply by 2 (b_2 <= 3*2^26, b_38 <= 57*2^26 < 2^32).
  // For i + j >= 10, multiply by 19 (b_19 <= 57*2^26 < 2^32).
#pragma GCC unroll 9
  for (std::size_t j = 1; j < 10; ++j) {
    const __m256i bj = b.v[j];
    const __m256i bj_19 = _mm256_mul_epu32(bj, v19);
    const std::size_t wrap = 10 - j;
    if ((j & 1u) == 0u) {
#pragma GCC unroll 10
      for (std::size_t i = 0; i < wrap; ++i) {
        t[i + j] = _mm256_add_epi64(t[i + j], _mm256_mul_epu32(a.v[i], bj));
      }
#pragma GCC unroll 10
      for (std::size_t i = wrap; i < 10; ++i) {
        t[i - wrap] = _mm256_add_epi64(t[i - wrap], _mm256_mul_epu32(a.v[i], bj_19));
      }
    } else {
      const __m256i bj_2 = _mm256_add_epi64(bj, bj);
      const __m256i bj_38 = _mm256_add_epi64(bj_19, bj_19);
#pragma GCC unroll 10
      for (std::size_t i = 0; i < wrap; ++i) {
        const __m256i mul_b = (i & 1u) ? bj_2 : bj;
        t[i + j] = _mm256_add_epi64(t[i + j], _mm256_mul_epu32(a.v[i], mul_b));
      }
#pragma GCC unroll 10
      for (std::size_t i = wrap; i < 10; ++i) {
        const __m256i mul_b = (i & 1u) ? bj_38 : bj_19;
        t[i - wrap] = _mm256_add_epi64(t[i - wrap], _mm256_mul_epu32(a.v[i], mul_b));
      }
    }
    // Keep accumulators t[0..9] live in YMM registers row-by-row instead of
    // letting the scheduler hoist all 100 multiplies and spill to stack.
    __asm__(""
            : "+x"(t[0]), "+x"(t[1]), "+x"(t[2]), "+x"(t[3]), "+x"(t[4]), "+x"(t[5]), "+x"(t[6]),
              "+x"(t[7]), "+x"(t[8]), "+x"(t[9]));
  }

  __m256i t0 = t[0], t1 = t[1], t2 = t[2], t3 = t[3], t4 = t[4];
  __m256i t5 = t[5], t6 = t[6], t7 = t[7], t8 = t[8], t9 = t[9];

  // Two parallel half-chains: [0->1->2->3->4->5] and [5->6->7->8->9->0].
  const __m256i m26 = _mm256_set1_epi64x(static_cast<long long>(kMask26));
  const __m256i m25 = _mm256_set1_epi64x(static_cast<long long>(kMask25));
  __m256i c0 = _mm256_srli_epi64(t0, 26);
  t0 = _mm256_and_si256(t0, m26);
  t1 = _mm256_add_epi64(t1, c0);
  __m256i c5 = _mm256_srli_epi64(t5, 25);
  t5 = _mm256_and_si256(t5, m25);
  t6 = _mm256_add_epi64(t6, c5);

  __m256i c1 = _mm256_srli_epi64(t1, 25);
  t1 = _mm256_and_si256(t1, m25);
  t2 = _mm256_add_epi64(t2, c1);
  __m256i c6 = _mm256_srli_epi64(t6, 26);
  t6 = _mm256_and_si256(t6, m26);
  t7 = _mm256_add_epi64(t7, c6);

  const __m256i c2 = _mm256_srli_epi64(t2, 26);
  t2 = _mm256_and_si256(t2, m26);
  t3 = _mm256_add_epi64(t3, c2);
  const __m256i c7 = _mm256_srli_epi64(t7, 25);
  t7 = _mm256_and_si256(t7, m25);
  t8 = _mm256_add_epi64(t8, c7);

  const __m256i c3 = _mm256_srli_epi64(t3, 25);
  t3 = _mm256_and_si256(t3, m25);
  t4 = _mm256_add_epi64(t4, c3);
  const __m256i c8 = _mm256_srli_epi64(t8, 26);
  t8 = _mm256_and_si256(t8, m26);
  t9 = _mm256_add_epi64(t9, c8);

  const __m256i c4 = _mm256_srli_epi64(t4, 26);
  t4 = _mm256_and_si256(t4, m26);
  t5 = _mm256_add_epi64(t5, c4);
  const __m256i c9 = _mm256_srli_epi64(t9, 25);
  t9 = _mm256_and_si256(t9, m25);
  t0 = _mm256_add_epi64(t0, mul19_u64(c9));

  // Merge boundaries so every limb is <= 2^26 (even) / <= 2^25 (odd).
  c5 = _mm256_srli_epi64(t5, 25);
  t5 = _mm256_and_si256(t5, m25);
  t6 = _mm256_add_epi64(t6, c5);
  c0 = _mm256_srli_epi64(t0, 26);
  t0 = _mm256_and_si256(t0, m26);
  t1 = _mm256_add_epi64(t1, c0);

  c6 = _mm256_srli_epi64(t6, 26);
  t6 = _mm256_and_si256(t6, m26);
  t7 = _mm256_add_epi64(t7, c6);
  c1 = _mm256_srli_epi64(t1, 25);
  t1 = _mm256_and_si256(t1, m25);
  t2 = _mm256_add_epi64(t2, c1);

  out.v[0] = t0;
  out.v[1] = t1;
  out.v[2] = t2;
  out.v[3] = t3;
  out.v[4] = t4;
  out.v[5] = t5;
  out.v[6] = t6;
  out.v[7] = t7;
  out.v[8] = t8;
  out.v[9] = t9;
}

// Constant-time lookup across all 8 entries of `row` for four keys at once.
// Digits must be in [-8, 8]. Uses register-only vpermd (no secret-dependent
// loads or branches), handles digit 0 as identity (1, 1, 0), and for negative
// digits swaps y+x/y-x and replaces xy2d with 2*p - xy2d.
__attribute__((target("avx2"), always_inline)) inline void select_precomp_x4(
    const Ed25519RowX4& row, const std::array<std::int8_t, 4>& d, GePrecompX4& t) noexcept {
  std::array<int, 8> idx{};
  std::array<int, 8> nz{};
  std::array<int, 8> z1{};
  std::array<int, 8> neg{};
  for (std::size_t l = 0; l < 4; ++l) {
    const std::uint8_t bu = static_cast<std::uint8_t>(d[l]);
    const std::uint8_t bneg = static_cast<std::uint8_t>(bu >> 7u);
    const std::uint8_t neg_u8 = static_cast<std::uint8_t>(0u - bneg);
    const std::uint8_t babs = static_cast<std::uint8_t>((bu ^ neg_u8) + bneg);
    const std::uint32_t is_nz = static_cast<std::uint32_t>(-static_cast<std::int32_t>(babs)) >> 31u;
    const std::uint32_t nz_mask = 0u - is_nz;
    const std::uint32_t neg_mask = 0u - static_cast<std::uint32_t>(bneg);
    idx[2 * l] = static_cast<int>((babs - 1u) & 7u);
    nz[2 * l] = static_cast<int>(nz_mask);
    z1[2 * l] = static_cast<int>(1u - is_nz);
    neg[2 * l] = static_cast<int>(neg_mask);
    neg[2 * l + 1] = static_cast<int>(neg_mask);
  }
  const __m256i vidx = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(idx.data()));
  const __m256i vnz = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(nz.data()));
  const __m256i vz1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(z1.data()));
  const __m256i vneg = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(neg.data()));

#pragma GCC unroll 10
  for (std::size_t j = 0; j < 10; ++j) {
    const __m256i rypx =
        _mm256_load_si256(reinterpret_cast<const __m256i*>(row.y_plus_x[j].data()));
    const __m256i rymx =
        _mm256_load_si256(reinterpret_cast<const __m256i*>(row.y_minus_x[j].data()));
    const __m256i rxyd = _mm256_load_si256(reinterpret_cast<const __m256i*>(row.xy2d[j].data()));

    __m256i ypx = _mm256_and_si256(vnz, _mm256_permutevar8x32_epi32(rypx, vidx));
    __m256i ymx = _mm256_and_si256(vnz, _mm256_permutevar8x32_epi32(rymx, vidx));
    const __m256i xyd = _mm256_and_si256(vnz, _mm256_permutevar8x32_epi32(rxyd, vidx));
    if (j == 0) {
      ypx = _mm256_or_si256(ypx, vz1);
      ymx = _mm256_or_si256(ymx, vz1);
    }
    const __m256i sw = _mm256_and_si256(vneg, _mm256_xor_si256(ypx, ymx));
    t.y_plus_x.v[j] = _mm256_xor_si256(ypx, sw);
    t.y_minus_x.v[j] = _mm256_xor_si256(ymx, sw);
    const __m256i neg_xyd =
        _mm256_sub_epi64(_mm256_set1_epi64x(static_cast<long long>(kTwoP10[j])), xyd);
    t.xy2d.v[j] = _mm256_xor_si256(xyd, _mm256_and_si256(vneg, _mm256_xor_si256(xyd, neg_xyd)));
  }
}

__attribute__((target("avx2"), always_inline)) inline void ge_madd_x4_into(
    GeP1P1X4& r, const GeP3X4& p, const GePrecompX4& q) noexcept {
  const Fe10x4 ypx = fe10x4_add(p.Y, p.X);
  const Fe10x4 ymx = fe10x4_sub(p.Y, p.X);
  Fe10x4 a{};
  Fe10x4 b{};
  Fe10x4 c{};
  fe10x4_mul_into(a, ypx, q.y_plus_x);
  fe10x4_mul_into(b, ymx, q.y_minus_x);
  fe10x4_mul_into(c, p.T, q.xy2d);
  const Fe10x4 d_val = fe10x4_add(p.Z, p.Z);
  r.X = fe10x4_sub(a, b);
  r.Y = fe10x4_add(a, b);
  r.Z = fe10x4_add(d_val, c);
  r.T = fe10x4_sub(d_val, c);
}

__attribute__((target("avx2"), always_inline)) inline void ge_madd_assign_x4(
    GeP3X4& h, const Ed25519RowX4& row, const std::array<std::int8_t, 4>& d,
    GePrecompX4& t) noexcept {
  select_precomp_x4(row, d, t);
  GeP1P1X4 r{};
  ge_madd_x4_into(r, h, t);
  // r.T can reach 4*2^26 (even limbs), so keep r.T in operand `a` (never x19).
  fe10x4_mul_into(h.X, r.T, r.X);
  fe10x4_mul_into(h.Y, r.Z, r.Y);
  fe10x4_mul_into(h.Z, r.T, r.Z);
  fe10x4_mul_into(h.T, r.X, r.Y);
}

__attribute__((target("avx2"), always_inline)) inline Fe extract_fe_from_fe10x4(
    const Fe10x4& x, std::size_t lane) noexcept {
  alignas(32) std::array<std::uint64_t, 4> limbs[10]{};
  for (std::size_t j = 0; j < 10; ++j) {
    _mm256_store_si256(reinterpret_cast<__m256i*>(limbs[j].data()), x.v[j]);
  }
  return Fe{{
      limbs[0][lane] + (limbs[1][lane] << 26),
      limbs[2][lane] + (limbs[3][lane] << 26),
      limbs[4][lane] + (limbs[5][lane] << 26),
      limbs[6][lane] + (limbs[7][lane] << 26),
      limbs[8][lane] + (limbs[9][lane] << 26),
  }};
}

__attribute__((target("avx2"))) void x25519_num_den_x4_avx2(
    const std::array<std::span<const std::uint8_t, 32>, 4>& private_keys, std::array<Fe, 4>& nums,
    std::array<Fe, 4>& dens) noexcept {
  std::array<std::array<std::uint8_t, 32>, 4> e{};
  std::array<std::array<std::int8_t, 64>, 4> digits{};
  for (std::size_t l = 0; l < 4; ++l) {
    std::memcpy(e[l].data(), private_keys[l].data(), 32);
    e[l][0] &= 248u;
    e[l][31] &= 127u;
    e[l][31] |= 64u;
    for (std::size_t i = 0; i < 32; ++i) {
      digits[l][2 * i] = static_cast<std::int8_t>(e[l][i] & 0x0fu);
      digits[l][2 * i + 1] = static_cast<std::int8_t>(e[l][i] >> 4u);
    }
    std::int32_t carry = 0;
    for (std::size_t i = 0; i < 63; ++i) {
      const std::int32_t val = static_cast<std::int32_t>(digits[l][i]) + carry;
      carry = (val + 8) >> 4;
      digits[l][i] = static_cast<std::int8_t>(val - (carry << 4));
    }
    digits[l][63] = static_cast<std::int8_t>(static_cast<std::int32_t>(digits[l][63]) + carry);
  }

  const auto& dual = ed25519_dual_table_x4();
  GeP3X4 h{fe10x4_zero(), fe10x4_one(), fe10x4_one(), fe10x4_zero()};
  GePrecompX4 t{};
  for (std::size_t i = 0; i < 32; ++i) {
    const std::array<std::int8_t, 4> d{digits[0][2 * i + 1], digits[1][2 * i + 1],
                                       digits[2][2 * i + 1], digits[3][2 * i + 1]};
    ge_madd_assign_x4(h, dual.odd[i], d, t);
  }
  for (std::size_t i = 0; i < 31; ++i) {
    const std::array<std::int8_t, 4> d{digits[0][2 * i], digits[1][2 * i], digits[2][2 * i],
                                       digits[3][2 * i]};
    ge_madd_assign_x4(h, dual.even[i], d, t);
  }
  const std::array<std::int8_t, 4> dlast{digits[0][62], digits[1][62], digits[2][62],
                                         digits[3][62]};
  select_precomp_x4(dual.even[31], dlast, t);
  GeP1P1X4 last{};
  ge_madd_x4_into(last, h, t);
  Fe10x4 y4{};
  Fe10x4 z4{};
  fe10x4_mul_into(y4, last.Z, last.Y);
  fe10x4_mul_into(z4, last.T, last.Z);
  for (std::size_t l = 0; l < 4; ++l) {
    Fe y = extract_fe_from_fe10x4(y4, l);
    Fe z = extract_fe_from_fe10x4(z4, l);
    nums[l] = fe_add(z, y);
    dens[l] = fe_sub(z, y);
    secure_zero(&y, sizeof(y));
    secure_zero(&z, sizeof(z));
  }

  secure_zero(e.data(), sizeof(e));
  secure_zero(digits.data(), sizeof(digits));
  secure_zero(&t, sizeof(t));
  secure_zero(&last, sizeof(last));
  secure_zero(&y4, sizeof(y4));
  secure_zero(&z4, sizeof(z4));
  secure_zero(&h, sizeof(h));
}
#else
#define MTDD_HAVE_AVX2_BMI2_X25519 0
#endif

// Evaluates Montgomery map numerator/denominator (num = Z + Y, den = Z - Y)
// for a single RFC 7748 clamped scalar using the dual table (no doublings, and
// skips the final X/T multiplications).
void x25519_num_den(std::span<const std::uint8_t, 32> private_key, Fe& num, Fe& den) noexcept {
#if MTDD_HAVE_AVX2_BMI2_X25519
  if (cpu_has_x25519_adx()) {
    x25519_num_den_adx(private_key, num, den);
    return;
  }
  if (cpu_has_avx2_bmi2()) {
    x25519_num_den_avx2(private_key, num, den);
    return;
  }
#endif
  std::array<std::uint8_t, 32> e{};
  std::memcpy(e.data(), private_key.data(), e.size());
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

  const auto& dual = ed25519_dual_table();
  GeP3 h{fe_zero(), fe_one(), fe_one(), fe_zero()};
  GePrecomp t{};
  GePrecomp neg_t{};
  for (std::size_t i = 0; i < 32; ++i) {
    t = select_precomp(dual.odd, i, digits[2 * i + 1], neg_t);
    h = ge_p1p1_to_p3(ge_madd(h, t));
  }
  for (std::size_t i = 0; i < 31; ++i) {
    t = select_precomp(dual.even, i, digits[2 * i], neg_t);
    h = ge_p1p1_to_p3(ge_madd(h, t));
  }
  t = select_precomp(dual.even, 31, digits[62], neg_t);
  const GeP1P1 last = ge_madd(h, t);
  // Only Y and Z of P3 are needed for u = (Z + Y) / (Z - Y).
  const Fe y = fe_mul(last.Y, last.Z);
  const Fe z = fe_mul(last.Z, last.T);
  num = fe_add(z, y);
  den = fe_sub(z, y);

  secure_zero(e);
  secure_zero(digits.data(), digits.size());
  secure_zero(&t, sizeof(t));
  secure_zero(&neg_t, sizeof(neg_t));
  secure_zero(&h, sizeof(h));
}

bool fe_is_zero(const Fe& a) noexcept {
  Fe t = a;
  fe_reduce(t);
  fe_reduce(t);
  // After two reductions, 0 <= t < 2^255, so the only residues == 0 (mod p)
  // are 0 and p = 2^255 - 19 = {0x7ffffffffffed, 0x7ffffffffffff x 4}.
  const std::uint64_t z0 = t.v[0] | t.v[1] | t.v[2] | t.v[3] | t.v[4];
  const std::uint64_t zp = (t.v[0] ^ 0x7ffffffffffedULL) | (t.v[1] ^ kMask51) |
                           (t.v[2] ^ kMask51) | (t.v[3] ^ kMask51) | (t.v[4] ^ kMask51);
  const std::uint64_t is_z = ((z0 - 1u) & ~z0) >> 63;
  const std::uint64_t is_p = ((zp - 1u) & ~zp) >> 63;
  return (is_z | is_p) != 0;
}

}  // namespace

std::array<std::uint8_t, 32> x25519_public_key(std::span<const std::uint8_t, 32> private_key) {
  Fe num{};
  Fe den{};
  x25519_num_den(private_key, num, den);
  Fe inv_den = fe_invert(den);
  Fe u = fe_mul(num, inv_den);
  const auto out = fe_tobytes(u);
  secure_zero(&num, sizeof(num));
  secure_zero(&den, sizeof(den));
  secure_zero(&inv_den, sizeof(inv_den));
  secure_zero(&u, sizeof(u));
  return out;
}

void x25519_public_key_batch(std::span<const std::array<std::uint8_t, 32>> private_keys,
                             std::span<std::array<std::uint8_t, 32>> public_keys) {
  if (private_keys.size() != public_keys.size()) {
    throw std::invalid_argument("x25519_public_key_batch: size mismatch");
  }
  const std::size_t n = private_keys.size();
  if (n == 0) return;
  if (n == 1) {
    public_keys[0] = x25519_public_key(private_keys[0]);
    return;
  }
  // Process in fixed-size stack chunks so batch inversion has zero heap churn.
  constexpr std::size_t kChunk = 32;
  std::array<Fe, kChunk> nums{};
  std::array<Fe, kChunk> dens{};
  std::array<Fe, kChunk> prefix{};
  std::array<std::uint8_t, kChunk> is_zero{};
  for (std::size_t base = 0; base < n; base += kChunk) {
    const std::size_t m = std::min(kChunk, n - base);
    std::size_t i = 0;
#if MTDD_HAVE_AVX2_BMI2_X25519
    if (cpu_has_avx2()) {
      for (; i + 4 <= m; i += 4) {
        const std::array<std::span<const std::uint8_t, 32>, 4> keys4{
            private_keys[base + i + 0], private_keys[base + i + 1], private_keys[base + i + 2],
            private_keys[base + i + 3]};
        std::array<Fe, 4> n4{};
        std::array<Fe, 4> d4{};
        x25519_num_den_x4_avx2(keys4, n4, d4);
        for (std::size_t l = 0; l < 4; ++l) {
          nums[i + l] = n4[l];
          dens[i + l] = d4[l];
        }
        secure_zero(n4.data(), sizeof(n4));
        secure_zero(d4.data(), sizeof(d4));
      }
    }
#endif
    for (; i < m; ++i) {
      x25519_num_den(private_keys[base + i], nums[i], dens[i]);
    }
    Fe acc = fe_one();
    for (std::size_t j = 0; j < m; ++j) {
      prefix[j] = acc;
      const bool z = fe_is_zero(dens[j]);
      is_zero[j] = z ? 1 : 0;
      Fe factor = dens[j];
      fe_cmov(factor, fe_one(), z ? ~std::uint64_t{0} : std::uint64_t{0});
      acc = fe_mul(acc, factor);
    }
    Fe inv = fe_invert(acc);
    for (std::size_t k = m; k > 0; --k) {
      const std::size_t idx = k - 1;
      const std::uint64_t zmask = is_zero[idx] ? ~std::uint64_t{0} : std::uint64_t{0};
      Fe inv_d = fe_mul(inv, prefix[idx]);
      Fe factor = dens[idx];
      fe_cmov(factor, fe_one(), zmask);
      inv = fe_mul(inv, factor);
      Fe u = fe_mul(nums[idx], inv_d);
      fe_cmov(u, fe_zero(), zmask);
      public_keys[base + idx] = fe_tobytes(u);
    }
    secure_zero(nums.data(), m * sizeof(Fe));
    secure_zero(dens.data(), m * sizeof(Fe));
    secure_zero(prefix.data(), m * sizeof(Fe));
    secure_zero(&acc, sizeof(acc));
    secure_zero(&inv, sizeof(inv));
  }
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

std::uint32_t crc32c_portable_impl(std::uint32_t prev, std::span<const std::uint8_t> data) {
  const auto& table = crc32c_table();
  std::uint32_t c = ~prev;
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
    std::uint32_t prev, std::span<const std::uint8_t> data) {
#if defined(__x86_64__)
  std::uint64_t c = static_cast<std::uint64_t>(~prev);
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
  std::uint32_t crc = ~prev;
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

#if defined(__x86_64__)
// Precomputed GF(2) matrices applying 2^k zero bytes to a CRC-32C state.
const std::array<std::array<std::uint32_t, 32>, 32>& crc32c_pow2_ops() {
  static const auto ops = [] {
    std::array<std::array<std::uint32_t, 32>, 32> table{};
    crc32c_zeros_op(table[0].data(), 1);
    for (std::size_t k = 1; k < table.size(); ++k) {
      gf2_matrix_square(table[k].data(), table[k - 1].data());
    }
    return table;
  }();
  return ops;
}

__attribute__((target("avx2"))) std::uint32_t crc32c_shift_by(std::uint32_t crc,
                                                             std::size_t len) noexcept {
  const auto& ops = crc32c_pow2_ops();
  std::size_t k = 0;
  while (len != 0 && k < ops.size()) {
    if ((len & 1u) != 0) {
      // A fixed trip count lets the compiler vectorize this reduction and
      // avoids unpredictable branches on bits of the running checksum.
      std::uint32_t shifted = 0;
      for (unsigned bit = 0; bit < 32; ++bit) {
        shifted ^= ops[k][bit] & (0u - ((crc >> bit) & 1u));
      }
      crc = shifted;
    }
    len >>= 1;
    ++k;
  }
  return crc;
}

// CRC-32C (0x1EDC6F41) via hybrid 256-bit VPCLMULQDQ folding (128 B/iter)
// interleaved with 3-way parallel hardware _mm_crc32_u64 (48 B/iter) for
// large inputs. For shorter ones the cost of combining the streams exceeds
// the gain. Precondition: data.size() >= 128.
__attribute__((target("vpclmulqdq,avx2,pclmul,sse4.2"))) std::uint32_t crc32c_vpclmul(
    std::uint32_t prev, std::span<const std::uint8_t> data) noexcept {
  const std::uint8_t* p = data.data();
  const std::size_t n = data.size();
  // Exact Intel-paper folding constants for Castagnoli 0x1EDC6F41:
  // k1024: (t=992, t=1056), k512: (t=480, t=544), k256: (t=224, t=288), k128: (t=96, t=160).
  const __m256i k1024 = _mm256_set_epi64x(0x0d3b6092LL, 0x6992cea2LL, 0x0d3b6092LL, 0x6992cea2LL);
  const __m256i k512 = _mm256_set_epi64x(0x9e4addf8LL, 0x740eef02LL, 0x9e4addf8LL, 0x740eef02LL);
  const __m256i k256 = _mm256_set_epi64x(0x0ba4fc28eLL, 0x1384aa63aLL, 0x0ba4fc28eLL, 0x1384aa63aLL);
  const __m128i k128 = _mm_set_epi64x(0x14cd00bd6LL, 0xf20c0dfeLL);

  __m256i x0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
  __m256i x1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 32));
  __m256i x2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 64));
  __m256i x3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + 96));
  x0 = _mm256_xor_si256(
      x0, _mm256_set_epi64x(0, 0, 0, static_cast<long long>(static_cast<std::uint32_t>(~prev))));

  constexpr std::size_t kHybridThreshold = 64u * 1024u;
  constexpr std::size_t kHybridMaxLen = std::size_t{1} << 30;
  std::size_t off = 128;
  std::uint64_t c = 0;

  if (n >= kHybridThreshold && n <= kHybridMaxLen) {
    // Interleave 128 B/iter on VPCLMUL with 3 * 16 = 48 B/iter on integer CRC32Q.
    // Total covered: [0, vp_len) via VPCLMUL, [vp_len, vp_len + int_len) via 3-way crc32q.
    const std::size_t iters = (n - 128) / 176;
    const std::size_t vp_len = 128 + 128 * iters;
    const std::size_t int_seg = 16 * iters;
    const std::size_t int_len = 3 * int_seg;
    const std::uint8_t* pv = p + 128;
    const std::uint8_t* pi0 = p + vp_len;
    const std::uint8_t* pi1 = p + vp_len + int_seg;
    const std::uint8_t* pi2 = p + vp_len + 2 * int_seg;
    std::uint64_t c0 = 0;
    std::uint64_t c1 = 0;
    std::uint64_t c2 = 0;

    for (std::size_t i = 0; i < iters; ++i) {
      x0 = crc_fold256_vpclmul(x0, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(pv + 0)));
      c0 = _mm_crc32_u64(c0, load_u64(pi0 + 0));
      c1 = _mm_crc32_u64(c1, load_u64(pi1 + 0));
      c2 = _mm_crc32_u64(c2, load_u64(pi2 + 0));
      x1 = crc_fold256_vpclmul(x1, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(pv + 32)));
      x2 = crc_fold256_vpclmul(x2, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(pv + 64)));
      c0 = _mm_crc32_u64(c0, load_u64(pi0 + 8));
      c1 = _mm_crc32_u64(c1, load_u64(pi1 + 8));
      c2 = _mm_crc32_u64(c2, load_u64(pi2 + 8));
      x3 = crc_fold256_vpclmul(x3, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(pv + 96)));
      pv += 128;
      pi0 += 16;
      pi1 += 16;
      pi2 += 16;
    }

    x2 = crc_fold256_vpclmul(x0, k512, x2);
    x3 = crc_fold256_vpclmul(x1, k512, x3);
    x3 = crc_fold256_vpclmul(x2, k256, x3);

    const __m128i y =
        crc32_fold128(_mm256_castsi256_si128(x3), k128, _mm256_extracti128_si256(x3, 1));
    std::uint64_t c_vp = 0;
    c_vp = _mm_crc32_u64(c_vp, static_cast<std::uint64_t>(_mm_cvtsi128_si64(y)));
    c_vp = _mm_crc32_u64(c_vp, static_cast<std::uint64_t>(_mm_extract_epi64(y, 1)));

    std::uint32_t c_int = crc32c_shift_by(static_cast<std::uint32_t>(c0), int_seg) ^
                          static_cast<std::uint32_t>(c1);
    c_int = crc32c_shift_by(c_int, int_seg) ^ static_cast<std::uint32_t>(c2);
    c = static_cast<std::uint64_t>(
        crc32c_shift_by(static_cast<std::uint32_t>(c_vp), int_len) ^ c_int);
    off = vp_len + int_len;
  } else {
    while (n - off >= 128) {
      x0 = crc_fold256_vpclmul(x0, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off)));
      x1 = crc_fold256_vpclmul(x1, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 32)));
      x2 = crc_fold256_vpclmul(x2, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 64)));
      x3 = crc_fold256_vpclmul(x3, k1024, _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p + off + 96)));
      off += 128;
    }
    x2 = crc_fold256_vpclmul(x0, k512, x2);
    x3 = crc_fold256_vpclmul(x1, k512, x3);
    x3 = crc_fold256_vpclmul(x2, k256, x3);

    __m128i y = crc32_fold128(_mm256_castsi256_si128(x3), k128, _mm256_extracti128_si256(x3, 1));
    while (n - off >= 16) {
      y = crc32_fold128(y, k128, _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + off)));
      off += 16;
    }
    c = _mm_crc32_u64(c, static_cast<std::uint64_t>(_mm_cvtsi128_si64(y)));
    c = _mm_crc32_u64(c, static_cast<std::uint64_t>(_mm_extract_epi64(y, 1)));
  }

  while (n - off >= 8) {
    c = _mm_crc32_u64(c, load_u64(p + off));
    off += 8;
  }
  std::uint32_t crc = static_cast<std::uint32_t>(c);
  if (n - off >= 4) {
    std::uint32_t w = 0;
    std::memcpy(&w, p + off, 4);
    crc = _mm_crc32_u32(crc, w);
    off += 4;
  }
  if (n - off >= 2) {
    std::uint16_t w = 0;
    std::memcpy(&w, p + off, 2);
    crc = _mm_crc32_u16(crc, w);
    off += 2;
  }
  if (off < n) crc = _mm_crc32_u8(crc, p[off]);
  return ~crc;
}

bool cpu_has_vpclmul_avx2() {
  static const bool supported = __builtin_cpu_supports("vpclmulqdq") != 0 &&
                                __builtin_cpu_supports("avx2") != 0 &&
                                __builtin_cpu_supports("pclmul") != 0 &&
                                __builtin_cpu_supports("sse4.2") != 0;
  return supported;
}
#endif
#else
#define MTDD_HAVE_SSE42_CRC32C 0
#endif

}  // namespace

std::uint32_t crc32c_portable(std::span<const std::uint8_t> data) {
  return crc32c_portable_impl(0, data);
}

std::uint32_t crc32c_update(std::uint32_t prev, std::span<const std::uint8_t> data) {
#if MTDD_HAVE_SSE42_CRC32C
#if defined(__x86_64__)
  if (data.size() >= 128 && cpu_has_vpclmul_avx2()) return crc32c_vpclmul(prev, data);
#endif
  if (cpu_has_sse42()) return crc32c_sse42(prev, data);
#endif
  return crc32c_portable_impl(prev, data);
}

std::uint32_t crc32c(std::span<const std::uint8_t> data) {
  return crc32c_update(0, data);
}

namespace {

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#define MTDD_HAVE_AESNI 1

bool cpu_has_aesni() {
  static const bool supported = __builtin_cpu_supports("aes") != 0;
  return supported;
}

bool cpu_has_vaes_avx2() {
  static const bool supported = __builtin_cpu_supports("vaes") != 0 &&
                                __builtin_cpu_supports("avx2") != 0 &&
                                __builtin_cpu_supports("aes") != 0;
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

__attribute__((target("vaes,avx2,aes,sse2"), always_inline)) inline __m256i
vaes_load_rk256(const std::uint8_t* rk_bytes, std::size_t r) noexcept {
  return _mm256_broadcastsi128_si256(
      _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk_bytes + r * 16)));
}
__attribute__((target("vaes,avx2,aes,sse2"), always_inline)) inline __m128i
vaes_load_rk128(const std::uint8_t* rk_bytes, std::size_t r) noexcept {
  return _mm_loadu_si128(reinterpret_cast<const __m128i*>(rk_bytes + r * 16));
}
__attribute__((target("vaes,avx2,aes,sse2"), always_inline)) inline __m128i
vaes_make_ctr_blk(std::uint64_t h, std::uint64_t l) noexcept {
  return _mm_set_epi64x(static_cast<long long>(__builtin_bswap64(l)),
                        static_cast<long long>(__builtin_bswap64(h)));
}
__attribute__((target("vaes,avx2,aes,sse2"), always_inline)) inline __m128i
vaes_enc1_vex(const std::uint8_t* rk_bytes, __m128i b) noexcept {
  b = _mm_xor_si128(b, vaes_load_rk128(rk_bytes, 0));
  for (std::size_t r = 1; r <= 13; ++r) b = _mm_aesenc_si128(b, vaes_load_rk128(rk_bytes, r));
  return _mm_aesenclast_si128(b, vaes_load_rk128(rk_bytes, 14));
}

__attribute__((target("vaes,avx2,aes,sse2"))) void aes256_ctr_apply_vaes(
    const std::uint8_t* rk_bytes, std::uint64_t& hi, std::uint64_t& lo,
    std::uint8_t ks[16], std::uint8_t& ks_used,
    const std::uint8_t* in, std::uint8_t* out, std::size_t len) noexcept {
  const __m256i bswap = _mm256_set_epi8(
      8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7,
      8, 9, 10, 11, 12, 13, 14, 15, 0, 1, 2, 3, 4, 5, 6, 7);
  const __m256i inc2 = _mm256_set_epi64x(2, 0, 2, 0);
  __m256i c0 = _mm256_set_epi64x(static_cast<long long>(lo + 1), static_cast<long long>(hi),
                                 static_cast<long long>(lo), static_cast<long long>(hi));
  std::size_t off = 0;

  // 8 x 256-bit = 16 AES blocks (256 B) per iteration; 12 YMMs live, zero spills.
  while (len - off >= 256 && lo <= std::numeric_limits<std::uint64_t>::max() - 16) {
    __m256i b0 = c0;
    __m256i b1 = _mm256_add_epi64(b0, inc2);
    __m256i b2 = _mm256_add_epi64(b1, inc2);
    __m256i b3 = _mm256_add_epi64(b2, inc2);
    __m256i b4 = _mm256_add_epi64(b3, inc2);
    __m256i b5 = _mm256_add_epi64(b4, inc2);
    __m256i b6 = _mm256_add_epi64(b5, inc2);
    __m256i b7 = _mm256_add_epi64(b6, inc2);
    c0 = _mm256_add_epi64(b7, inc2);
    lo += 16;

    __m256i k = vaes_load_rk256(rk_bytes, 0);
    b0 = _mm256_xor_si256(_mm256_shuffle_epi8(b0, bswap), k);
    b1 = _mm256_xor_si256(_mm256_shuffle_epi8(b1, bswap), k);
    b2 = _mm256_xor_si256(_mm256_shuffle_epi8(b2, bswap), k);
    b3 = _mm256_xor_si256(_mm256_shuffle_epi8(b3, bswap), k);
    b4 = _mm256_xor_si256(_mm256_shuffle_epi8(b4, bswap), k);
    b5 = _mm256_xor_si256(_mm256_shuffle_epi8(b5, bswap), k);
    b6 = _mm256_xor_si256(_mm256_shuffle_epi8(b6, bswap), k);
    b7 = _mm256_xor_si256(_mm256_shuffle_epi8(b7, bswap), k);

    for (std::size_t r = 1; r <= 13; ++r) {
      k = vaes_load_rk256(rk_bytes, r);
      b0 = _mm256_aesenc_epi128(b0, k);
      b1 = _mm256_aesenc_epi128(b1, k);
      b2 = _mm256_aesenc_epi128(b2, k);
      b3 = _mm256_aesenc_epi128(b3, k);
      b4 = _mm256_aesenc_epi128(b4, k);
      b5 = _mm256_aesenc_epi128(b5, k);
      b6 = _mm256_aesenc_epi128(b6, k);
      b7 = _mm256_aesenc_epi128(b7, k);
    }

    k = vaes_load_rk256(rk_bytes, 14);
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 0),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b0, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 0))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 32),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b1, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 32))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 64),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b2, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 64))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 96),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b3, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 96))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 128),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b4, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 128))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 160),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b5, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 160))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 192),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b6, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 192))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 224),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b7, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 224))));
    off += 256;
  }

  // 4 x 256-bit = 8 AES blocks (128 B).
  while (len - off >= 128 && lo <= std::numeric_limits<std::uint64_t>::max() - 8) {
    __m256i b0 = c0;
    __m256i b1 = _mm256_add_epi64(b0, inc2);
    __m256i b2 = _mm256_add_epi64(b1, inc2);
    __m256i b3 = _mm256_add_epi64(b2, inc2);
    c0 = _mm256_add_epi64(b3, inc2);
    lo += 8;

    __m256i k = vaes_load_rk256(rk_bytes, 0);
    b0 = _mm256_xor_si256(_mm256_shuffle_epi8(b0, bswap), k);
    b1 = _mm256_xor_si256(_mm256_shuffle_epi8(b1, bswap), k);
    b2 = _mm256_xor_si256(_mm256_shuffle_epi8(b2, bswap), k);
    b3 = _mm256_xor_si256(_mm256_shuffle_epi8(b3, bswap), k);
    for (std::size_t r = 1; r <= 13; ++r) {
      k = vaes_load_rk256(rk_bytes, r);
      b0 = _mm256_aesenc_epi128(b0, k);
      b1 = _mm256_aesenc_epi128(b1, k);
      b2 = _mm256_aesenc_epi128(b2, k);
      b3 = _mm256_aesenc_epi128(b3, k);
    }
    k = vaes_load_rk256(rk_bytes, 14);
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 0),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b0, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 0))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 32),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b1, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 32))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 64),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b2, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 64))));
    _mm256_storeu_si256(
        reinterpret_cast<__m256i*>(out + off + 96),
        _mm256_xor_si256(_mm256_aesenclast_epi128(b3, k),
                         _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 96))));
    off += 128;
  }

  // VEX-encoded 128-bit tail (handles 64-bit counter wrap + 0..127 B) with zero
  // AVX2->SSE2 transition penalty inside the VAES function.
  while (len - off >= 64) {
    __m128i b0 = vaes_make_ctr_blk(hi, lo); if (++lo == 0) ++hi;
    __m128i b1 = vaes_make_ctr_blk(hi, lo); if (++lo == 0) ++hi;
    __m128i b2 = vaes_make_ctr_blk(hi, lo); if (++lo == 0) ++hi;
    __m128i b3 = vaes_make_ctr_blk(hi, lo); if (++lo == 0) ++hi;
    const __m128i k0 = vaes_load_rk128(rk_bytes, 0);
    b0 = _mm_xor_si128(b0, k0);
    b1 = _mm_xor_si128(b1, k0);
    b2 = _mm_xor_si128(b2, k0);
    b3 = _mm_xor_si128(b3, k0);
    for (std::size_t r = 1; r <= 13; ++r) {
      const __m128i kr = vaes_load_rk128(rk_bytes, r);
      b0 = _mm_aesenc_si128(b0, kr);
      b1 = _mm_aesenc_si128(b1, kr);
      b2 = _mm_aesenc_si128(b2, kr);
      b3 = _mm_aesenc_si128(b3, kr);
    }
    const __m128i k14 = vaes_load_rk128(rk_bytes, 14);
    b0 = _mm_aesenclast_si128(b0, k14);
    b1 = _mm_aesenclast_si128(b1, k14);
    b2 = _mm_aesenclast_si128(b2, k14);
    b3 = _mm_aesenclast_si128(b3, k14);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 0),
                     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 0)), b0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 16),
                     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 16)), b1));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 32),
                     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 32)), b2));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 48),
                     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 48)), b3));
    off += 64;
  }

  while (len - off >= 16) {
    const __m128i b = vaes_enc1_vex(rk_bytes, vaes_make_ctr_blk(hi, lo));
    if (++lo == 0) ++hi;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off),
                     _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off)), b));
    off += 16;
  }

  const std::size_t tail = len - off;
  if (tail != 0) {
    const __m128i b = vaes_enc1_vex(rk_bytes, vaes_make_ctr_blk(hi, lo));
    if (++lo == 0) ++hi;
    _mm_storeu_si128(reinterpret_cast<__m128i*>(ks), b);
    for (std::size_t i = 0; i < tail; ++i) {
      out[off + i] = static_cast<std::uint8_t>(in[off + i] ^ ks[i]);
    }
    ks_used = static_cast<std::uint8_t>(tail);
  }
}

__attribute__((target("aes,sse2"))) void aes256_expand_dec_key_aesni(
    const std::uint8_t* key, std::uint8_t* drk_bytes) noexcept {
  alignas(16) std::uint8_t erk[240]{};
  aes256_expand_key_aesni(key, erk);
  _mm_storeu_si128(reinterpret_cast<__m128i*>(drk_bytes + 0 * 16), load_rk(erk, 14));
  for (std::size_t i = 1; i < 14; ++i) {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(drk_bytes + i * 16),
                     _mm_aesimc_si128(load_rk(erk, 14 - i)));
  }
  _mm_storeu_si128(reinterpret_cast<__m128i*>(drk_bytes + 14 * 16), load_rk(erk, 0));
  fast_zero(erk, sizeof(erk));
}

__attribute__((target("aes,sse2"))) void aes256_cbc_encrypt_aesni(
    const std::uint8_t* erk_bytes, std::uint8_t iv[16], const std::uint8_t* in,
    std::uint8_t* out, std::size_t len) noexcept {
  __m128i state = _mm_loadu_si128(reinterpret_cast<const __m128i*>(iv));
  for (std::size_t off = 0; off < len; off += 16) {
    const __m128i pt = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off));
    state = aes256_encrypt_block_aesni(erk_bytes, _mm_xor_si128(pt, state));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off), state);
  }
  _mm_storeu_si128(reinterpret_cast<__m128i*>(iv), state);
}

// CBC streams encrypted side by side. The round keys lie row by row across the
// lanes, so one base register reaches all of them.
struct CbcLanes {
  static constexpr std::size_t kCount = 8;

  __m128i keys[15][kCount];
  __m128i state[kCount];
  std::uint8_t* data[kCount];
  std::size_t left[kCount];

  void load(std::size_t lane, const std::uint8_t* rk_bytes, const std::uint8_t* iv,
            std::span<std::uint8_t> bytes) noexcept {
    for (std::size_t r = 0; r < 15; ++r) std::memcpy(&keys[r][lane], rk_bytes + r * 16, 16);
    std::memcpy(&state[lane], iv, 16);
    data[lane] = bytes.data();
    left[lane] = bytes.size();
  }

  void move(std::size_t from, std::size_t to) noexcept {
    for (auto& row : keys) row[to] = row[from];
    state[to] = state[from];
    data[to] = data[from];
    left[to] = left[from];
  }
};

template <std::size_t... I>
__attribute__((target("aes,sse2"))) void cbc_encrypt_lanes(CbcLanes& lanes, std::size_t len,
                                                           std::index_sequence<I...>) noexcept {
  __m128i s[] = {lanes.state[I]...};
  std::uint8_t* const data[] = {lanes.data[I]...};
  for (std::size_t off = 0; off < len; off += 16) {
    ((s[I] = _mm_xor_si128(
          s[I], _mm_loadu_si128(reinterpret_cast<const __m128i*>(data[I] + off)))), ...);
    ((s[I] = _mm_xor_si128(s[I], lanes.keys[0][I])), ...);
    for (std::size_t r = 1; r < 14; ++r) ((s[I] = _mm_aesenc_si128(s[I], lanes.keys[r][I])), ...);
    ((s[I] = _mm_aesenclast_si128(s[I], lanes.keys[14][I])), ...);
    (_mm_storeu_si128(reinterpret_cast<__m128i*>(data[I] + off), s[I]), ...);
  }
  ((lanes.state[I] = s[I], lanes.data[I] += len, lanes.left[I] -= len), ...);
}

// Encrypts `len` bytes in each of the first `count` lanes.
void cbc_encrypt_lanes(CbcLanes& lanes, std::size_t count, std::size_t len) noexcept {
  switch (count) {
    case 1: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<1>{});
    case 2: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<2>{});
    case 3: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<3>{});
    case 4: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<4>{});
    case 5: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<5>{});
    case 6: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<6>{});
    case 7: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<7>{});
    default: return cbc_encrypt_lanes(lanes, len, std::make_index_sequence<8>{});
  }
}

__attribute__((target("vaes,avx2,aes,sse2"))) void aes256_cbc_decrypt_vaes(
    const std::uint8_t* drk_bytes, std::uint8_t iv[16], const std::uint8_t* in,
    std::uint8_t* out, std::size_t len) noexcept {
  __m128i prev = _mm_loadu_si128(reinterpret_cast<const __m128i*>(iv));
  std::size_t off = 0;

  // 8 x 256-bit = 16 AES blocks (256 B) per iteration; 11-12 live YMMs, zero spills.
  // Reverse-order unaligned reload/store avoids vperm2i128 shuffles and stays safe
  // for both in-place (in == out) and disjoint buffers.
  while (len - off >= 256) {
    __m256i k = vaes_load_rk256(drk_bytes, 0);
    __m256i b0 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 0)), k);
    __m256i b1 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 32)), k);
    __m256i b2 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 64)), k);
    __m256i b3 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 96)), k);
    __m256i b4 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 128)), k);
    __m256i b5 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 160)), k);
    __m256i b6 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 192)), k);
    __m256i b7 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 224)), k);
    for (std::size_t r = 1; r <= 13; ++r) {
      k = vaes_load_rk256(drk_bytes, r);
      b0 = _mm256_aesdec_epi128(b0, k);
      b1 = _mm256_aesdec_epi128(b1, k);
      b2 = _mm256_aesdec_epi128(b2, k);
      b3 = _mm256_aesdec_epi128(b3, k);
      b4 = _mm256_aesdec_epi128(b4, k);
      b5 = _mm256_aesdec_epi128(b5, k);
      b6 = _mm256_aesdec_epi128(b6, k);
      b7 = _mm256_aesdec_epi128(b7, k);
    }
    k = vaes_load_rk256(drk_bytes, 14);
    const __m128i next_prev = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 240));
    const __m256i p7 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 208));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 224),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b7, k), p7));
    const __m256i p6 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 176));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 192),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b6, k), p6));
    const __m256i p5 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 144));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 160),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b5, k), p5));
    const __m256i p4 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 112));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 128),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b4, k), p4));
    const __m256i p3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 80));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 96),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b3, k), p3));
    const __m256i p2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 48));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 64),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b2, k), p2));
    const __m256i p1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 16));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 32),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b1, k), p1));
    const __m256i p0 = _mm256_inserti128_si256(
        _mm256_castsi128_si256(prev),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 0)), 1);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 0),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b0, k), p0));
    prev = next_prev;
    off += 256;
  }

  // Handle 192 B tail step with 6 x 256-bit (reverse store safe for in-place).
  if (len - off >= 192) {
    __m256i k = vaes_load_rk256(drk_bytes, 0);
    __m256i b0 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 0)), k);
    __m256i b1 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 32)), k);
    __m256i b2 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 64)), k);
    __m256i b3 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 96)), k);
    __m256i b4 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 128)), k);
    __m256i b5 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 160)), k);
    for (std::size_t r = 1; r <= 13; ++r) {
      k = vaes_load_rk256(drk_bytes, r);
      b0 = _mm256_aesdec_epi128(b0, k);
      b1 = _mm256_aesdec_epi128(b1, k);
      b2 = _mm256_aesdec_epi128(b2, k);
      b3 = _mm256_aesdec_epi128(b3, k);
      b4 = _mm256_aesdec_epi128(b4, k);
      b5 = _mm256_aesdec_epi128(b5, k);
    }
    k = vaes_load_rk256(drk_bytes, 14);
    const __m128i next_prev = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 176));
    const __m256i p5 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 144));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 160),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b5, k), p5));
    const __m256i p4 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 112));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 128),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b4, k), p4));
    const __m256i p3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 80));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 96),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b3, k), p3));
    const __m256i p2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 48));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 64),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b2, k), p2));
    const __m256i p1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 16));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 32),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b1, k), p1));
    const __m256i p0 = _mm256_inserti128_si256(
        _mm256_castsi128_si256(prev),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 0)), 1);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 0),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b0, k), p0));
    prev = next_prev;
    off += 192;
  }

  // Handle 128 B tail step with 4 x 256-bit (reverse store safe for in-place).
  else if (len - off >= 128) {
    __m256i k = vaes_load_rk256(drk_bytes, 0);
    __m256i b0 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 0)), k);
    __m256i b1 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 32)), k);
    __m256i b2 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 64)), k);
    __m256i b3 = _mm256_xor_si256(_mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 96)), k);
    for (std::size_t r = 1; r <= 13; ++r) {
      k = vaes_load_rk256(drk_bytes, r);
      b0 = _mm256_aesdec_epi128(b0, k);
      b1 = _mm256_aesdec_epi128(b1, k);
      b2 = _mm256_aesdec_epi128(b2, k);
      b3 = _mm256_aesdec_epi128(b3, k);
    }
    k = vaes_load_rk256(drk_bytes, 14);
    const __m128i next_prev = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 112));
    const __m256i p3 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 80));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 96),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b3, k), p3));
    const __m256i p2 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 48));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 64),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b2, k), p2));
    const __m256i p1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + off + 16));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 32),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b1, k), p1));
    const __m256i p0 = _mm256_inserti128_si256(
        _mm256_castsi128_si256(prev),
        _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 0)), 1);
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + off + 0),
                        _mm256_xor_si256(_mm256_aesdeclast_epi128(b0, k), p0));
    prev = next_prev;
    off += 128;
  }

  // Remaining < 128 B tail with VEX-encoded 128-bit AESDEC (zero AVX2->SSE2 transition).
  while (len - off >= 16) {
    const __m128i c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off));
    __m128i b = _mm_xor_si128(c, vaes_load_rk128(drk_bytes, 0));
    for (std::size_t r = 1; r <= 13; ++r) b = _mm_aesdec_si128(b, vaes_load_rk128(drk_bytes, r));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off),
                     _mm_xor_si128(_mm_aesdeclast_si128(b, vaes_load_rk128(drk_bytes, 14)), prev));
    prev = c;
    off += 16;
  }
  _mm_storeu_si128(reinterpret_cast<__m128i*>(iv), prev);
}

__attribute__((target("aes,sse2"))) void aes256_cbc_decrypt_aesni(
    const std::uint8_t* drk_bytes, std::uint8_t iv[16], const std::uint8_t* in,
    std::uint8_t* out, std::size_t len) noexcept {
  if (len >= 192 && cpu_has_vaes_avx2()) {
    aes256_cbc_decrypt_vaes(drk_bytes, iv, in, out, len);
    return;
  }
  std::size_t off = 0;
  __m128i prev = _mm_loadu_si128(reinterpret_cast<const __m128i*>(iv));
  while (len - off >= 128) {
    const __m128i i0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 0));
    const __m128i i1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 16));
    const __m128i i2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 32));
    const __m128i i3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 48));
    const __m128i i4 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 64));
    const __m128i i5 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 80));
    const __m128i i6 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 96));
    const __m128i i7 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off + 112));
    const __m128i k0 = load_rk(drk_bytes, 0);
    __m128i b0 = _mm_xor_si128(i0, k0), b1 = _mm_xor_si128(i1, k0);
    __m128i b2 = _mm_xor_si128(i2, k0), b3 = _mm_xor_si128(i3, k0);
    __m128i b4 = _mm_xor_si128(i4, k0), b5 = _mm_xor_si128(i5, k0);
    __m128i b6 = _mm_xor_si128(i6, k0), b7 = _mm_xor_si128(i7, k0);
    for (std::size_t r = 1; r <= 13; ++r) {
      const __m128i kr = load_rk(drk_bytes, r);
      b0 = _mm_aesdec_si128(b0, kr); b1 = _mm_aesdec_si128(b1, kr);
      b2 = _mm_aesdec_si128(b2, kr); b3 = _mm_aesdec_si128(b3, kr);
      b4 = _mm_aesdec_si128(b4, kr); b5 = _mm_aesdec_si128(b5, kr);
      b6 = _mm_aesdec_si128(b6, kr); b7 = _mm_aesdec_si128(b7, kr);
    }
    const __m128i k14 = load_rk(drk_bytes, 14);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 0), _mm_xor_si128(_mm_aesdeclast_si128(b0, k14), prev));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 16), _mm_xor_si128(_mm_aesdeclast_si128(b1, k14), i0));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 32), _mm_xor_si128(_mm_aesdeclast_si128(b2, k14), i1));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 48), _mm_xor_si128(_mm_aesdeclast_si128(b3, k14), i2));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 64), _mm_xor_si128(_mm_aesdeclast_si128(b4, k14), i3));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 80), _mm_xor_si128(_mm_aesdeclast_si128(b5, k14), i4));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 96), _mm_xor_si128(_mm_aesdeclast_si128(b6, k14), i5));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off + 112), _mm_xor_si128(_mm_aesdeclast_si128(b7, k14), i6));
    prev = i7;
    off += 128;
  }
  while (len - off >= 16) {
    const __m128i c = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + off));
    __m128i b = _mm_xor_si128(c, load_rk(drk_bytes, 0));
    for (std::size_t r = 1; r <= 13; ++r) b = _mm_aesdec_si128(b, load_rk(drk_bytes, r));
    _mm_storeu_si128(reinterpret_cast<__m128i*>(out + off),
                     _mm_xor_si128(_mm_aesdeclast_si128(b, load_rk(drk_bytes, 14)), prev));
    prev = c;
    off += 16;
  }
  _mm_storeu_si128(reinterpret_cast<__m128i*>(iv), prev);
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

  if (len - off >= 128 && cpu_has_vaes_avx2()) {
    aes256_ctr_apply_vaes(rk_bytes, hi, lo, ks, ks_used, in + off, out + off, len - off);
    store_be64(ctr, hi);
    store_be64(ctr + 8, lo);
    return;
  }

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

namespace {

struct AesCtrRoundKeys {
  alignas(16) std::array<std::uint8_t, 240> data{};
  ~AesCtrRoundKeys() { fast_zero(data.data(), data.size()); }
};

struct RkPool {
  static constexpr std::size_t kMaxPooled = 128;
  std::vector<AesCtrRoundKeys*> free_list;
  RkPool() { free_list.reserve(kMaxPooled); }
  ~RkPool() {
    for (auto* p : free_list) delete p;
  }
};

RkPool& rk_pool() {
  thread_local RkPool pool;
  return pool;
}

AesCtrRoundKeys* acquire_round_keys() {
  auto& free_list = rk_pool().free_list;
  if (!free_list.empty()) {
    AesCtrRoundKeys* rk = free_list.back();
    free_list.pop_back();
    return rk;
  }
  return new AesCtrRoundKeys();
}

void release_round_keys(AesCtrRoundKeys* rk) noexcept {
  if (!rk) return;
  fast_zero(rk->data.data(), rk->data.size());
  auto& free_list = rk_pool().free_list;
  if (free_list.size() < RkPool::kMaxPooled && free_list.size() < free_list.capacity()) {
    free_list.push_back(rk);
    return;
  }
  delete rk;
}

void free_aes_ctr_state(void*& state, bool use_aesni) noexcept {
  if (!state) return;
  if (use_aesni) {
    release_round_keys(static_cast<AesCtrRoundKeys*>(state));
  } else {
    EVP_CIPHER_CTX_free(static_cast<EVP_CIPHER_CTX*>(state));
  }
  state = nullptr;
}

}  // namespace

std::uint8_t* AesCtr::ensure_round_keys() {
#if MTDD_HAVE_AESNI
  if (!state_) {
    AesCtrRoundKeys* rk = acquire_round_keys();
    aes256_expand_key_aesni(key_.data(), rk->data.data());
    state_ = rk;
  }
  return static_cast<AesCtrRoundKeys*>(state_)->data.data();
#else
  return nullptr;
#endif
}

AesCtr::AesCtr(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv) {
#if MTDD_HAVE_AESNI
  if (cpu_has_aesni()) {
    std::memcpy(key_.data(), key.data(), key_.size());
    std::memcpy(counter_.data(), iv.data(), counter_.size());
    ks_used_ = 16;
    use_aesni_ = true;
    active_ = true;
    return;
  }
#endif
  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) fail("EVP_CIPHER_CTX_new");
  if (EVP_EncryptInit_ex(ctx, aes_256_ctr_cipher(), nullptr, key.data(), iv.data()) != 1) {
    EVP_CIPHER_CTX_free(ctx);
    fail("aes-256-ctr init");
  }
  state_ = ctx;
  active_ = true;
}

AesCtr::~AesCtr() {
  free_aes_ctr_state(state_, use_aesni_);
  secure_zero(key_);
  secure_zero(counter_);
  secure_zero(keystream_);
  ks_used_ = 16;
  use_aesni_ = false;
  active_ = false;
}

AesCtr::AesCtr(AesCtr&& other) noexcept
    : state_(std::exchange(other.state_, nullptr)),
      key_(other.key_),
      counter_(other.counter_),
      keystream_(other.keystream_),
      ks_used_(std::exchange(other.ks_used_, std::uint8_t{16})),
      use_aesni_(std::exchange(other.use_aesni_, false)),
      active_(std::exchange(other.active_, false)) {
  secure_zero(other.key_);
  secure_zero(other.counter_);
  secure_zero(other.keystream_);
}

AesCtr& AesCtr::operator=(AesCtr&& other) noexcept {
  if (this != &other) {
    free_aes_ctr_state(state_, use_aesni_);
    state_ = std::exchange(other.state_, nullptr);
    key_ = other.key_;
    counter_ = other.counter_;
    keystream_ = other.keystream_;
    ks_used_ = std::exchange(other.ks_used_, std::uint8_t{16});
    use_aesni_ = std::exchange(other.use_aesni_, false);
    active_ = std::exchange(other.active_, false);
    secure_zero(other.key_);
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
    aes256_ctr_apply_aesni(ensure_round_keys(), counter_.data(), keystream_.data(), ks_used_,
                           data.data(), data.data(), data.size());
    return;
  }
#endif
  int out_len = 0;
  // CTR has no buffered partial output; EVP permits exact input/output aliasing.
  if (EVP_EncryptUpdate(static_cast<EVP_CIPHER_CTX*>(state_), data.data(), &out_len, data.data(),
                        size) != 1 ||
      out_len != size) {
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
    aes256_ctr_apply_aesni(ensure_round_keys(), counter_.data(), keystream_.data(), ks_used_,
                           in.data(), out.data(), in.size());
    return;
  }
#endif
  int out_len = 0;
  if (EVP_EncryptUpdate(static_cast<EVP_CIPHER_CTX*>(state_), out.data(), &out_len, in.data(),
                        size) != 1 ||
      out_len != size) {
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
      aes256_ctr_fill_keystream_aesni(ensure_round_keys(), counter_.data(), keystream_.data());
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

void AesCtr::release_idle() noexcept {
  if (use_aesni_ && state_) {
    release_round_keys(static_cast<AesCtrRoundKeys*>(state_));
    state_ = nullptr;
  }
}

void AesCtr::wipe() {
  if (use_aesni_) {
    free_aes_ctr_state(state_, true);
  } else if (state_) {
    EVP_CIPHER_CTX_reset(static_cast<EVP_CIPHER_CTX*>(state_));
  }
  secure_zero(key_);
  secure_zero(counter_);
  secure_zero(keystream_);
  ks_used_ = 16;
  active_ = false;
}

AesCbc::AesCbc(std::span<const std::uint8_t, 32> key, std::span<const std::uint8_t, 16> iv) {
  std::copy(key.begin(), key.end(), key_.begin());
  std::copy(iv.begin(), iv.end(), iv_.begin());
#if MTDD_HAVE_AESNI
  if (cpu_has_aesni()) {
    return;
  }
#endif
  ctx_ = EVP_CIPHER_CTX_new();
  if (!ctx_) fail("EVP_CIPHER_CTX_new");
}

AesCbc::~AesCbc() {
  EVP_CIPHER_CTX_free(ctx_);
  secure_zero(round_keys_);
  secure_zero(key_);
  secure_zero(iv_);
  mode_ = -1;
  use_hw_ = false;
}

AesCbc::AesCbc(AesCbc&& other) noexcept
    : ctx_(std::exchange(other.ctx_, nullptr)),
      round_keys_(other.round_keys_),
      key_(other.key_),
      iv_(other.iv_),
      mode_(std::exchange(other.mode_, -1)),
      use_hw_(std::exchange(other.use_hw_, false)) {
  secure_zero(other.round_keys_);
  secure_zero(other.key_);
  secure_zero(other.iv_);
}

AesCbc& AesCbc::operator=(AesCbc&& other) noexcept {
  if (this != &other) {
    EVP_CIPHER_CTX_free(ctx_);
    ctx_ = std::exchange(other.ctx_, nullptr);
    round_keys_ = other.round_keys_;
    key_ = other.key_;
    iv_ = other.iv_;
    mode_ = std::exchange(other.mode_, -1);
    use_hw_ = std::exchange(other.use_hw_, false);
    secure_zero(other.round_keys_);
    secure_zero(other.key_);
    secure_zero(other.iv_);
  }
  return *this;
}

void AesCbc::ensure(int requested) {
  if (mode_ < 0) fail("aes-256-cbc moved-from");
  if (mode_ == requested) return;
  if (mode_ != 0) throw std::logic_error("AES-CBC stream reused in both directions");
#if MTDD_HAVE_AESNI
  if (cpu_has_aesni()) {
    if (requested == 1) {
      aes256_expand_key_aesni(key_.data(), round_keys_.data());
    } else {
      aes256_expand_dec_key_aesni(key_.data(), round_keys_.data());
    }
    secure_zero(key_);
    use_hw_ = true;
    mode_ = requested;
    return;
  }
#endif
  if (!ctx_) {
    ctx_ = EVP_CIPHER_CTX_new();
    if (!ctx_) fail("EVP_CIPHER_CTX_new");
  }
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
#if MTDD_HAVE_AESNI
  if (use_hw_) {
    (void)size;
    aes256_cbc_encrypt_aesni(round_keys_.data(), iv_.data(), data.data(), data.data(), data.size());
    return;
  }
#endif
  int out_len = 0;
  // No padding and exclusively full-block calls mean EVP has no buffered tail.
  if (EVP_EncryptUpdate(ctx_, data.data(), &out_len, data.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc encrypt");
  }
}

void AesCbc::encrypt(std::span<const std::uint8_t> src, std::span<std::uint8_t> dst) {
  if (src.size() != dst.size()) throw std::invalid_argument("AES-CBC src/dst size mismatch");
  if (src.empty()) return;
  if (src.size() % 16 != 0) throw std::invalid_argument("AES-CBC input must be 16-byte aligned");
  const int size = update_size(src.size(), 16);
  ensure(1);
#if MTDD_HAVE_AESNI
  if (use_hw_) {
    (void)size;
    const std::less<const std::uint8_t*> before;
    const bool same = src.data() == dst.data();
    const bool disjoint = !before(src.data(), dst.data() + dst.size()) ||
                          !before(dst.data(), src.data() + src.size());
    if (same || disjoint) {
      aes256_cbc_encrypt_aesni(round_keys_.data(), iv_.data(), src.data(), dst.data(), src.size());
      return;
    }
    std::memmove(dst.data(), src.data(), src.size());
    aes256_cbc_encrypt_aesni(round_keys_.data(), iv_.data(), dst.data(), dst.data(), dst.size());
    return;
  }
#endif
  int out_len = 0;
  if (EVP_EncryptUpdate(ctx_, dst.data(), &out_len, src.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc encrypt");
  }
}

void AesCbc::encrypt_many(std::span<Job> jobs) noexcept {
  for (Job& job : jobs) job.done = false;
#if MTDD_HAVE_AESNI
  if (jobs.size() > 1 && cpu_has_aesni()) {
    CbcLanes lanes;
    std::array<AesCbc*, CbcLanes::kCount> owner;
    std::size_t active = 0;
    // Puts the next job into `lane`; false when none is left.
    const auto fill = [&](std::size_t lane) {
      while (!jobs.empty()) {
        Job& job = jobs.front();
        jobs = jobs.subspan(1);
        if (job.data.size() % 16 != 0) continue;
        try {
          job.cipher->ensure(1);
        } catch (...) {
          continue;
        }
        job.done = true;
        if (job.data.empty()) continue;
        owner[lane] = job.cipher;
        lanes.load(lane, job.cipher->round_keys_.data(), job.cipher->iv_.data(), job.data);
        return true;
      }
      return false;
    };
    while (active < CbcLanes::kCount && fill(active)) ++active;
    while (active != 0) {
      cbc_encrypt_lanes(lanes, active, *std::min_element(lanes.left, lanes.left + active));
      for (std::size_t lane = 0; lane < active;) {
        if (lanes.left[lane] != 0) {
          ++lane;
          continue;
        }
        std::memcpy(owner[lane]->iv_.data(), &lanes.state[lane], 16);
        if (fill(lane)) continue;
        if (lane != --active) {
          lanes.move(active, lane);
          owner[lane] = owner[active];
        }
      }
    }
    fast_zero(&lanes, sizeof(lanes));
    return;
  }
#endif
  for (Job& job : jobs) {
    try {
      job.cipher->encrypt(job.data);
      job.done = true;
    } catch (...) {
    }
  }
}

void AesCbc::decrypt(std::span<std::uint8_t> data) {
  if (data.empty()) return;
  if (data.size() % 16 != 0) throw std::invalid_argument("AES-CBC input must be 16-byte aligned");
  const int size = update_size(data.size(), 16);
  ensure(2);
#if MTDD_HAVE_AESNI
  if (use_hw_) {
    (void)size;
    aes256_cbc_decrypt_aesni(round_keys_.data(), iv_.data(), data.data(), data.data(), data.size());
    return;
  }
#endif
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
#if MTDD_HAVE_AESNI
  if (use_hw_) {
    (void)size;
    const std::less<const std::uint8_t*> before;
    const bool same = src.data() == dst.data();
    const bool disjoint = !before(src.data(), dst.data() + dst.size()) ||
                          !before(dst.data(), src.data() + src.size());
    if (same || disjoint) {
      aes256_cbc_decrypt_aesni(round_keys_.data(), iv_.data(), src.data(), dst.data(), src.size());
      return;
    }
    std::array<std::uint8_t, 16> prev{};
    std::memcpy(prev.data(), iv_.data(), 16);
    std::memmove(dst.data(), src.data(), src.size());
    aes256_cbc_decrypt_aesni(round_keys_.data(), prev.data(), dst.data(), dst.data(), dst.size());
    std::memcpy(iv_.data(), prev.data(), 16);
    secure_zero(prev);
    return;
  }
#endif
  int out_len = 0;
  if (EVP_DecryptUpdate(ctx_, dst.data(), &out_len, src.data(), size) != 1 || out_len != size) {
    fail("aes-256-cbc decrypt");
  }
}

void AesCbc::wipe() {
  if (ctx_) {
    EVP_CIPHER_CTX_reset(ctx_);
  }
  secure_zero(round_keys_);
  secure_zero(key_);
  secure_zero(iv_);
  mode_ = -1;
  use_hw_ = false;
}

namespace {

#if MTDD_HAVE_AESNI
std::atomic<std::uint64_t>& fork_generation() noexcept {
  static std::atomic<std::uint64_t> gen{0};
  return gen;
}

void ensure_fork_handler() noexcept {
  static const bool registered = [] {
    ::pthread_atfork(nullptr, nullptr, [] {
      fork_generation().fetch_add(1, std::memory_order_relaxed);
    });
    return true;
  }();
  (void)registered;
}

struct ThreadAesCtrCsprng {
  static constexpr std::size_t kReseedBytes = 16u * 1024u * 1024u;
  alignas(16) std::array<std::uint8_t, 240> rk{};
  std::array<std::uint8_t, 16> ctr{};
  std::array<std::uint8_t, 16> ks{};
  std::uint8_t ks_used{16};
  std::size_t generated{0};
  std::uint64_t fork_gen{0};
  bool seeded{false};

  ~ThreadAesCtrCsprng() {
    fast_zero(rk.data(), rk.size());
    fast_zero(ctr.data(), ctr.size());
    fast_zero(ks.data(), ks.size());
  }

  void reseed(std::uint64_t cur_gen) {
    std::array<std::uint8_t, 48> seed{};
    if (!rand_bytes_chunked(seed)) {
      fast_zero(seed.data(), seed.size());
      throw_openssl_error("RAND_bytes failed");
    }
    aes256_expand_key_aesni(seed.data(), rk.data());
    std::memcpy(ctr.data(), seed.data() + 32, 16);
    fast_zero(seed.data(), seed.size());
    ks_used = 16;
    generated = 0;
    fork_gen = cur_gen;
    seeded = true;
  }

  void fill(std::span<std::uint8_t> out) {
    if (out.empty()) return;
    ensure_fork_handler();
    const std::uint64_t cur_gen = fork_generation().load(std::memory_order_relaxed);
    if (!seeded || fork_gen != cur_gen || generated >= kReseedBytes) {
      reseed(cur_gen);
    }
    static constexpr std::array<std::uint8_t, 4096> kZeros{};
    std::size_t off = 0;
    while (off < out.size()) {
      const std::size_t chunk = std::min(out.size() - off, kZeros.size());
      aes256_ctr_apply_aesni(rk.data(), ctr.data(), ks.data(), ks_used,
                             kZeros.data(), out.data() + off, chunk);
      off += chunk;
    }
    generated = (out.size() >= kReseedBytes - generated) ? kReseedBytes : generated + out.size();
  }
};
#endif

}  // namespace

#if MTDD_HAVE_AESNI
namespace csprng_detail {
bool has_aesni() noexcept { return cpu_has_aesni(); }
void fill_aesni(std::span<std::uint8_t> out) {
  thread_local ThreadAesCtrCsprng csprng;
  csprng.fill(out);
}
}  // namespace csprng_detail
#endif

}  // namespace crypto

RandomFn buffered_random() {
#if MTDD_HAVE_AESNI
  if (crypto::csprng_detail::has_aesni()) {
    return [](std::span<std::uint8_t> out) { crypto::csprng_detail::fill_aesni(out); };
  }
#endif
  struct Pool {
    std::array<std::uint8_t, 16384> bytes{};
    std::size_t used{16384};
    ~Pool() { fast_zero(bytes.data(), bytes.size()); }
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
        fast_zero(pool->bytes.data(), pool->bytes.size());
        pool->used = pool->bytes.size();
        throw_openssl_error("RAND_bytes failed");
      }
      pool->used = 0;
    }
    std::memcpy(out.data(), pool->bytes.data() + pool->used, out.size());
    // Served bytes are erased so the block never hands out a value twice.
    fast_zero(pool->bytes.data() + pool->used, out.size());
    pool->used += out.size();
  };
}

}  // namespace mtdd::protocol
