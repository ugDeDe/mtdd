#include "../support/protocol_fixture.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <random>
#include <span>
#include <stdexcept>
#include <vector>

namespace mtdd::protocol {
namespace {

using Key = std::array<std::uint8_t, 32>;

Key openssl_x25519_pub(std::span<const std::uint8_t, 32> priv) {
  std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
      EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()),
      &EVP_PKEY_free);
  EXPECT_NE(key, nullptr);
  Key pub{};
  std::size_t len = pub.size();
  EXPECT_EQ(EVP_PKEY_get_raw_public_key(key.get(), pub.data(), &len), 1);
  EXPECT_EQ(len, pub.size());
  return pub;
}

TEST(X25519X4, Rfc7748VectorsAndEdgeKeysMatchOpenSsl) {
  // RFC 7748 §6.1 test vectors (Alice and Bob).
  const auto alice_priv = arr<32>(
      from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
  const auto alice_pub = arr<32>(
      from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  const auto bob_priv = arr<32>(
      from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
  const auto bob_pub = arr<32>(
      from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));

  EXPECT_EQ(crypto::x25519_public_key(alice_priv), alice_pub);
  EXPECT_EQ(crypto::x25519_public_key(bob_priv), bob_pub);

  std::vector<Key> edge;
  edge.push_back(alice_priv);
  edge.push_back(bob_priv);

  Key zeros{};
  edge.push_back(zeros);
  Key ones{};
  ones.fill(0xffu);
  edge.push_back(ones);
  const std::array<std::uint8_t, 8> fills{0x88u, 0x08u, 0x7fu, 0x80u, 0x0fu, 0xf0u, 0x55u, 0xaau};
  for (std::uint8_t fill : fills) {
    Key k{};
    k.fill(fill);
    edge.push_back(k);
  }
  Key high_only{};
  high_only[31] = 0x40u;
  edge.push_back(high_only);

  // Force signed-nibble digits hitting +8, -8, and 0 across every byte/nibble position.
  for (std::size_t pos = 0; pos < 32; ++pos) {
    Key k_lo8{};
    k_lo8[pos] = 0x08u;
    edge.push_back(k_lo8);
    Key k_hi8{};
    k_hi8[pos] = 0x80u;
    edge.push_back(k_hi8);
    Key k_neg8_lo{};
    k_neg8_lo[pos] = 0x08u;
    if (pos > 0) k_neg8_lo[pos - 1] = 0xffu;
    edge.push_back(k_neg8_lo);
    Key k_neg8_hi{};
    k_neg8_hi[pos] = 0xf8u;
    edge.push_back(k_neg8_hi);
    Key k_ff_zero{};
    k_ff_zero.fill(0xffu);
    k_ff_zero[pos] = 0x00u;
    edge.push_back(k_ff_zero);
  }

  std::vector<Key> batch_out(edge.size());
  crypto::x25519_public_key_batch(edge, batch_out);
  EXPECT_EQ(batch_out[0], alice_pub);
  EXPECT_EQ(batch_out[1], bob_pub);
  for (std::size_t i = 0; i < edge.size(); ++i) {
    const Key expected = openssl_x25519_pub(edge[i]);
    ASSERT_EQ(crypto::x25519_public_key(edge[i]), expected) << "single edge i=" << i;
    ASSERT_EQ(batch_out[i], expected) << "batch edge i=" << i;
  }
}

TEST(X25519X4, BatchSizesMatchSingleAndRejectMismatch) {
  std::vector<Key> one(1), two(2);
  EXPECT_THROW(crypto::x25519_public_key_batch(one, two), std::invalid_argument);
  EXPECT_THROW(crypto::x25519_public_key_batch(two, one), std::invalid_argument);

  for (const std::size_t count : {0u, 1u, 2u, 3u, 4u, 5u, 7u, 8u, 31u, 32u, 33u, 64u, 65u}) {
    std::vector<Key> priv(count);
    std::vector<Key> batch_pub(count);
    for (std::size_t i = 0; i < count; ++i) {
      for (std::size_t j = 0; j < 32; ++j) {
        priv[i][j] = static_cast<std::uint8_t>((i * 43 + j * 17 + 9) & 0xffu);
      }
    }
    // Fill with non-zero sentinel to verify every slot is written.
    Key sentinel{};
    sentinel.fill(0xa5u);
    std::ranges::fill(batch_pub, sentinel);
    crypto::x25519_public_key_batch(priv, batch_pub);
    for (std::size_t i = 0; i < count; ++i) {
      ASSERT_EQ(batch_pub[i], crypto::x25519_public_key(priv[i]))
          << "count=" << count << " i=" << i;
    }
  }
}

void check_pseudorandom_keys(std::size_t count, std::uint64_t seed) {
  std::mt19937_64 rng(seed);
  std::vector<Key> priv(count);
  std::vector<Key> batch_pub(count);
  for (std::size_t i = 0; i < count; ++i) {
    for (std::size_t w = 0; w < 4; ++w) {
      const std::uint64_t val = rng();
      std::memcpy(priv[i].data() + w * 8, &val, 8);
    }
  }
  crypto::x25519_public_key_batch(priv, batch_pub);
  for (std::size_t i = 0; i < count; ++i) {
    ASSERT_EQ(batch_pub[i], crypto::x25519_public_key(priv[i])) << "seed=" << seed << " i=" << i;
  }
  // Cross-check a spread sample against OpenSSL to confirm single and batch agree with reference.
  for (std::size_t i = 0; i < count; i += 391) {
    ASSERT_EQ(batch_pub[i], openssl_x25519_pub(priv[i]))
        << "openssl seed=" << seed << " i=" << i;
  }
}

// Split 100,000 pseudorandom keys into four 25,000-key cases so each test stays
// well below ctest's 30s per-test timeout even under ASan/UBSan Debug builds.
TEST(X25519X4, PseudorandomKeysChunk0) { check_pseudorandom_keys(25000, 0x25519f04c5ULL); }
TEST(X25519X4, PseudorandomKeysChunk1) { check_pseudorandom_keys(25000, 0x25519f04c6ULL); }
TEST(X25519X4, PseudorandomKeysChunk2) { check_pseudorandom_keys(25000, 0x25519f04c7ULL); }
TEST(X25519X4, PseudorandomKeysChunk3) { check_pseudorandom_keys(25000, 0x25519f04c8ULL); }

}  // namespace
}  // namespace mtdd::protocol
