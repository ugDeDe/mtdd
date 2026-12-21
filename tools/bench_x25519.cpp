// Standalone: g++ -std=c++20 -O2 -Iinclude src/protocol/crypto.cpp tools/bench_x25519.cpp -lcrypto -o bench_x25519
#include "mtdd/protocol.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <random>
#include <span>
#include <stdexcept>

namespace {
namespace crypto = mtdd::protocol::crypto;
using Key = std::array<std::uint8_t, 32>;

Key openssl_public_key(const Key& input) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, input.data(), input.size()),
        EVP_PKEY_free);
    Key result{};
    auto size = result.size();
    if (!key || EVP_PKEY_get_raw_public_key(key.get(), result.data(), &size) != 1 ||
        size != result.size()) {
        throw std::runtime_error("OpenSSL X25519 failed");
    }
    return result;
}

void measure(std::span<const Key> input, std::span<Key> output) {
    using Clock = std::chrono::steady_clock;
    constexpr std::size_t keys_per_sample = 512;
    std::array<double, 9> samples{};
    for (auto& sample : samples) {
        const auto start = Clock::now();
        for (std::size_t i = 0; i < keys_per_sample; i += input.size()) {
            crypto::x25519_public_key_batch(input, output);
        }
        sample = std::chrono::duration<double, std::nano>(Clock::now() - start).count() /
                 keys_per_sample;
    }
    std::sort(samples.begin(), samples.end());
    const double median = samples[samples.size() / 2];
    std::printf("batch=%zu median=%.1f ns/key (%.0f keys/s)\n", input.size(), median, 1e9 / median);
}
}  // namespace

int main() try {
    // Reproducible, synthetic test inputs only. Keep reference work outside the timer.
    std::array<Key, 257> inputs{}, expected{}, output{};
    std::mt19937_64 rng(0x25519);
    for (auto& key : inputs) {
        for (auto& byte : key) byte = static_cast<std::uint8_t>(rng());
    }
    inputs[0].fill(0);
    inputs[1].fill(0xff);
    inputs[2].fill(0x88);
    std::transform(inputs.begin(), inputs.end(), expected.begin(), openssl_public_key);
    for (std::size_t i = 0; i < inputs.size(); ++i) {
        if (crypto::x25519_public_key(inputs[i]) != expected[i]) {
            std::fprintf(stderr, "OpenSSL mismatch at single key %zu\n", i);
            return 1;
        }
    }
    for (const auto count : {0u, 1u, 2u, 7u, 8u, 31u, 32u, 33u, 64u, 65u, 257u}) {
        auto result = std::span(output).first(count);
        std::ranges::fill(result, Key{});
        crypto::x25519_public_key_batch(std::span(inputs).first(count), result);
        if (!std::equal(result.begin(), result.end(), expected.begin())) {
            std::fprintf(stderr, "OpenSSL mismatch at batch size %u\n", count);
            return 1;
        }
    }
    for (const auto count : {8u, 32u}) {
        measure(std::span(inputs).last(count), std::span(output).first(count));
    }
} catch (const std::exception& error) {
    std::fprintf(stderr, "%s\n", error.what());
    return 1;
}
