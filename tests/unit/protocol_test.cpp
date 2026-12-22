#include "../support/protocol_fixture.hpp"

#include <openssl/evp.h>

namespace mtdd::protocol {
namespace {

TEST(Crypto, HashKnownAnswers) {
  const std::string abc = "abc";
  auto span = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(abc.data()), abc.size());
  EXPECT_EQ(crypto::sha256(span), arr<32>(from_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")));
  EXPECT_EQ(crypto::sha1(span), arr<20>(from_hex("a9993e364706816aba3e25717850c26c9cd0d89d")));
  EXPECT_EQ(crypto::md5(span), arr<16>(from_hex("900150983cd24fb0d6963f7d28e17f72")));
}

TEST(Crypto, HmacRfc4231) {
  Bytes key(20, 0x0b);
  const std::string data = "Hi There";
  auto out = crypto::hmac_sha256(key,
                                 std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
  EXPECT_EQ(out, arr<32>(from_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")));
}

TEST(Crypto, HmacRfc4231KeysLongerThanTheBlockAreHashedFirst) {
  // RFC 4231 test case 6: a 131-byte key.
  const Bytes key(131, 0xaa);
  const std::string data = "Test Using Larger Than Block-Size Key - Hash Key First";
  const auto bytes =
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
  EXPECT_EQ(crypto::hmac_sha256(key, bytes),
            arr<32>(from_hex("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")));
  // An empty key is padded like any short one.
  EXPECT_EQ(crypto::hmac_sha256({}, bytes),
            arr<32>(from_hex("79e2a6536cb16b4a1e9c2af81759764afd026173526f79f7816e9a3bc5fbaba8")));
}

TEST(Crypto, HmacOverAPrefixEqualsHmacOverTheConcatenation) {
  const Bytes key(16, 0x42);
  Bytes prefix(32);
  Bytes data(3000);
  for (std::size_t i = 0; i < prefix.size(); ++i) prefix[i] = static_cast<std::uint8_t>(i * 7);
  for (std::size_t i = 0; i < data.size(); ++i) data[i] = static_cast<std::uint8_t>(i * 13 + 1);
  Bytes joined = prefix;
  joined.insert(joined.end(), data.begin(), data.end());
  EXPECT_EQ(crypto::hmac_sha256(key, prefix, data), crypto::hmac_sha256(key, joined));
  EXPECT_EQ(crypto::hmac_sha256(key, {}, joined), crypto::hmac_sha256(key, joined));
  EXPECT_EQ(crypto::hmac_sha256(key, joined, {}), crypto::hmac_sha256(key, joined));
}

TEST(Crypto, AesCtrNistSp80038a) {
  auto key = arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  auto iv = arr<16>(from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
  Bytes data = from_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
  crypto::AesCtr ctr(key, iv);
  ctr.apply(data);
  EXPECT_EQ(data, from_hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"));

  // Counter continuity: a short first call must not reset the stream.
  Bytes split = from_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
  crypto::AesCtr ctr2(key, iv);
  ctr2.apply(std::span<std::uint8_t>(split).first(5));
  ctr2.apply(std::span<std::uint8_t>(split).subspan(5));
  EXPECT_EQ(split, from_hex("601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"));
}

TEST(Crypto, AesCbcNistSp80038a) {
  auto key = arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  auto iv = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  Bytes block = from_hex("6bc1bee22e409f96e93d7e117393172a");
  crypto::AesCbc enc(key, iv);
  enc.encrypt(block);
  EXPECT_EQ(block, from_hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));

  crypto::AesCbc dec(key, iv);
  dec.decrypt(block);
  EXPECT_EQ(block, from_hex("6bc1bee22e409f96e93d7e117393172a"));
}

TEST(Crypto, AesCbcContinuityAcrossCalls) {
  auto key = arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  auto iv = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  crypto::AesCbc enc(key, iv);
  Bytes b1 = from_hex("6bc1bee22e409f96e93d7e117393172a");
  Bytes b2 = from_hex("ae2d8a571e03ac9c9eb76fac45af8e51");
  enc.encrypt(b1);
  enc.encrypt(b2);
  EXPECT_EQ(b1, from_hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
  EXPECT_EQ(b2, from_hex("9cfc4e967edb808d679f777bc6702c7d"));  // chained with previous block

  crypto::AesCbc dec(key, iv);
  dec.decrypt(b1);
  dec.decrypt(b2);
  EXPECT_EQ(b1, from_hex("6bc1bee22e409f96e93d7e117393172a"));
  EXPECT_EQ(b2, from_hex("ae2d8a571e03ac9c9eb76fac45af8e51"));
}

TEST(Crypto, Crc32AndConstantTime) {
  const std::string s = "123456789";
  auto span = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
  EXPECT_EQ(crypto::crc32(span), 0xcbf43926u);
  std::array<std::uint8_t, 4> a{1, 2, 3, 4}, b{1, 2, 3, 4}, c{1, 2, 3, 5};
  EXPECT_TRUE(crypto::constant_time_equal(a, b));
  EXPECT_FALSE(crypto::constant_time_equal(a, c));
  crypto::secure_zero(a);
  EXPECT_EQ(a, (std::array<std::uint8_t, 4>{0, 0, 0, 0}));
}

TEST(Crypto, Crc32IndependentReferenceAlignmentTailsAndLargeBuffers) {
  // Bitwise reference deliberately shares neither tables nor slicing logic.
  const auto reference = [](std::span<const std::uint8_t> data) {
    std::uint32_t crc{0xffffffffu};
    for (const auto byte : data) {
      crc ^= byte;
      for (int bit = 0; bit < 8; ++bit)
        crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
    }
    return crc ^ 0xffffffffu;
  };
  EXPECT_EQ(crypto::crc32({}), 0u);
  std::mt19937 rng(0x43524332u);
  Bytes storage((1u << 20) + 64);
  for (auto& byte : storage) byte = static_cast<std::uint8_t>(rng());
  for (std::size_t offset = 0; offset < 32; ++offset) {
    for (std::size_t length = 0; length < 128; ++length) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32(data), reference(data)) << offset << ":" << length;
    }
    for (const std::size_t length : {255u, 256u, 257u, 4095u, 4096u, 4097u, 65535u}) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32(data), reference(data));
    }
  }
  for (int iteration = 0; iteration < 32; ++iteration) {
    const auto data = std::span<const std::uint8_t>(storage).subspan(
        rng() % 32, 128 + rng() % (1u << 20));
    EXPECT_EQ(crypto::crc32(data), reference(data));
  }
}

TEST(Crypto, Crc32cKnownVectorsAndIndependentReference) {
  // CRC-32C (Castagnoli) check value for "123456789" and the empty string.
  const std::string s = "123456789";
  const auto span =
      std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(s.data()), s.size());
  EXPECT_EQ(crypto::crc32c(span), 0xe3069283u);
  EXPECT_EQ(crypto::crc32c({}), 0u);

  // Bitwise reference with the reflected Castagnoli polynomial: shares no table
  // or slicing logic with the implementation under test.
  const auto reference = [](std::span<const std::uint8_t> data) {
    std::uint32_t crc{0xffffffffu};
    for (const auto byte : data) {
      crc ^= byte;
      for (int bit = 0; bit < 8; ++bit)
        crc = (crc >> 1) ^ ((crc & 1u) ? 0x82f63b78u : 0u);
    }
    return crc ^ 0xffffffffu;
  };
  std::mt19937 rng(0x43524343u);
  Bytes storage((1u << 20) + 64);
  for (auto& byte : storage) byte = static_cast<std::uint8_t>(rng());
  for (std::size_t offset = 0; offset < 32; ++offset) {
    for (std::size_t length = 0; length < 128; ++length) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32c(data), reference(data)) << offset << ":" << length;
    }
    // 767..769 and 24575..24577 cross the three-way block boundaries
    // (3 x 256 and 3 x 8192 bytes) of the hardware path.
    for (const std::size_t length : {255u, 256u, 257u, 767u, 768u, 769u, 4095u, 4096u, 4097u,
                                     24575u, 24576u, 24577u, 50000u, 65535u, 1048576u}) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32c(data), reference(data));
    }
  }
  // CRC-32C and IEEE CRC-32 must not be interchangeable: a frame silently
  // checksummed with the wrong mode has to be rejected, not accepted.
  EXPECT_NE(crypto::crc32c(span), crypto::crc32(span));
}

TEST(Crypto, Crc32cPortableMatchesSelectedPath) {
  // The selected path is SSE4.2 on capable x86-64 CPUs and the portable
  // slicing-by-8 otherwise; both must agree on every length and alignment.
  std::mt19937 rng(0x53534534u);
  Bytes storage(70000);
  for (auto& byte : storage) byte = static_cast<std::uint8_t>(rng());
  for (std::size_t offset = 0; offset < 16; ++offset) {
    for (std::size_t length = 0; length <= 300; ++length) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32c(data), crypto::crc32c_portable(data)) << offset << ":" << length;
    }
    for (const std::size_t length : {1023u, 1024u, 1025u, 16383u, 16384u, 65535u}) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(offset, length);
      EXPECT_EQ(crypto::crc32c(data), crypto::crc32c_portable(data));
    }
  }
}

TEST(Crypto, AesCbcOutOfPlaceDecryptMatchesInPlace) {
  const auto key = arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  const auto iv = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  const auto plain = from_hex(
      "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
      "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
  Bytes cipher = plain;
  crypto::AesCbc enc(key, iv);
  enc.encrypt(cipher);

  crypto::AesCbc in_place_dec(key, iv);
  Bytes expected = cipher;
  in_place_dec.decrypt(expected);

  crypto::AesCbc out_of_place_dec(key, iv);
  Bytes actual(cipher.size());
  out_of_place_dec.decrypt(cipher, actual);
  EXPECT_EQ(actual, expected);
  EXPECT_EQ(actual, plain);
  EXPECT_THROW(out_of_place_dec.decrypt(cipher, std::span<std::uint8_t>(actual).first(16)),
               std::invalid_argument);
}


TEST(Crypto, AesCbcEncryptManyAgreesWithOneByOne) {
  std::mt19937 rng(7);
  const auto fill = [&](std::span<std::uint8_t> out) {
    for (auto& byte : out) byte = static_cast<std::uint8_t>(rng());
  };
  for (std::size_t streams = 0; streams <= 20; ++streams) {
    std::vector<crypto::AesCbc> one, many;
    for (std::size_t i = 0; i < streams; ++i) {
      A32 key{};
      A16 iv{};
      fill(key);
      fill(iv);
      one.emplace_back(key, iv);
      many.emplace_back(key, iv);
    }
    // Every call continues the streams where the one before left them.
    for (int round = 0; round < 6; ++round) {
      std::vector<Bytes> expected(streams), actual(streams);
      std::vector<crypto::AesCbc::Job> jobs;
      for (std::size_t i = 0; i < streams; ++i) {
        // Equal sizes, a mix with empty ones, and one stream far longer than the rest.
        const std::size_t blocks = round == 0 ? 9 : (round == 1 && i == 1) ? 3000 : rng() % 40;
        actual[i].resize(blocks * 16 + 1);  // unaligned data below
        fill(actual[i]);
        expected[i] = actual[i];
        one[i].encrypt(std::span(expected[i]).subspan(1));
        jobs.push_back({&many[i], std::span(actual[i]).subspan(1)});
      }
      if (round == 5) {
        for (auto& job : jobs) job.cipher->encrypt(job.data);
      } else {
        crypto::AesCbc::encrypt_many(jobs);
        for (const auto& job : jobs) EXPECT_TRUE(job.done);
      }
      ASSERT_EQ(actual, expected) << streams << " streams, round " << round;
    }
  }
}

TEST(Crypto, AesCbcEncryptManyLeavesOutUnusableJobs) {
  const A32 key{1};
  const A16 iv{2};
  for (const std::size_t usable : {0U, 1U, 7U, 12U}) {
    crypto::AesCbc wiped(key, iv), decrypting(key, iv), uneven(key, iv);
    wiped.wipe();
    Bytes block(16);
    decrypting.decrypt(block);
    Bytes a(32, 0xa1), b(32, 0xb2), c(33, 0xc3);
    std::vector<crypto::AesCbc::Job> jobs{{&wiped, a}, {&decrypting, b}, {&uneven, c}};
    std::vector<crypto::AesCbc> ciphers;
    std::vector<Bytes> data(usable, Bytes(48, 0x5a));
    for (std::size_t i = 0; i < usable; ++i) ciphers.emplace_back(key, iv);
    for (std::size_t i = 0; i < usable; ++i) {
      jobs.insert(jobs.begin() + static_cast<std::ptrdiff_t>(i % 3), {&ciphers[i], data[i]});
    }
    crypto::AesCbc::encrypt_many(jobs);
    Bytes expected(48, 0x5a);
    crypto::AesCbc(key, iv).encrypt(expected);
    for (const auto& out : data) EXPECT_EQ(out, expected);
    for (const auto& job : jobs) {
      EXPECT_EQ(job.done, job.cipher != &wiped && job.cipher != &decrypting &&
                              job.cipher != &uneven);
    }
    EXPECT_EQ(a, Bytes(32, 0xa1));
    EXPECT_EQ(b, Bytes(32, 0xb2));
    EXPECT_EQ(c, Bytes(33, 0xc3));
  }
}

TEST(Crypto, AesStreamingUnalignedFourBlockKnownAnswers) {
  const auto key = arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  const auto plain = from_hex(
      "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
      "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
  const auto ctr_iv = arr<16>(from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));
  const auto ctr_cipher = from_hex(
      "601ec313775789a5b7a7f504bbf3d228f443e3ca4d62b59aca84e990cacaf5c5"
      "2b0930daa23de94ce87017ba2d84988ddfc9c58db67aada613c2dd08457941a6");
  const auto cbc_iv = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  const auto cbc_cipher = from_hex(
      "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
      "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b");
  for (std::size_t offset = 1; offset <= 17; ++offset) {
    Bytes storage(plain.size() + offset + 1, 0xa5);
    auto data = std::span<std::uint8_t>(storage).subspan(offset, plain.size());
    std::copy(plain.begin(), plain.end(), data.begin());
    crypto::AesCtr enc(key, ctr_iv), dec(key, ctr_iv);
    for (std::size_t pos = 0; pos < data.size();) {
      const auto n = std::min((pos % 19) + 1, data.size() - pos);
      enc.apply(data.subspan(pos, n));
      enc.apply({});
      pos += n;
    }
    expect_bytes(data, ctr_cipher);
    dec.apply(data.first(31));
    dec.apply(data.subspan(31));
    expect_bytes(data, plain);
    crypto::AesCbc cbc_enc(key, cbc_iv), cbc_dec(key, cbc_iv);
    cbc_enc.encrypt(data.first(16));
    cbc_enc.encrypt({});
    cbc_enc.encrypt(data.subspan(16));
    expect_bytes(data, cbc_cipher);
    const Bytes before(data.begin(), data.end());
    EXPECT_THROW(cbc_enc.decrypt(data), std::logic_error);
    expect_bytes(data, before);
    cbc_dec.decrypt(data.first(48));
    cbc_dec.decrypt(data.subspan(48));
    expect_bytes(data, plain);
    EXPECT_THROW(cbc_dec.encrypt(data), std::logic_error);
    expect_bytes(data, plain);
    EXPECT_EQ(storage.front(), 0xa5);
    EXPECT_EQ(storage.back(), 0xa5);
  }
  crypto::AesCbc invalid(key, cbc_iv);
  Bytes short_block(15, 0x42);
  EXPECT_THROW(invalid.encrypt(short_block), std::invalid_argument);
  EXPECT_THROW(invalid.decrypt(short_block), std::invalid_argument);
  EXPECT_EQ(short_block, Bytes(15, 0x42));
  Bytes valid = cbc_cipher;
  invalid.decrypt(valid);  // rejected encryption must not latch the direction
  EXPECT_EQ(valid, plain);
}

TEST(Crypto, OversizeUpdatesRejectBeforeDataOrDirectionMutation) {
  // Reserve virtual address space, not 2 GiB of committed RAM. Unlike a forged
  // span over a tiny array this supplies a valid range, including under ASan.
  const auto size = static_cast<std::size_t>(std::numeric_limits<int>::max()) + 1;
  void* mapping = mmap(nullptr, size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  ASSERT_NE(mapping, MAP_FAILED);
  const auto unmap = [size](std::uint8_t* p) { (void)munmap(p, size); };
  const std::unique_ptr<std::uint8_t, decltype(unmap)> memory(
      static_cast<std::uint8_t*>(mapping), unmap);
  const std::span<std::uint8_t> oversized(memory.get(), size);
  oversized.front() = 0x5a;
  const A32 key{};
  const A16 iv{};
  crypto::AesCtr ctr(key, iv), reference(key, iv);
  EXPECT_THROW(ctr.apply(oversized), std::length_error);
  Bytes block(16), expected(16);
  ctr.apply(block);
  reference.apply(expected);
  EXPECT_EQ(block, expected);
  crypto::AesCbc cbc(key, iv), cbc_reference(key, iv);
  EXPECT_THROW(cbc.encrypt(oversized), std::length_error);
  EXPECT_THROW(cbc.decrypt(oversized), std::length_error);
  EXPECT_THROW(cbc.encrypt(oversized.first(size - 16)), std::length_error);
  EXPECT_THROW(cbc.decrypt(oversized.first(size - 16)), std::length_error);
  block.assign(16, 0);
  expected = block;
  cbc.decrypt(block);  // oversized encrypt must not latch encryption mode
  cbc_reference.decrypt(expected);
  EXPECT_EQ(block, expected);
  EXPECT_EQ(oversized.front(), 0x5a);
}

// ----------------------------- endpoint/KDF -----------------------------

TEST(Endpoint, Wire20Golden) {
  auto v4 = Endpoint::v4({203, 0, 113, 9}, 54321);
  EXPECT_EQ(v4.wire20(), arr<20>(from_hex("00000000000000000000ffffcb00710931d40000")));
  auto v6 = Endpoint::v6(arr<16>(from_hex("20010db8000000000000000000000001")), 54321);
  EXPECT_EQ(v6.wire20(), arr<20>(from_hex("20010db800000000000000000000000131d40000")));
}

TEST(MiddleProxyKdf, V4KnownAnswer) {
  MiddleProxyKdfInput in;
  in.nonce_server = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  in.nonce_client = arr<16>(from_hex("101112131415161718191a1b1c1d1e1f"));
  in.client_timestamp = 1600000000;
  in.server = Endpoint::v4({149, 154, 175, 50}, 8888);
  in.local = Endpoint::v4({203, 0, 113, 9}, 54321);
  in.secret = kSecret;

  auto keys = derive_middle_proxy_keys(in);
  EXPECT_EQ(keys.write_key, arr<32>(from_hex("c0b754f7556d3695748b2e23940619cb19ea987c3c7ae55ece1a8ec5803be610")));
  EXPECT_EQ(keys.write_iv, arr<16>(from_hex("837ee2c147cb70a7a8653f442dd2d596")));
  EXPECT_EQ(keys.read_key, arr<32>(from_hex("f36661bd6be44b4055caac5945e98fb4752e397bc014195d3dec0861c5ae6cc1")));
  EXPECT_EQ(keys.read_iv, arr<16>(from_hex("0ac4bffe527ce74a5b7538bc510813c4")));
}

TEST(MiddleProxyKdf, V6KnownAnswer) {
  MiddleProxyKdfInput in;
  in.nonce_server = arr<16>(from_hex("000102030405060708090a0b0c0d0e0f"));
  in.nonce_client = arr<16>(from_hex("101112131415161718191a1b1c1d1e1f"));
  in.client_timestamp = 1600000000;
  in.server = Endpoint::v6(arr<16>(from_hex("2001b28f23df0010000000000000000d")), 8888);
  in.local = Endpoint::v6(arr<16>(from_hex("20010db8000000000000000000000001")), 54321);
  in.secret = kSecret;

  auto keys = derive_middle_proxy_keys(in);
  EXPECT_EQ(keys.write_key, arr<32>(from_hex("c5edfcaf017f7ad0cb2aae15f0258e8ed97c439661e929ff47204f01a30eb1a8")));
  EXPECT_EQ(keys.write_iv, arr<16>(from_hex("c1827d2cf5f3c5c4ea01b5d81c61f934")));
  EXPECT_EQ(keys.read_key, arr<32>(from_hex("b3da6ae526d3a92a44124100be52e10b3165be572120371b53cc5a64102bf961")));
  EXPECT_EQ(keys.read_iv, arr<16>(from_hex("4b56699e8c9b9747807918237b2aba54")));
}

TEST(MiddleProxyKdf, RejectsBadInput) {
  MiddleProxyKdfInput in;
  in.nonce_server.fill(1);
  in.nonce_client.fill(2);
  in.client_timestamp = 1;
  in.server = Endpoint::v4({1, 2, 3, 4}, 8888);
  in.local = Endpoint::v4({5, 6, 7, 8}, 1000);
  EXPECT_THROW(derive_middle_proxy_keys(in), std::invalid_argument);  // empty secret
  in.secret = Bytes(400, 0x42);
  EXPECT_THROW(derive_middle_proxy_keys(in), std::invalid_argument);  // > 392 bytes
  in.secret = kSecret;
  in.local = Endpoint::v6(std::array<std::uint8_t, 16>{}, 1000);
  EXPECT_THROW(derive_middle_proxy_keys(in), std::invalid_argument);  // family mismatch
}

// ----------------------------- FakeTLS -----------------------------

// Golden ClientHello generated by the independent Python script described above.
constexpr std::string_view kClientHelloHex =
    "16030100810100007d0303e9554afbd8c6fccd0dd851be7043e8cac9904b7d18f4ef8b6b0dd0f274c3f4f220"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f00041301130301000030002b"
    "00020304003300260024001d0020808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";

TEST(FakeTls, ClientHelloKnownAnswer) {
  auto rec = from_hex(kClientHelloHex);
  ClientHelloInfo info;
  EXPECT_EQ(validate_client_hello(rec, kSecret, kNow, 120, info), HelloStatus::Ok);
  EXPECT_EQ(info.timestamp, 1600000000u);
  EXPECT_EQ(info.cipher, 0x1301);
  EXPECT_EQ(info.session_id, arr<32>(from_hex("404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f")));
  EXPECT_EQ(info.digest, arr<32>(from_hex("e9554afbd8c6fccd0dd851be7043e8cac9904b7d18f4ef8b6b0dd0f274c3f4f2")));
  EXPECT_FALSE(info.offers_pq);
  EXPECT_TRUE(info.server_name.empty());
}

TEST(Crypto, BufferedRandomServesFreshBytesAcrossRefills) {
  const auto random = buffered_random();
  std::set<Bytes> seen;
  std::size_t served = 0;
  // Small requests cross several 4 KiB refills; large ones bypass the block.
  for (const std::size_t size : {1U, 3U, 16U, 32U, 257U, 4096U}) {
    for (int round = 0; round < 300; ++round) {
      Bytes out(size, 0);
      random(out);
      served += size;
      if (size >= 16) {
        EXPECT_TRUE(seen.insert(out).second) << "repeated block of " << size;
        EXPECT_NE(out, Bytes(size, 0));
      }
    }
  }
  EXPECT_GT(served, 3U * 4096U);
  Bytes empty;
  random(empty);
}

TEST(Crypto, PrekeyedHmacMatchesOneShotHmac) {
  A16 key{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 7 + 1);
  const crypto::HmacSha256Key keyed(key);
  for (const std::size_t size : {0U, 1U, 55U, 64U, 517U, 4096U}) {
    Bytes data(size);
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<std::uint8_t>(i ^ 0xa5);
    EXPECT_EQ(keyed.mac(data), crypto::hmac_sha256(key, data)) << size;
    // The keyed state is reusable: a second call gives the same answer.
    EXPECT_EQ(keyed.mac(data), crypto::hmac_sha256(key, data)) << size;
  }
  crypto::HmacSha256Key source(key);
  crypto::HmacSha256Key moved(std::move(source));
  EXPECT_EQ(moved.mac(Bytes{1, 2, 3}), crypto::hmac_sha256(key, Bytes{1, 2, 3}));
}

// find_hmac_key() hashes several keys at a time and has an implementation per
// CPU feature. Each has to agree with plain HMAC for every place of the key and
// for lengths around the block borders and its own limit (2,551 bytes).
TEST(Crypto, FindHmacKeyAgreesWithPlainHmac) {
  std::vector<A16> secrets(19);
  std::vector<crypto::HmacSha256Key> keyed;
  std::vector<const crypto::HmacSha256Key*> keys;
  keyed.reserve(secrets.size());
  for (std::size_t i = 0; i < secrets.size(); ++i) {
    for (std::size_t j = 0; j < 16; ++j) secrets[i][j] = static_cast<std::uint8_t>(i * 31 + j * 7);
    keys.push_back(&keyed.emplace_back(secrets[i]));
  }
  for (const std::size_t size : {0U, 1U, 11U, 54U, 55U, 56U, 63U, 64U, 65U, 119U, 120U, 517U, 1800U,
                                 2550U, 2551U, 2552U, 4101U}) {
    Bytes data(size);
    for (std::size_t i = 0; i < size; ++i) data[i] = static_cast<std::uint8_t>(i * 13 + i / 256);
    const std::span<const std::uint8_t> all(data);
    const auto a = all.first(std::min<std::size_t>(11, size));
    const auto b = all.subspan(a.size()).first(std::min<std::size_t>(32, size - a.size()));
    const auto c = all.subspan(a.size() + b.size());
    for (const std::size_t lanes : {0U, 1U, 2U, 4U, 8U}) {
      SCOPED_TRACE(std::to_string(size) + " bytes, lanes " + std::to_string(lanes));
      const auto find = [&](const std::array<std::uint8_t, 32>& mac, std::array<std::uint8_t, 32>& out) {
        return crypto::find_hmac_key(keys, a, b, c, std::span(mac).first<28>(), out, lanes);
      };
      std::array<std::uint8_t, 32> out{};
      for (std::size_t i = 0; i < secrets.size(); ++i) {
        const auto mac = crypto::hmac_sha256(secrets[i], data);
        ASSERT_EQ(find(mac, out), i);
        ASSERT_EQ(out, mac);
      }
      // One wrong bit anywhere is a miss.
      for (std::size_t byte = 0; byte < 28; ++byte) {
        auto mac = crypto::hmac_sha256(secrets[byte % secrets.size()], data);
        mac[byte] ^= 0x10;
        ASSERT_EQ(find(mac, out), keys.size()) << "byte " << byte;
      }
    }
  }
}

TEST(Crypto, FindHmacKeySkipsNullAndTakesTheFirstOfEqualKeys) {
  const auto filled = [](std::uint8_t value) {
    A16 secret;
    secret.fill(value);
    return secret;
  };
  const Bytes data(600, 0x33);
  std::vector<crypto::HmacSha256Key> other;
  for (std::uint8_t i = 1; i < 12; ++i) other.emplace_back(filled(i));
  const crypto::HmacSha256Key good(filled(0x77));
  const auto mac = crypto::hmac_sha256(filled(0x77), data);
  std::array<std::uint8_t, 32> out{};
  for (const std::size_t lanes : {0U, 1U, 2U, 4U, 8U}) {
    SCOPED_TRACE(lanes);
    const auto find = [&](const std::vector<const crypto::HmacSha256Key*>& keys) {
      return crypto::find_hmac_key(keys, data, {}, {}, std::span(mac).first<28>(), out, lanes);
    };
    EXPECT_EQ(find({}), 0U);
    EXPECT_EQ(find({nullptr, nullptr, nullptr}), 3U);
    EXPECT_EQ(find({nullptr, &good, &good, nullptr}), 1U);
    EXPECT_EQ(find({&other[0], nullptr, nullptr, nullptr}), 4U);
    EXPECT_EQ(find({&other[0], nullptr, &other[1], nullptr, &other[2], &good, &good}), 5U);
    std::vector<const crypto::HmacSha256Key*> many;
    for (const auto& key : other) many.insert(many.end(), {nullptr, &key});
    EXPECT_EQ(find(many), many.size());
    many.insert(many.end(), {nullptr, &good, &other[0], &good});
    EXPECT_EQ(find(many), many.size() - 3);
    EXPECT_EQ(out, mac);

    crypto::HmacSha256Key gone(filled(0x55));
    const crypto::HmacSha256Key taken(std::move(gone));
    EXPECT_THROW((void)find({&other[0], &other[1], &gone, &good}), std::runtime_error);
  }
}

TEST(FakeTls, ClientHelloMultiKeyPicksFirstMatchingKey) {
  auto rec = from_hex(kClientHelloHex);
  A16 wrong{};
  wrong.fill(0x5a);
  const crypto::HmacSha256Key bad_key(wrong);
  const crypto::HmacSha256Key good_key(kSecret);
  const crypto::HmacSha256Key* keys[] = {&bad_key, nullptr, &good_key, &good_key};
  ClientHelloInfo info;
  std::size_t matched = 99;
  ASSERT_EQ(validate_client_hello(rec, keys, kNow, 120, info, matched), HelloStatus::Ok);
  EXPECT_EQ(matched, 2U);
  EXPECT_EQ(info.timestamp, 1600000000u);
  EXPECT_EQ(info.secret, kSecret);
  ClientHelloInfo single;
  ASSERT_EQ(validate_client_hello(rec, kSecret, kNow, 120, single), HelloStatus::Ok);
  EXPECT_EQ(info.canonical_hmac, single.canonical_hmac);

  const crypto::HmacSha256Key* only_bad[] = {&bad_key};
  EXPECT_EQ(validate_client_hello(rec, only_bad, kNow, 120, info, matched),
            HelloStatus::Unauthenticated);
  EXPECT_EQ(validate_client_hello(rec, std::span<const crypto::HmacSha256Key* const>{}, kNow,
                                  120, info, matched),
            HelloStatus::Unauthenticated);
  EXPECT_EQ(validate_client_hello(rec, keys, kNow + 121, 120, info, matched),
            HelloStatus::ClockSkew);
}

TEST(FakeTls, ClientHelloRejectsTamperWrongSecretAndSkew) {
  auto rec = from_hex(kClientHelloHex);
  ClientHelloInfo info;
  A16 wrong{};
  wrong.fill(0x5a);
  EXPECT_EQ(validate_client_hello(rec, wrong, kNow, 120, info), HelloStatus::Unauthenticated);

  auto bad = rec;
  bad[45] ^= 0x01;
  EXPECT_EQ(validate_client_hello(bad, kSecret, kNow, 120, info), HelloStatus::Unauthenticated);

  EXPECT_EQ(validate_client_hello(rec, kSecret, kNow + 121, 120, info), HelloStatus::ClockSkew);

  auto truncated = rec;
  truncated.resize(50);
  EXPECT_EQ(validate_client_hello(truncated, kSecret, kNow, 120, info), HelloStatus::NeedMoreData);

  auto not_tls = rec;
  not_tls[0] = 0x15;
  EXPECT_EQ(validate_client_hello(not_tls, kSecret, kNow, 120, info), HelloStatus::NotTls);
}

TEST(FakeTls, ServerHelloNonPqGolden) {
  auto rec = from_hex(kClientHelloHex);
  ClientHelloInfo info;
  ASSERT_EQ(validate_client_hello(rec, kSecret, kNow, 120, info), HelloStatus::Ok);
  CountingRng rng;
  auto sh = build_server_hello(info, rng.fn());
  // Golden recomputed independently (pure-Python RFC 7748 X25519 + hashlib/
  // hmac): the key share is X25519(first 32 random bytes), the AppData body
  // length is 2500 + (next 4 bytes, big-endian) % 1120 = 2935.
  ASSERT_EQ(sh.size(), 3073u);
  EXPECT_EQ(crypto::sha256(sh),
            arr<32>(from_hex("6760781f0ed89ed8fb9a1a7283077480b4be78844a6467dab60ab5b69231d69f")));
  auto prefix = from_hex(
      "160303007a0200007603038d78c33f9f1c589f4aeb793070de77034f89bd8836c01621fee4db7205002a8b20"
      "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f130100002e002b00020304"
      "00330024001d002034e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e584714030300"
      "01011703030b772c2d2e2f303132333435363738393a3b");
  EXPECT_TRUE(std::equal(prefix.begin(), prefix.end(), sh.begin()));
  expect_bytes(std::span<const std::uint8_t>(sh).subspan(11, 32),
               from_hex("8d78c33f9f1c589f4aeb793070de77034f89bd8836c01621fee4db7205002a8b"));

  // Client-side verification described by the reference: HMAC over
  // digest || response-with-zeroed-server-random.
  Bytes zeroed = sh;
  std::fill(zeroed.begin() + 11, zeroed.begin() + 43, 0);
  auto expect = crypto::hmac_sha256(info.secret, cat({Bytes(info.digest.begin(), info.digest.end()), zeroed}));
  expect_bytes(std::span<const std::uint8_t>(sh).subspan(11, 32), expect);
}

}  // namespace

TEST(FakeTls, ServerHelloPqStructure) {
  auto rec = make_client_hello(kSecret, 1600000000, 0x11ec, 1216);
  ClientHelloInfo info;
  ASSERT_EQ(validate_client_hello(rec, kSecret, kNow, 120, info), HelloStatus::Ok);
  EXPECT_TRUE(info.offers_pq);
  CountingRng rng;
  auto sh = build_server_hello(info, rng.fn());
  ASSERT_EQ(sh.size(), 4161u);  // AppData body 2935, drawn from CountingRng
  EXPECT_EQ(rd16be(sh, 3), 1210);   // ServerHello record payload
  EXPECT_EQ(rd16be(sh, 91), 0x11ec);
  EXPECT_EQ(rd16be(sh, 93), 1120);  // server share = ML-KEM ciphertext 1088 + X25519 32
  EXPECT_EQ(sh[1215], 0x14);        // CCS
  EXPECT_EQ(rd16be(sh, 1224), 2935);  // AppData body length
  Bytes zeroed = sh;
  std::fill(zeroed.begin() + 11, zeroed.begin() + 43, 0);
  auto expect = crypto::hmac_sha256(info.secret, cat({Bytes(info.digest.begin(), info.digest.end()), zeroed}));
  expect_bytes(std::span<const std::uint8_t>(sh).subspan(11, 32), expect);
}

namespace {

Bytes tls_wrap(std::uint8_t type, std::span<const std::uint8_t> body) {
  return cat({Bytes{type, 0x03, 0x03}, be16(static_cast<std::uint16_t>(body.size())), Bytes(body.begin(), body.end())});
}

struct ClientObfuscation {
  Bytes wire;      // what the client sends (first 56 plaintext, last 8 encrypted)
  A32 dec_key;     // client -> proxy
  A16 dec_iv;
  A32 enc_key;     // proxy -> client
  A16 enc_iv;
};

ClientObfuscation make_client_obfuscation(const A16& secret, std::uint32_t tag, std::int16_t dc) {
  Bytes raw(64);
  for (std::size_t i = 0; i < 64; ++i) raw[i] = static_cast<std::uint8_t>(i);
  for (int i = 0; i < 4; ++i) raw[56 + i] = static_cast<std::uint8_t>(tag >> (8 * i));
  raw[60] = static_cast<std::uint8_t>(dc);
  raw[61] = static_cast<std::uint8_t>(static_cast<std::uint16_t>(dc) >> 8);

  auto prekey = std::span<const std::uint8_t>(raw).subspan(8, 32);
  auto iv = std::span<const std::uint8_t>(raw).subspan(40, 16);

  ClientObfuscation out;
  out.dec_key = crypto::sha256(cat({prekey, std::span<const std::uint8_t>(secret)}));
  std::copy(iv.begin(), iv.end(), out.dec_iv.begin());

  Bytes rev;
  for (auto it = raw.rbegin() + 8; it != raw.rend() - 8; ++it) rev.push_back(*it);
  // The 48-byte slice raw[8..56] reversed.
  rev.clear();
  for (int i = 55; i >= 8; --i) rev.push_back(raw[static_cast<std::size_t>(i)]);
  out.enc_key = crypto::sha256(cat({std::span<const std::uint8_t>(rev).first(32), std::span<const std::uint8_t>(secret)}));
  std::copy(rev.begin() + 32, rev.end(), out.enc_iv.begin());

  crypto::AesCtr client_enc(out.dec_key, out.dec_iv);
  Bytes enc = raw;
  client_enc.apply(enc);
  out.wire.assign(raw.begin(), raw.begin() + 56);
  out.wire.insert(out.wire.end(), enc.begin() + 56, enc.end());
  return out;
}

TEST(FakeTls, PqClientShareSizeAndCipherRules) {
  // Real X25519MLKEM768 client offer: X25519 32 + ML-KEM-768 public key 1184 = 1216.
  auto pq = make_client_hello(kSecret, 1600000000, 0x11ec, 1216);
  ClientHelloInfo info;
  ASSERT_EQ(validate_client_hello(pq, kSecret, kNow, 120, info), HelloStatus::Ok);
  EXPECT_TRUE(info.offers_pq);

  // A 1120-byte 0x11ec share is the server share size, not a valid client offer;
  // it must not trigger the PQ ServerHello path.
  auto bad_pq = make_client_hello(kSecret, 1600000000, 0x11ec, 1120);
  ClientHelloInfo info2;
  ASSERT_EQ(validate_client_hello(bad_pq, kSecret, kNow, 120, info2), HelloStatus::Ok);
  EXPECT_FALSE(info2.offers_pq);

  // No TLS 1.3 suite offered -> Invalid; do not invent 1301.
  auto legacy = make_client_hello(kSecret, 1600000000, 0x001d, 32, 0x1301, "", false);
  ClientHelloInfo info3;
  EXPECT_EQ(validate_client_hello(legacy, kSecret, kNow, 120, info3), HelloStatus::Invalid);
}

TEST(FakeTls, SniParsedAndEnforced) {
  auto hello = make_client_hello(kSecret, 1600000000, 0x001d, 32, 0x1301, "Example.ORG");
  ClientHelloInfo info;
  ASSERT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info), HelloStatus::Ok);
  EXPECT_EQ(info.server_name, "Example.ORG");

  auto run = [&](std::optional<std::string> expected) {
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng rng;
    cfg.random = rng.fn();
    cfg.clock = [] { return kNow; };
    cfg.expected_server_name = std::move(expected);
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    const Status st = conn.feed(hello, to_client, plain);
    return std::pair<Status, FakeTlsConnection::State>(st, conn.state());
  };
  auto ok = run(std::string("example.org"));
  EXPECT_EQ(ok.first, Status::Ok);
  EXPECT_EQ(ok.second, FakeTlsConnection::State::Obfuscation);
  auto bad = run(std::string("other.example"));
  EXPECT_EQ(bad.first, Status::ProtocolError);
  auto missing = run(std::nullopt);
  EXPECT_EQ(missing.first, Status::Ok);  // no enforcement when unset
}

TEST(FakeTls, RejectsMalformedExtensionLength) {
  auto hello = from_hex(kClientHelloHex);
  // Extension total length at offset 84 in this golden hello; make it overrun.
  EXPECT_EQ(rd16be(hello, 84), 0x0030);
  hello[85] = 0x31;
  reseal_client_hello(hello, kSecret, 1600000000);
  ClientHelloInfo info;
  EXPECT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info), HelloStatus::Invalid);
}

}  // namespace

TEST(FakeTls, ObfuscationParseAndReserved) {
  auto c = make_client_obfuscation(kSecret, 0xdddddddd, 3);
  ObfuscationParams p;
  EXPECT_EQ(parse_obfuscation_handshake(c.wire, kSecret, p), ObfuscationStatus::Ok);
  EXPECT_EQ(p.tag, ProtoTag::Secure);
  EXPECT_EQ(p.dc_id, 3);

  A16 wrong{};
  wrong.fill(0x77);
  ObfuscationParams p2;
  EXPECT_EQ(parse_obfuscation_handshake(c.wire, wrong, p2), ObfuscationStatus::Invalid);

  auto abridged = make_client_obfuscation(kSecret, 0xefefefef, 1);
  EXPECT_EQ(parse_obfuscation_handshake(abridged.wire, kSecret, p2), ObfuscationStatus::UnsupportedTag);

  auto reserved = c.wire;
  reserved[0] = 0xef;
  EXPECT_EQ(parse_obfuscation_handshake(reserved, kSecret, p2), ObfuscationStatus::ReservedNonce);
}

TEST(FakeTls, HandshakeEverySplitPointAndRecords) {
  auto hello = from_hex(kClientHelloHex);
  auto sh_golden = [&] {
    ClientHelloInfo info;
    EXPECT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info), HelloStatus::Ok);
    CountingRng rng;
    return build_server_hello(info, rng.fn());
  }();

  for (std::size_t split = 1; split < hello.size(); ++split) {
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng rng;
    cfg.random = rng.fn();
    cfg.clock = [] { return kNow; };
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    auto st = conn.feed(std::span<const std::uint8_t>(hello).first(split), to_client, plain);
    EXPECT_EQ(st, Status::NeedMoreData) << "split=" << split;
    st = conn.feed(std::span<const std::uint8_t>(hello).subspan(split), to_client, plain);
    EXPECT_EQ(st, Status::Ok) << "split=" << split;
    EXPECT_EQ(conn.state(), FakeTlsConnection::State::Obfuscation) << "split=" << split;
    EXPECT_EQ(to_client, sh_golden) << "split=" << split;
    EXPECT_TRUE(plain.empty());
  }

  // Byte-at-a-time, then CCS + obfuscation handshake + one payload, over several
  // app-data records with deliberately awkward boundaries.
  auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload = from_hex("deadbeef0102030405060708");
  Bytes client_stream;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    Bytes enc = payload;
    c.apply(enc);
    client_stream = enc;
  }

  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;

  Bytes wire = hello;  // already a complete TLS 1.2-compatible ClientHello record
  wire = cat({wire, tls_wrap(0x14, from_hex("01"))});
  Bytes body = cat({obf.wire, client_stream});
  for (std::size_t off = 0; off < body.size(); off += 7) {
    Bytes rec = tls_wrap(0x17, std::span<const std::uint8_t>(body).subspan(off, std::min<std::size_t>(7, body.size() - off)));
    wire = cat({wire, rec});
  }
  for (std::size_t i = 0; i + 1 < wire.size(); ++i) {
    EXPECT_NE(conn.feed(std::span<const std::uint8_t>(wire).subspan(i, 1), to_client, plain),
              Status::ProtocolError);
  }
  EXPECT_EQ(conn.feed(std::span<const std::uint8_t>(wire).subspan(wire.size() - 1), to_client, plain), Status::Ok);
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Ready);
  EXPECT_EQ(conn.proto_tag(), ProtoTag::Secure);
  EXPECT_EQ(conn.dc_id(), 2);
  EXPECT_EQ(plain, payload);

  // Server -> client: encrypt with the client's decrypt stream and TLS-wrap.
  Bytes to_peer;
  ASSERT_EQ(conn.send(from_hex("cafebabe00112233"), to_peer), Status::Ok);
  ASSERT_GE(to_peer.size(), 5u);
  EXPECT_EQ(to_peer[0], 0x17);
  EXPECT_EQ(rd16be(to_peer, 3), 8);
  Bytes dec = Bytes(to_peer.begin() + 5, to_peer.end());
  crypto::AesCtr client_dec(obf.enc_key, obf.enc_iv);
  client_dec.apply(dec);
  EXPECT_EQ(dec, from_hex("cafebabe00112233"));
}

TEST(FakeTls, FusedTransportSendMatchesTwoStepSend) {
  // A ready FakeTLS connection with a deterministic handshake. Both instances
  // below are driven by identical inputs, so their AES-CTR streams match.
  auto make_ready_conn = [] {
    auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 4);
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng rng;
    cfg.random = rng.fn();
    cfg.clock = [] { return kNow; };
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    Bytes wire = cat({from_hex(kClientHelloHex), tls_wrap(0x14, from_hex("01")),
                      tls_wrap(0x17, obf.wire)});
    EXPECT_EQ(conn.feed(wire, to_client, plain), Status::Ok);
    EXPECT_EQ(conn.state(), FakeTlsConnection::State::Ready);
    return conn;
  };

  for (const std::size_t size : {4u, 12u, 4096u, 16384u, 16392u, 16396u, 20000u, 65536u}) {
    for (std::uint64_t seed : {0u, 1u, 2u, 3u}) {
      Bytes payload(size);
      for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>(i * 31 + size);
      }
      auto conn_a = make_ready_conn();
      auto conn_b = make_ready_conn();
      CountingRng rng_a;
      CountingRng rng_b;
      rng_a.total = seed;
      rng_b.total = seed;

      Bytes frame;
      const auto fn_a = rng_a.fn();
      encode_transport_message(ProtoTag::Secure, payload, frame, &fn_a);
      Bytes out_a;
      ASSERT_EQ(conn_a.send(frame, out_a), Status::Ok);

      Bytes out_b;
      const auto fn_b = rng_b.fn();
      ASSERT_EQ(conn_b.send_transport_message(ProtoTag::Secure, payload, out_b, fn_b), Status::Ok);

      EXPECT_EQ(out_a, out_b) << "size=" << size << " seed=" << seed;
      EXPECT_EQ(rng_a.total, rng_b.total) << "random consumption must match";

      // The decrypted TLS bodies reproduce the two-step transport frame.
      const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 4);
      crypto::AesCtr client_dec(obf.enc_key, obf.enc_iv);
      Bytes bodies;
      std::size_t off = 0;
      while (off < out_b.size()) {
        ASSERT_GE(out_b.size() - off, 5u);
        EXPECT_EQ(out_b[off], 0x17);
        const std::size_t len = rd16be(out_b, off + 3);
        ASSERT_GE(out_b.size() - off - 5, len);
        Bytes chunk(out_b.begin() + static_cast<std::ptrdiff_t>(off + 5),
                    out_b.begin() + static_cast<std::ptrdiff_t>(off + 5 + len));
        client_dec.apply(chunk);
        bodies.insert(bodies.end(), chunk.begin(), chunk.end());
        off += 5 + len;
      }
      EXPECT_EQ(bodies, frame) << "size=" << size << " seed=" << seed;
    }
  }
}

TEST(FakeTls, FullWireEverySplitPoint) {
  auto hello = from_hex(kClientHelloHex);
  auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload = from_hex("deadbeef0102030405060708");
  Bytes stream;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    stream = payload;
    c.apply(stream);
  }

  Bytes wire = hello;
  wire = cat({wire, tls_wrap(0x14, from_hex("01"))});
  Bytes body = cat({obf.wire, stream});
  for (std::size_t off = 0; off < body.size(); off += 7) {
    Bytes rec = tls_wrap(0x17, std::span<const std::uint8_t>(body).subspan(off, std::min<std::size_t>(7, body.size() - off)));
    wire = cat({wire, rec});
  }

  for (std::size_t split = 1; split < wire.size(); ++split) {
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng rng;
    cfg.random = rng.fn();
    cfg.clock = [] { return kNow; };
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    EXPECT_NE(conn.feed(std::span<const std::uint8_t>(wire).first(split), to_client, plain),
              Status::ProtocolError) << "split=" << split;
    EXPECT_NE(conn.feed(std::span<const std::uint8_t>(wire).subspan(split), to_client, plain),
              Status::ProtocolError) << "split=" << split;
    ASSERT_EQ(conn.state(), FakeTlsConnection::State::Ready) << "split=" << split;
    EXPECT_EQ(plain, payload) << "split=" << split;
    EXPECT_FALSE(to_client.empty()) << "split=" << split;
    EXPECT_LT(conn.retained_bytes(), 128u * 1024u) << "split=" << split;
  }
}

TEST(FakeTls, RejectsOversizeAndUnsupportedTag) {
  auto hello = from_hex(kClientHelloHex);
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  cfg.max_client_hello = 64;
  FakeTlsConnection small(cfg);
  std::vector<std::uint8_t> to_client, plain;
  EXPECT_EQ(small.feed(hello, to_client, plain), Status::ProtocolError);

  auto obf = make_client_obfuscation(kSecret, 0xefefefef, 1);
  FakeTlsConnection::Config cfg2;
  cfg2.secret = kSecret;
  CountingRng rng2;
  cfg2.random = rng2.fn();
  cfg2.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg2);
  Bytes wire = hello;
  wire = cat({wire, tls_wrap(0x14, from_hex("01")), tls_wrap(0x17, obf.wire)});
  EXPECT_EQ(conn.feed(wire, to_client, plain), Status::ProtocolError);
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Failed);
}

TEST(Robustness, MalformedInputsFailClosedWithoutCrash) {
  std::mt19937 rng(0x4d544444u);
  std::uniform_int_distribution<int> len_dist(0, 300);
  std::uniform_int_distribution<int> byte_dist(0, 255);

  for (int iter = 0; iter < 400; ++iter) {
    Bytes junk(static_cast<std::size_t>(len_dist(rng)));
    for (auto& b : junk) b = static_cast<std::uint8_t>(byte_dist(rng));

    TransportDecoder dec({(iter & 1) ? ProtoTag::Secure : ProtoTag::Intermediate, 512});
    std::vector<TransportDecoder::Message> msgs;
    (void)dec.feed(junk, msgs);

    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng crng;
    cfg.random = crng.fn();
    cfg.clock = [] { return kNow; };
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    (void)conn.feed(junk, to_client, plain);
    EXPECT_TRUE(conn.state() == FakeTlsConnection::State::ClientHello ||
                conn.state() == FakeTlsConnection::State::Failed ||
                conn.state() == FakeTlsConnection::State::Obfuscation);
  }
}

TEST(FakeTls, AcceptsMultipleRecordsIn32KiBBatch) {
  auto hello = from_hex(kClientHelloHex);
  auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload(40000);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 13 + 7);

  Bytes stream = payload;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    c.apply(stream);
  }
  Bytes body = cat({obf.wire, stream});
  Bytes records;
  for (std::size_t off = 0; off < body.size(); off += 10000) {
    records = cat({records, tls_wrap(0x17, std::span<const std::uint8_t>(body).subspan(
                                              off, std::min<std::size_t>(10000, body.size() - off)))});
  }
  records = cat({tls_wrap(0x14, from_hex("01")), records});

  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;
  ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
  ASSERT_EQ(conn.state(), FakeTlsConnection::State::Obfuscation);
  // One recv() batch of ~40 KiB, all records complete.
  ASSERT_EQ(conn.feed(records, to_client, plain), Status::Ok);
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Ready);
  EXPECT_EQ(plain, payload);
}

TEST(FakeTls, Accepts16KiBRecordsIn12KiBChunks) {
  auto hello = from_hex(kClientHelloHex);
  auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload(32768);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 5 + 3);

  Bytes stream = payload;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    c.apply(stream);
  }
  Bytes body = cat({obf.wire, stream});
  Bytes records;
  for (std::size_t off = 0; off < body.size(); off += 16384) {
    records = cat({records, tls_wrap(0x17, std::span<const std::uint8_t>(body).subspan(
                                              off, std::min<std::size_t>(16384, body.size() - off)))});
  }
  records = cat({tls_wrap(0x14, from_hex("01")), records});

  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;
  ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
  for (std::size_t off = 0; off < records.size(); off += 12000) {
    auto st = conn.feed(std::span<const std::uint8_t>(records).subspan(
                            off, std::min<std::size_t>(12000, records.size() - off)),
                        to_client, plain);
    EXPECT_NE(st, Status::ProtocolError) << "chunk=" << off;
  }
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Ready);
  EXPECT_EQ(plain, payload);
}

// Ready state: records are parsed straight from the input and decrypted into
// the output buffer; any split of the input must give the same plaintext.
TEST(FakeTls, ReadyRecordsAnySplitDecryptInPlaceOfCopy) {
  auto hello = from_hex(kClientHelloHex);
  auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload(50000);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 31 + 11);
  Bytes stream = payload;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    c.apply(stream);
  }
  // Records of uneven sizes; CCS is sent during Obfuscation before the
  // obfuscation handshake (CCS in Ready is a protocol error per RFC 8446).
  Bytes records;
  const std::size_t sizes[] = {1, 300, 16384, 7, 9000, 2};
  std::size_t off = 0;
  for (std::size_t i = 0; off < stream.size(); ++i) {
    const std::size_t n = std::min(sizes[i % 6], stream.size() - off);
    records = cat({records, tls_wrap(0x17, std::span<const std::uint8_t>(stream).subspan(off, n))});
    off += n;
  }
  for (const std::size_t chunk : {std::size_t{1}, std::size_t{3}, std::size_t{7}, std::size_t{4096},
                                  records.size()}) {
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    CountingRng rng;
    cfg.random = rng.fn();
    cfg.clock = [] { return kNow; };
    FakeTlsConnection conn(cfg);
    std::vector<std::uint8_t> to_client, plain;
    ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
    ASSERT_NE(conn.feed(cat({tls_wrap(0x14, from_hex("01")), tls_wrap(0x17, obf.wire)}),
                        to_client, plain),
              Status::ProtocolError);
    ASSERT_EQ(conn.state(), FakeTlsConnection::State::Ready);
    Bytes got;
    for (std::size_t pos = 0; pos < records.size(); pos += chunk) {
      plain.clear();
      const auto st = conn.feed(std::span<const std::uint8_t>(records).subspan(
                                    pos, std::min(chunk, records.size() - pos)),
                                to_client, plain);
      ASSERT_NE(st, Status::ProtocolError) << "chunk=" << chunk << " pos=" << pos;
      got.insert(got.end(), plain.begin(), plain.end());
    }
    EXPECT_EQ(got, payload) << "chunk=" << chunk;
    EXPECT_LT(conn.retained_bytes(), 32u * 1024u) << "chunk=" << chunk;
    // An alert closes; nothing is accepted afterwards.
    plain.clear();
    EXPECT_EQ(conn.feed(tls_wrap(0x15, from_hex("0100")), to_client, plain), Status::Closed);
    EXPECT_EQ(conn.feed(tls_wrap(0x17, from_hex("00")), to_client, plain), Status::Closed);
  }
  // A bad record length in the Ready state is still a protocol error.
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;
  ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
  ASSERT_NE(conn.feed(tls_wrap(0x17, obf.wire), to_client, plain), Status::ProtocolError);
  EXPECT_EQ(conn.feed(from_hex("1703030000"), to_client, plain), Status::ProtocolError);
}

// ----------------------------- transport codec -----------------------------

TEST(Transport, IntermediateFragmentedAndQuickAck) {
  auto tag = ProtoTag::Intermediate;
  TransportDecoder dec({tag, 1 << 20});
  Bytes p1 = from_hex("01020304");
  Bytes p2 = from_hex("05060708090a0b0c");
  Bytes wire = cat({le32(4), p1, le32(0x80000008), p2});
  std::vector<TransportDecoder::Message> msgs;
  for (std::size_t i = 0; i < wire.size(); ++i) {
    auto st = dec.feed(std::span<const std::uint8_t>(wire).subspan(i, 1), msgs);
    EXPECT_NE(st, Status::ProtocolError) << "byte=" << i;
  }
  ASSERT_EQ(msgs.size(), 2u);
  EXPECT_EQ(msgs[0].data, p1);
  EXPECT_FALSE(msgs[0].quick_ack);
  EXPECT_EQ(msgs[1].data, p2);
  EXPECT_TRUE(msgs[1].quick_ack);
}

TEST(Transport, SecurePaddingAndEncoding) {
  auto tag = ProtoTag::Secure;
  CountingRng rng;
  Bytes msg = from_hex("11223344");
  Bytes wire;
  auto random = rng.fn();
  encode_transport_message(tag, msg, wire, &random);
  ASSERT_GE(wire.size(), 8u);
  std::uint32_t declared = rd32(wire);
  EXPECT_GE(declared, 4u);
  EXPECT_LE(declared, 4u + kSecureMaxPadding);
  TransportDecoder dec({tag, 1 << 20});
  std::vector<TransportDecoder::Message> msgs;
  // Split every boundary.
  for (std::size_t i = 0; i < wire.size(); ++i) dec.feed(std::span<const std::uint8_t>(wire).subspan(i, 1), msgs);
  ASSERT_EQ(msgs.size(), 1u);
  EXPECT_EQ(msgs[0].data, msg);

  Bytes ack;
  encode_quick_ack(tag, {1, 2, 3, 4}, ack);
  EXPECT_EQ(ack, from_hex("01020304"));
}

TEST(Transport, SecurePaddingSpansZeroToFifteenUniformly) {
  // Telegram DCs pad encrypted s2c frames with 0..15 bytes, so clients accept
  // it. Every padding length must occur equally often over all random bytes,
  // so small solo records do not cluster at (len - 28) % 16 in {12..15}.
  const Bytes msg(24 + 16, 0x5a);
  std::array<std::size_t, kSecureMaxPadding + 1> seen{};
  for (unsigned value = 0; value < 256; ++value) {
    bool first = true;
    const RandomFn random([&](std::span<std::uint8_t> out) {
      for (auto& byte : out) byte = first ? static_cast<std::uint8_t>(value) : 0xa5;
      first = false;
    });
    Bytes wire;
    encode_transport_message(ProtoTag::Secure, msg, wire, &random);
    const std::uint32_t declared = rd32(wire);
    ASSERT_GE(declared, msg.size());
    const std::size_t padding = declared - msg.size();
    ASSERT_LE(padding, kSecureMaxPadding);
    EXPECT_EQ(padding, value % (kSecureMaxPadding + 1));
    EXPECT_EQ(wire.size(), 4 + declared);
    ++seen[padding];

    TransportDecoder dec({ProtoTag::Secure, 1 << 20});
    std::vector<TransportDecoder::Message> msgs;
    ASSERT_EQ(dec.feed(wire, msgs), Status::Ok);
    ASSERT_EQ(msgs.size(), 1u);
    // Like tdlib, the decoder trims only len % 4; whole padding words stay
    // in the payload and MTProto drops them (tdlib: size & 15 before decrypt).
    EXPECT_EQ(Bytes(msgs[0].data.begin(),
                    msgs[0].data.begin() + static_cast<std::ptrdiff_t>(msg.size())),
              msg);
  }
  for (std::size_t padding = 0; padding < seen.size(); ++padding) {
    EXPECT_EQ(seen[padding], 256u / seen.size()) << "padding=" << padding;
  }
}

TEST(Transport, TransportCodesKeepAtMostThreePaddingBytes) {
  // A 4-byte -404 must stay below the clients' error-code size thresholds
  // (tdlib < 16, tdesktop < 12 bytes); real MTProto messages (>= 24) get 0..15.
  static_assert(secure_padding_limit(4, 15) == 3);
  static_assert(secure_padding_limit(20, 15) == 3);
  static_assert(secure_padding_limit(24, 15) == 15);
  static_assert(secure_padding_limit(24, 3) == 3);
  static_assert(secure_padding_limit(4, 0) == 0);
  static_assert(secure_padding_limit(64, 99) == 7);
  // A Middle-End answer that already carries padding is only topped up below 16.
  static_assert(secure_padding_limit(24 + 32, 15) == 15);
  static_assert(secure_padding_limit(24 + 32 + 9, 15) == 6);
  static_assert(secure_padding_limit(24 + 32 + 15, 15) == 0);
  static_assert(secure_padding_limit(24 + 32 + 9, 3) == 3);
  for (const std::size_t size : {4u, 8u, 12u, 16u, 20u}) {
    std::size_t largest = 0;
    for (unsigned value = 0; value < 256; ++value) {
      bool first = true;
      const RandomFn random([&](std::span<std::uint8_t> out) {
        for (auto& byte : out) byte = first ? static_cast<std::uint8_t>(value) : 0x5a;
        first = false;
      });
      const Bytes code(size, 0xff);
      Bytes wire;
      encode_transport_message(ProtoTag::Secure, code, wire, &random);
      largest = std::max<std::size_t>(largest, rd32(wire) - size);
    }
    EXPECT_EQ(largest, kTransportCodeMaxPadding) << "size=" << size;
  }
}

TEST(Transport, RejectsMalformedAndUnsupported) {
  EXPECT_THROW(TransportDecoder({ProtoTag::Abridged, 1 << 20}), std::invalid_argument);
  {
    TransportDecoder dec({ProtoTag::Intermediate, 16});
    Bytes wire = le32(17);
    std::vector<TransportDecoder::Message> msgs;
    EXPECT_EQ(dec.feed(wire, msgs), Status::ProtocolError);
  }
  {
    TransportDecoder dec({ProtoTag::Intermediate, 1 << 20});
    Bytes wire = le32(0);
    std::vector<TransportDecoder::Message> msgs;
    EXPECT_EQ(dec.feed(wire, msgs), Status::ProtocolError);
  }
  {
    TransportDecoder dec({ProtoTag::Secure, 1 << 20});
    Bytes wire = cat({le32(3), from_hex("aabbcc")});
    std::vector<TransportDecoder::Message> msgs;
    EXPECT_EQ(dec.feed(wire, msgs), Status::ProtocolError);  // all padding
  }
}

// ---------------------------------------------------------------------------
// Raw obfuscated2 mode (WEB proxy logical streams): no TLS layer at all.
// ---------------------------------------------------------------------------

namespace {

FakeTlsConnection raw_conn(bool allow_intermediate, CountingRng& rng) {
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  cfg.random = rng.fn();
  cfg.raw_obfuscation = true;
  cfg.allow_intermediate = allow_intermediate;
  return FakeTlsConnection(cfg);
}

}  // namespace

TEST(RawObfuscation, StartsInObfuscationAndDecryptsEverySplit) {
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes payload(300);
  for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 13);
  Bytes encrypted = payload;
  crypto::AesCtr client_enc(obf.dec_key, obf.dec_iv);
  client_enc.skip(64);
  client_enc.apply(encrypted);
  const Bytes wire = cat({obf.wire, encrypted});

  for (std::size_t split = 0; split <= wire.size(); ++split) {
    CountingRng rng;
    auto conn = raw_conn(false, rng);
    ASSERT_EQ(conn.state(), FakeTlsConnection::State::Obfuscation);
    std::vector<std::uint8_t> to_client, plain;
    const auto first = std::span<const std::uint8_t>(wire).first(split);
    const auto second = std::span<const std::uint8_t>(wire).subspan(split);
    const Status a = conn.feed(first, to_client, plain);
    EXPECT_EQ(a, split >= 64 ? Status::Ok : Status::NeedMoreData) << "split=" << split;
    const Status b = conn.feed(second, to_client, plain);
    if (!second.empty()) {
      EXPECT_EQ(b, Status::Ok) << "split=" << split;
    }
    EXPECT_TRUE(to_client.empty()) << "raw mode never writes a handshake reply";
    EXPECT_EQ(conn.state(), FakeTlsConnection::State::Ready);
    EXPECT_EQ(conn.proto_tag(), ProtoTag::Secure);
    EXPECT_EQ(conn.dc_id(), 2);
    EXPECT_EQ(plain, payload) << "split=" << split;
    EXPECT_EQ(conn.replay_key(), obfuscation_replay_key(obf.wire));
  }
}

TEST(RawObfuscation, SignedRouteSurvivesIdleTrimAndIsClearedOnFailure) {
  CountingRng rng;
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  cfg.random = rng.fn();
  cfg.raw_obfuscation = true;
  cfg.allow_intermediate = true;
  cfg.max_pending_plaintext = 64;
  FakeTlsConnection conn(cfg);
  Bytes output, plain;
  const auto init = make_client_obfuscation(kSecret, 0xeeeeeeee, -4);
  ASSERT_EQ(conn.feed(init.wire, output, plain), Status::Ok);
  conn.release_idle();
  EXPECT_EQ(conn.dc_id(), -4);
  EXPECT_EQ(conn.proto_tag(), ProtoTag::Intermediate);
  ASSERT_EQ(conn.feed(Bytes(65), output, plain), Status::ProtocolError);
  EXPECT_EQ(conn.dc_id(), 0);
  EXPECT_EQ(conn.proto_tag(), ProtoTag::Secure);
}

TEST(RawObfuscation, IntermediateTagOnlyWhenAllowed) {
  const auto obf = make_client_obfuscation(kSecret, 0xeeeeeeee, 4);
  {
    CountingRng rng;
    auto conn = raw_conn(true, rng);
    std::vector<std::uint8_t> to_client, plain;
    EXPECT_EQ(conn.feed(obf.wire, to_client, plain), Status::Ok);
    EXPECT_EQ(conn.proto_tag(), ProtoTag::Intermediate);
  }
  {
    CountingRng rng;
    auto conn = raw_conn(false, rng);
    std::vector<std::uint8_t> to_client, plain;
    EXPECT_EQ(conn.feed(obf.wire, to_client, plain), Status::ProtocolError);
    EXPECT_EQ(conn.state(), FakeTlsConnection::State::Failed);
  }
  // Abridged and a wrong secret are refused in every mode.
  for (const bool allow : {false, true}) {
    CountingRng rng;
    auto conn = raw_conn(allow, rng);
    std::vector<std::uint8_t> to_client, plain;
    EXPECT_EQ(conn.feed(make_client_obfuscation(kSecret, 0xefefefef, 2).wire, to_client, plain),
              Status::ProtocolError);
    A16 wrong = kSecret;
    wrong[0] ^= 1;
    CountingRng rng2;
    auto other = raw_conn(allow, rng2);
    EXPECT_EQ(other.feed(make_client_obfuscation(wrong, 0xdddddddd, 2).wire, to_client, plain),
              Status::ProtocolError);
  }
}

TEST(RawObfuscation, FakeTlsModeStillRefusesIntermediate) {
  // allow_intermediate is a raw-mode switch only.
  const auto obf = make_client_obfuscation(kSecret, 0xeeeeeeee, 2);
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  cfg.allow_intermediate = true;
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;
  const Bytes wire = cat({from_hex(kClientHelloHex), tls_wrap(0x14, from_hex("01")),
                          tls_wrap(0x17, obf.wire)});
  EXPECT_EQ(conn.feed(wire, to_client, plain), Status::ProtocolError);
}

TEST(RawObfuscation, SendWritesBareCiphertextAndClosesOpenRecord) {
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  for (const std::size_t size : {4u, 16384u, 16388u, 70000u}) {
    Bytes payload(size);
    for (std::size_t i = 0; i < payload.size(); ++i) {
      payload[i] = static_cast<std::uint8_t>(i * 7 + size);
    }
    CountingRng rng_a;
    auto conn_a = raw_conn(false, rng_a);
    CountingRng rng_b;
    auto conn_b = raw_conn(false, rng_b);
    std::vector<std::uint8_t> to_client, plain;
    ASSERT_EQ(conn_a.feed(obf.wire, to_client, plain), Status::Ok);
    ASSERT_EQ(conn_b.feed(obf.wire, to_client, plain), Status::Ok);

    // Two-step: frame, then send(). Fused: send_transport_message(). Both
    // are bare AES-CTR over the frame, with no TLS record headers.
    CountingRng frame_rng;
    frame_rng.total = 5;
    const auto frame_fn = frame_rng.fn();
    Bytes frame;
    encode_transport_message(ProtoTag::Secure, payload, frame, &frame_fn);
    Bytes out_a;
    std::size_t open_a = 0;
    ASSERT_EQ(conn_a.send(frame, out_a, &open_a), Status::Ok);
    EXPECT_EQ(open_a, FakeTlsConnection::kNoOpenRecord);
    CountingRng fused_rng;
    fused_rng.total = 5;
    Bytes out_b;
    std::size_t open_b = 0;
    ASSERT_EQ(conn_b.send_transport_message(ProtoTag::Secure, payload, out_b, fused_rng.fn(), &open_b),
              Status::Ok);
    EXPECT_EQ(open_b, FakeTlsConnection::kNoOpenRecord);
    EXPECT_EQ(out_a, out_b) << "size=" << size;
    ASSERT_EQ(out_a.size(), frame.size());
    crypto::AesCtr client_dec(obf.enc_key, obf.enc_iv);
    client_dec.apply(out_a);
    EXPECT_EQ(out_a, frame) << "size=" << size;
  }
}

TEST(RawObfuscation, PlaintextLimitAndNoSendBeforeReady) {
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.raw_obfuscation = true;
  cfg.max_pending_plaintext = 64;
  FakeTlsConnection conn(cfg);
  Bytes out;
  EXPECT_EQ(conn.send(Bytes(4, 1), out), Status::ProtocolError);
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  std::vector<std::uint8_t> to_client, plain;
  const Bytes wire = cat({obf.wire, Bytes(65, 0)});
  EXPECT_EQ(conn.feed(wire, to_client, plain), Status::ProtocolError);
}

TEST(Crypto, HmacSha256KeyThreeSegmentAndMovedFrom) {
  A16 key{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 11 + 3);
  crypto::HmacSha256Key keyed(key);
  const Bytes a = from_hex("0102030405060708090a0b");
  const Bytes b(32, 0x00);
  const Bytes c = from_hex("a1a2a3a4a5a6a7a8a9aaabacadaeaf");
  const Bytes joined = cat({a, b, c});
  EXPECT_EQ(keyed.mac(a, b, c), crypto::hmac_sha256(key, joined));
  EXPECT_EQ(keyed.mac({}, b, c), crypto::hmac_sha256(key, cat({b, c})));
  EXPECT_EQ(keyed.mac(a, {}, {}), crypto::hmac_sha256(key, a));
  crypto::HmacSha256Key moved(std::move(keyed));
  EXPECT_EQ(moved.mac(a, b, c), crypto::hmac_sha256(key, joined));
  EXPECT_THROW((void)keyed.mac(a), std::runtime_error);
}

TEST(FakeTls, ClientHelloWipeResetsCipherAndPq) {
  auto rec = make_client_hello(kSecret, static_cast<std::uint32_t>(kNow), 0x11ec, 1216);
  // Change first cipher suite from 1301 to 1303 and reseal.
  rec[78] = 0x13;
  rec[79] = 0x03;
  reseal_client_hello(rec, kSecret, static_cast<std::uint32_t>(kNow));
  ClientHelloInfo info;
  ASSERT_EQ(validate_client_hello(rec, kSecret, kNow, 120, info), HelloStatus::Ok);
  ASSERT_EQ(info.cipher, 0x1303);
  ASSERT_TRUE(info.offers_pq);
  info.wipe();
  EXPECT_EQ(info.cipher, 0x1301);
  EXPECT_FALSE(info.offers_pq);
  EXPECT_FALSE(info.offers_x25519);
  EXPECT_EQ(info.tls13_suites, 0u);
  EXPECT_EQ(info.secret, A16{});
}

TEST(FakeTls, ClientHelloRejectsTrailingBytesAndEmptyCompression) {
  // Trailing bytes after extensions block.
  Bytes trailing = from_hex(kClientHelloHex);
  trailing.push_back(0x00);
  const std::size_t rec_len = trailing.size() - 5;
  trailing[3] = static_cast<std::uint8_t>(rec_len >> 8);
  trailing[4] = static_cast<std::uint8_t>(rec_len);
  const std::size_t hs_len = rec_len - 4;
  trailing[6] = static_cast<std::uint8_t>(hs_len >> 16);
  trailing[7] = static_cast<std::uint8_t>(hs_len >> 8);
  trailing[8] = static_cast<std::uint8_t>(hs_len);
  reseal_client_hello(trailing, kSecret, static_cast<std::uint32_t>(kNow));
  ClientHelloInfo info;
  EXPECT_EQ(validate_client_hello(trailing, kSecret, kNow, 120, info), HelloStatus::Invalid);

  // Zero-length compression_methods (offset 82 in kClientHelloHex: 01 00 -> 00).
  Bytes zero_comp = from_hex(kClientHelloHex);
  ASSERT_EQ(zero_comp[82], 0x01);
  ASSERT_EQ(zero_comp[83], 0x00);
  zero_comp[82] = 0x00;
  zero_comp.erase(zero_comp.begin() + 83);
  const std::size_t r2 = zero_comp.size() - 5;
  zero_comp[3] = static_cast<std::uint8_t>(r2 >> 8);
  zero_comp[4] = static_cast<std::uint8_t>(r2);
  const std::size_t h2 = r2 - 4;
  zero_comp[6] = static_cast<std::uint8_t>(h2 >> 16);
  zero_comp[7] = static_cast<std::uint8_t>(h2 >> 8);
  zero_comp[8] = static_cast<std::uint8_t>(h2);
  reseal_client_hello(zero_comp, kSecret, static_cast<std::uint32_t>(kNow));
  EXPECT_EQ(validate_client_hello(zero_comp, kSecret, kNow, 120, info), HelloStatus::Invalid);
}

TEST(FakeTls, ClientHelloSniRejectsBadListLength) {
  Bytes hello = make_client_hello(kSecret, static_cast<std::uint32_t>(kNow), 0x001d, 32, 0x1301,
                                  "Example.COM");
  EXPECT_EQ(client_hello_sni(hello), std::optional<std::string>("example.com"));
  // Corrupt the 2-byte server_name_list length (sni is the last extension in make_client_hello).
  const std::size_t sni_name_len = std::string_view("Example.COM").size();
  const std::size_t list_len_pos = hello.size() - sni_name_len - 3 - 2;
  hello[list_len_pos + 1] = static_cast<std::uint8_t>(hello[list_len_pos + 1] - 1);
  EXPECT_FALSE(client_hello_sni(hello).has_value());
}

TEST(FakeTls, OversizeClientHelloRejectedOnFiveByteHeader) {
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  cfg.max_client_hello = 512;
  FakeTlsConnection conn(cfg);
  std::vector<std::uint8_t> to_client, plain;
  // Only 5 header bytes declaring 513 bytes (no body sent yet): must fail immediately.
  const Bytes header{0x16, 0x03, 0x01, 0x02, 0x01};
  EXPECT_EQ(conn.feed(header, to_client, plain), Status::ProtocolError);
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Failed);
}

TEST(FakeTls, ChangeCipherSpecValidationAndStateEnforcement) {
  const Bytes hello = from_hex(kClientHelloHex);
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  const auto make_conn = [] {
    FakeTlsConnection::Config cfg;
    cfg.secret = kSecret;
    cfg.random = [](std::span<std::uint8_t> out) { std::fill(out.begin(), out.end(), 0x42); };
    cfg.clock = [] { return kNow; };
    return FakeTlsConnection(cfg);
  };
  // Invalid CCS body value.
  {
    auto conn = make_conn();
    Bytes to_client, plain;
    ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
    EXPECT_EQ(conn.feed(tls_wrap(0x14, from_hex("02")), to_client, plain), Status::ProtocolError);
  }
  // Invalid CCS body length (2 bytes).
  {
    auto conn = make_conn();
    Bytes to_client, plain;
    ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
    EXPECT_EQ(conn.feed(tls_wrap(0x14, from_hex("0101")), to_client, plain), Status::ProtocolError);
  }
  // Duplicate CCS in Obfuscation.
  {
    auto conn = make_conn();
    Bytes to_client, plain;
    ASSERT_EQ(conn.feed(hello, to_client, plain), Status::Ok);
    const Bytes two_ccs = cat({tls_wrap(0x14, from_hex("01")), tls_wrap(0x14, from_hex("01"))});
    EXPECT_EQ(conn.feed(two_ccs, to_client, plain), Status::ProtocolError);
  }
  // CCS in Ready (separate feed).
  {
    auto conn = make_conn();
    Bytes to_client, plain;
    ASSERT_EQ(conn.feed(cat({hello, tls_wrap(0x17, obf.wire)}), to_client, plain), Status::Ok);
    ASSERT_EQ(conn.state(), FakeTlsConnection::State::Ready);
    EXPECT_EQ(conn.feed(tls_wrap(0x14, from_hex("01")), to_client, plain), Status::ProtocolError);
  }
  // CCS pipelined immediately after obfuscation in same feed.
  {
    auto conn = make_conn();
    Bytes to_client, plain;
    const Bytes wire = cat({hello, tls_wrap(0x17, obf.wire), tls_wrap(0x14, from_hex("01"))});
    EXPECT_EQ(conn.feed(wire, to_client, plain), Status::ProtocolError);
  }
}

TEST(FakeTls, AlertFlushesPipelinedObfuscationAndPayload) {
  const Bytes hello = from_hex(kClientHelloHex);
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  const Bytes payload = from_hex("0102030405060708cafebabe");
  Bytes encrypted = payload;
  {
    crypto::AesCtr c(obf.dec_key, obf.dec_iv);
    c.skip(64);
    c.apply(encrypted);
  }
  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  Bytes to_client, plain;
  const Bytes wire = cat({hello, tls_wrap(0x14, from_hex("01")),
                          tls_wrap(0x17, cat({obf.wire, encrypted})),
                          tls_wrap(0x15, from_hex("0100"))});
  EXPECT_EQ(conn.feed(wire, to_client, plain), Status::Closed);
  EXPECT_EQ(conn.state(), FakeTlsConnection::State::Closed);
  EXPECT_EQ(plain, payload);
  EXPECT_FALSE(to_client.empty());
}

TEST(Obfuscation, FirstBytesRuleOutHeadersNoClientSends) {
  const auto ascii = [](std::string_view text) { return Bytes(text.begin(), text.end()); };
  // Too short to tell, or a start a client may draw.
  EXPECT_TRUE(may_be_obfuscation_handshake({}));
  EXPECT_TRUE(may_be_obfuscation_handshake(ascii("GE")));
  EXPECT_TRUE(may_be_obfuscation_handshake(Bytes{0x12, 0x34, 0x56, 0x78, 0x01}));
  EXPECT_TRUE(may_be_obfuscation_handshake(make_client_obfuscation(kSecret, 0xdddddddd, 2).wire));
  // Starts every Telegram client draws again.
  EXPECT_FALSE(may_be_obfuscation_handshake(Bytes{0xef}));
  EXPECT_FALSE(may_be_obfuscation_handshake(ascii("GET / HTTP/1.0\r\n\r\n")));
  EXPECT_FALSE(may_be_obfuscation_handshake(ascii("HEAD")));
  EXPECT_FALSE(may_be_obfuscation_handshake(ascii("POST /")));
  EXPECT_FALSE(may_be_obfuscation_handshake(ascii("OPTIONS * HTTP/1.1")));
  EXPECT_FALSE(may_be_obfuscation_handshake(Bytes{0xdd, 0xdd, 0xdd, 0xdd, 7}));
  EXPECT_FALSE(may_be_obfuscation_handshake(Bytes{0xee, 0xee, 0xee, 0xee}));
  EXPECT_FALSE(may_be_obfuscation_handshake(Bytes{0x16, 0x03, 0x01, 0x02, 0x00}));
  EXPECT_FALSE(may_be_obfuscation_handshake(Bytes{0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0, 9}));
  // Other request methods and the HTTP/2 preface.
  for (const auto* start : {"PUT /a", "DELETE /a", "CONNECT a:443", "PATCH /", "TRACE /", "PRI * HTTP/2.0"}) {
    EXPECT_FALSE(may_be_obfuscation_handshake(ascii(start))) << start;
  }
  // Bytes 4..7 zero need all four of them.
  EXPECT_TRUE(may_be_obfuscation_handshake(Bytes{0x12, 0x34, 0x56, 0x78, 0, 0, 0}));
}

TEST(FakeTls, SecretsWipedOnReadyAndReservedOptiRejected) {
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  Bytes opti = obf.wire;
  opti[0] = 'O';
  opti[1] = 'P';
  opti[2] = 'T';
  opti[3] = 'I';
  ObfuscationParams p;
  EXPECT_EQ(parse_obfuscation_handshake(opti, kSecret, p), ObfuscationStatus::ReservedNonce);

  FakeTlsConnection::Config cfg;
  cfg.secret = kSecret;
  CountingRng rng;
  cfg.random = rng.fn();
  cfg.clock = [] { return kNow; };
  FakeTlsConnection conn(cfg);
  Bytes to_client, plain;
  ASSERT_EQ(conn.feed(from_hex(kClientHelloHex), to_client, plain), Status::Ok);
  EXPECT_EQ(conn.client_hello().secret, kSecret);
  ASSERT_EQ(conn.feed(tls_wrap(0x17, obf.wire), to_client, plain), Status::Ok);
  ASSERT_EQ(conn.state(), FakeTlsConnection::State::Ready);
  EXPECT_EQ(conn.client_hello().secret, A16{});
}

TEST(Transport, EncodeAliasedAndOversizeGuard) {
  Bytes out(64, 0x3c);
  out.shrink_to_fit();
  const Bytes expected_payload = out;
  encode_transport_message(ProtoTag::Intermediate, out, out);
  ASSERT_EQ(out.size(), 64u + 4u + 64u);
  EXPECT_EQ(rd32(out, 64), 64u);
  EXPECT_EQ(Bytes(out.begin() + 68, out.end()), expected_payload);

  const std::size_t oversize = 0x80000000u;
  void* mapping = mmap(nullptr, oversize, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  ASSERT_NE(mapping, MAP_FAILED);
  const auto unmap = [oversize](std::uint8_t* ptr) { (void)munmap(ptr, oversize); };
  const std::unique_ptr<std::uint8_t, decltype(unmap)> memory(
      static_cast<std::uint8_t*>(mapping), unmap);
  Bytes target;
  EXPECT_THROW(encode_transport_message(ProtoTag::Intermediate,
                                        std::span<const std::uint8_t>(memory.get(), oversize),
                                        target),
               std::length_error);
  EXPECT_TRUE(target.empty());
}

TEST(Crypto, X25519PublicKeyMatchesRfc7748AndOpenSsl) {
  const auto openssl_x25519 = [](std::span<const std::uint8_t, 32> priv) {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), priv.size()),
        &EVP_PKEY_free);
    EXPECT_NE(key, nullptr);
    A32 out{};
    std::size_t len = out.size();
    EXPECT_EQ(EVP_PKEY_get_raw_public_key(key.get(), out.data(), &len), 1);
    EXPECT_EQ(len, out.size());
    return out;
  };

  // RFC 7748 Section 6.1 test vectors.
  const A32 alice_priv =
      arr<32>(from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
  const A32 alice_pub =
      arr<32>(from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  EXPECT_EQ(crypto::x25519_public_key(alice_priv), alice_pub);
  EXPECT_EQ(crypto::x25519_public_key(alice_priv), openssl_x25519(alice_priv));

  const A32 bob_priv =
      arr<32>(from_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"));
  const A32 bob_pub =
      arr<32>(from_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"));
  EXPECT_EQ(crypto::x25519_public_key(bob_priv), bob_pub);
  EXPECT_EQ(crypto::x25519_public_key(bob_priv), openssl_x25519(bob_priv));

  // Edge keys: all-0x00, all-0xFF, alternating patterns, and single-bit keys.
  for (const std::uint8_t fill : {std::uint8_t{0x00}, std::uint8_t{0xff}, std::uint8_t{0x55},
                                  std::uint8_t{0xaa}, std::uint8_t{0x80}, std::uint8_t{0x01}}) {
    A32 priv{};
    priv.fill(fill);
    EXPECT_EQ(crypto::x25519_public_key(priv), openssl_x25519(priv))
        << "fill=" << static_cast<int>(fill);
  }
  for (std::size_t bit : {0u, 1u, 2u, 3u, 7u, 8u, 63u, 127u, 253u, 254u, 255u}) {
    A32 priv{};
    priv[bit / 8] = static_cast<std::uint8_t>(1u << (bit % 8));
    EXPECT_EQ(crypto::x25519_public_key(priv), openssl_x25519(priv)) << "bit=" << bit;
  }

  // 500 deterministic pseudo-random keys verified byte-for-byte against OpenSSL.
  std::mt19937_64 rng(0x25519c0deULL);
  for (int i = 0; i < 500; ++i) {
    A32 priv{};
    for (std::size_t j = 0; j < priv.size(); j += 8) {
      const std::uint64_t w = rng();
      for (std::size_t b = 0; b < 8; ++b) {
        priv[j + b] = static_cast<std::uint8_t>(w >> (8 * b));
      }
    }
    EXPECT_EQ(crypto::x25519_public_key(priv), openssl_x25519(priv)) << "iter=" << i;
  }
}

TEST(Crypto, AesCtrMatchesOpenSslAcrossChunksWraparoundAndLifecycle) {
  const auto openssl_aes_ctr = [](const A32& key, const A16& iv,
                                  std::span<const std::uint8_t> in) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        &EVP_CIPHER_CTX_free);
    EXPECT_NE(ctx, nullptr);
    EXPECT_EQ(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.data(), iv.data()), 1);
    Bytes out(in.size());
    int out_len = 0;
    if (!in.empty()) {
      EXPECT_EQ(EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, in.data(),
                                  static_cast<int>(in.size())),
                1);
      EXPECT_EQ(out_len, static_cast<int>(in.size()));
    }
    return out;
  };

  const A32 key =
      arr<32>(from_hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"));
  const A16 base_iv = arr<16>(from_hex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"));

  std::mt19937 rng(0xae5c7200u);
  Bytes plain(16384);
  for (auto& b : plain) b = static_cast<std::uint8_t>(rng());
  const Bytes expected_full = openssl_aes_ctr(key, base_iv, plain);

  // Fixed chunk sizes covering partial blocks, 1/4/8-block boundaries, and large buffers.
  for (const std::size_t chunk :
       {1u, 3u, 7u, 15u, 16u, 17u, 63u, 64u, 65u, 512u, 4096u, 16384u}) {
    Bytes in_place = plain;
    Bytes out_of_place(plain.size(), 0);
    crypto::AesCtr ctr_in(key, base_iv);
    crypto::AesCtr ctr_out(key, base_iv);
    for (std::size_t off = 0; off < plain.size(); off += chunk) {
      const std::size_t n = std::min(chunk, plain.size() - off);
      ctr_in.apply(std::span<std::uint8_t>(in_place).subspan(off, n));
      ctr_out.apply(std::span<const std::uint8_t>(plain).subspan(off, n),
                    std::span<std::uint8_t>(out_of_place).subspan(off, n));
    }
    EXPECT_EQ(in_place, expected_full) << "in-place chunk=" << chunk;
    EXPECT_EQ(out_of_place, expected_full) << "out-of-place chunk=" << chunk;
  }

  // Random sequence of unaligned chunk sizes + skip() in a single continuous stream.
  {
    Bytes actual = plain;
    crypto::AesCtr ctr(key, base_iv);
    std::size_t off = 0;
    bool use_oop = false;
    while (off < plain.size()) {
      const std::size_t n = std::min<std::size_t>(rng() % 259, plain.size() - off);
      if ((rng() % 7) == 0 && n > 0) {
        ctr.skip(n);
        std::copy_n(expected_full.begin() + static_cast<std::ptrdiff_t>(off), n,
                    actual.begin() + static_cast<std::ptrdiff_t>(off));
      } else if (use_oop) {
        Bytes tmp(n);
        ctr.apply(std::span<const std::uint8_t>(plain).subspan(off, n), tmp);
        std::copy(tmp.begin(), tmp.end(), actual.begin() + static_cast<std::ptrdiff_t>(off));
      } else {
        ctr.apply(std::span<std::uint8_t>(actual).subspan(off, n));
      }
      use_oop = !use_oop;
      off += n;
    }
    EXPECT_EQ(actual, expected_full);
  }

  // Counter wraparound at byte 15, 32-bit, 64-bit, and full 128-bit boundaries.
  const std::array<A16, 4> wrap_ivs{{
      arr<16>(from_hex("0102030405060708090a0b0c0d0e00ff")),
      arr<16>(from_hex("0102030405060708090a0b0cffffffff")),
      arr<16>(from_hex("0102030405060708ffffffffffffffff")),
      arr<16>(from_hex("ffffffffffffffffffffffffffffffff")),
  }};
  const Bytes wrap_plain(plain.begin(), plain.begin() + 1024);
  for (std::size_t idx = 0; idx < wrap_ivs.size(); ++idx) {
    const Bytes expected = openssl_aes_ctr(key, wrap_ivs[idx], wrap_plain);
    Bytes bulk = wrap_plain;
    crypto::AesCtr ctr_bulk(key, wrap_ivs[idx]);
    ctr_bulk.apply(bulk);
    EXPECT_EQ(bulk, expected) << "wrap bulk idx=" << idx;

    Bytes streamed = wrap_plain;
    crypto::AesCtr ctr_stream(key, wrap_ivs[idx]);
    for (std::size_t off = 0; off < streamed.size();) {
      const std::size_t n = std::min<std::size_t>((off % 23) + 1, streamed.size() - off);
      ctr_stream.apply(std::span<std::uint8_t>(streamed).subspan(off, n));
      off += n;
    }
    EXPECT_EQ(streamed, expected) << "wrap stream idx=" << idx;
  }

  // Move construction, move assignment, moved-from rejection, and wipe().
  {
    crypto::AesCtr a(key, base_iv);
    Bytes first(25, 0x11);
    a.apply(first);

    crypto::AesCtr b(std::move(a));
    Bytes dummy(16, 0x22);
    EXPECT_THROW(a.apply(dummy), std::runtime_error);
    EXPECT_THROW(a.apply(dummy, dummy), std::runtime_error);

    Bytes second(39, 0x11);
    b.apply(second);

    crypto::AesCtr c(key, base_iv);
    c = std::move(b);
    EXPECT_THROW(b.apply(dummy), std::runtime_error);

    Bytes third(64, 0x11);
    c.apply(third);

    Bytes combined = cat({first, second, third});
    EXPECT_EQ(combined, openssl_aes_ctr(key, base_iv, Bytes(128, 0x11)));

    c.wipe();
    EXPECT_THROW(c.apply(dummy), std::runtime_error);
    EXPECT_THROW(c.skip(4), std::runtime_error);
  }
}

TEST(Crypto, Crc32MatchesBitwiseReferenceAcrossLengthsAndAlignments) {
  const auto reference = [](std::span<const std::uint8_t> data) {
    std::uint32_t crc = 0xffffffffu;
    for (const auto byte : data) {
      crc ^= byte;
      for (int bit = 0; bit < 8; ++bit) {
        crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
      }
    }
    return crc ^ 0xffffffffu;
  };

  std::mt19937 rng(0x0c327c11u);
  Bytes storage(65536 + 32);
  for (auto& byte : storage) byte = static_cast<std::uint8_t>(rng());

  for (std::size_t align = 0; align < 16; ++align) {
    for (std::size_t len = 0; len <= 512; ++len) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(align, len);
      EXPECT_EQ(crypto::crc32(data), reference(data)) << "align=" << align << " len=" << len;
    }
    for (const std::size_t len : {1000u, 4096u, 16384u, 65536u}) {
      const auto data = std::span<const std::uint8_t>(storage).subspan(align, len);
      EXPECT_EQ(crypto::crc32(data), reference(data)) << "align=" << align << " len=" << len;
    }
  }
}

TEST(FakeTls, PreKeyedBuildServerHelloAndAcceptValidatedHello) {
  const Bytes hello = make_client_hello(kSecret, static_cast<std::uint32_t>(kNow), 0x001d, 32,
                                        0x1301, "Example.COM");
  ClientHelloInfo info_a;
  ASSERT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info_a), HelloStatus::Ok);
  const crypto::HmacSha256Key hmac_key(kSecret);

  CountingRng rng_unkeyed, rng_keyed;
  const Bytes sh_unkeyed = build_server_hello(info_a, rng_unkeyed.fn());
  const Bytes sh_keyed = build_server_hello(info_a, rng_keyed.fn(), {}, &hmac_key);
  EXPECT_EQ(sh_keyed, sh_unkeyed);

  // Compare accept_validated_hello against feed(hello).
  CountingRng rng_feed, rng_accept;
  FakeTlsConnection::Config cfg_feed;
  cfg_feed.secret = kSecret;
  cfg_feed.random = rng_feed.fn();
  cfg_feed.clock = [] { return kNow; };
  cfg_feed.expected_server_name = "example.com";
  FakeTlsConnection conn_feed(cfg_feed);
  Bytes to_client_feed, plain_feed;
  ASSERT_EQ(conn_feed.feed(hello, to_client_feed, plain_feed), Status::Ok);

  FakeTlsConnection::Config cfg_accept = cfg_feed;
  cfg_accept.random = rng_accept.fn();
  FakeTlsConnection conn_accept(cfg_accept);
  Bytes to_client_accept, plain_accept;
  ASSERT_EQ(conn_accept.accept_validated_hello(std::move(info_a), to_client_accept, &hmac_key),
            Status::Ok);
  EXPECT_EQ(conn_accept.state(), FakeTlsConnection::State::Obfuscation);
  EXPECT_EQ(to_client_accept, to_client_feed);

  // Calling accept_validated_hello outside ClientHello state fails.
  ClientHelloInfo info_dup;
  ASSERT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info_dup), HelloStatus::Ok);
  EXPECT_EQ(conn_accept.accept_validated_hello(std::move(info_dup), to_client_accept, &hmac_key),
            Status::ProtocolError);

  // SNI mismatch fails closed.
  ClientHelloInfo info_bad_sni;
  ASSERT_EQ(validate_client_hello(hello, kSecret, kNow, 120, info_bad_sni), HelloStatus::Ok);
  FakeTlsConnection::Config cfg_bad = cfg_accept;
  cfg_bad.expected_server_name = "other.example";
  FakeTlsConnection conn_bad(cfg_bad);
  Bytes to_client_bad;
  EXPECT_EQ(conn_bad.accept_validated_hello(std::move(info_bad_sni), to_client_bad, &hmac_key),
            Status::ProtocolError);
  EXPECT_EQ(conn_bad.state(), FakeTlsConnection::State::Failed);
  EXPECT_TRUE(to_client_bad.empty());

  // Connection accepted via accept_validated_hello completes obfuscation and relays data.
  const auto obf = make_client_obfuscation(kSecret, 0xdddddddd, 2);
  ASSERT_EQ(conn_accept.feed(tls_wrap(0x17, obf.wire), to_client_accept, plain_accept), Status::Ok);
  ASSERT_EQ(conn_accept.state(), FakeTlsConnection::State::Ready);

  Bytes s2c_wire;
  CountingRng pad_rng;
  const Bytes payload(4096, 0x5c);
  ASSERT_EQ(conn_accept.send_transport_message(ProtoTag::Secure, payload, s2c_wire, pad_rng.fn()),
            Status::Ok);
  // Decrypt and verify the sent transport frame.
  ASSERT_GE(s2c_wire.size(), 5u);
  EXPECT_EQ(s2c_wire[0], 0x17);
  Bytes body(s2c_wire.begin() + 5, s2c_wire.end());
  crypto::AesCtr client_dec(obf.enc_key, obf.enc_iv);
  client_dec.apply(body);
  ASSERT_GE(body.size(), 4u + payload.size());
  EXPECT_EQ(Bytes(body.begin() + 4, body.begin() + 4 + static_cast<std::ptrdiff_t>(payload.size())),
            payload);
}

TEST(MiddleEnd, PrecomputedPeerWireMatchesEndpointAndDecryptsUninitBuffer) {
  struct CaptureSink : MiddleEndSession::Sink {
    std::vector<Bytes> payloads;
    void on_proxy_payload(const MiddleEndSession::ConnId&,
                          std::span<const std::uint8_t> payload) override {
      payloads.emplace_back(payload.begin(), payload.end());
    }
  };

  const A32 me_secret = [] {
    A32 s{};
    for (std::size_t i = 0; i < s.size(); ++i) s[i] = static_cast<std::uint8_t>(i + 1);
    return s;
  }();
  const Endpoint server = Endpoint::v4({149, 154, 175, 50}, 8888);
  const Endpoint local = Endpoint::v4({203, 0, 113, 9}, 54321);
  const Endpoint advertised = Endpoint::v4({203, 0, 113, 9}, 443);

  auto make_ready = [&](CaptureSink*& sink_out, std::unique_ptr<crypto::AesCbc>& me_enc) {
    auto sink = std::make_unique<CaptureSink>();
    sink_out = sink.get();
    MiddleEndConfig cfg;
    cfg.secret.assign(me_secret.begin(), me_secret.end());
    cfg.server = server;
    cfg.local = local;
    cfg.advertised = advertised;
    cfg.process_id = 0x1234;
    cfg.process_time = static_cast<std::uint32_t>(kNow);
    cfg.random = [total = std::uint64_t{0}](std::span<std::uint8_t> out) mutable {
      for (std::size_t i = 0; i < out.size(); ++i) {
        out[i] = static_cast<std::uint8_t>(0x30 + total * 7 + i);
      }
      total += out.size();
    };
    cfg.clock = [] { return kNow; };
    MiddleEndSession session(std::move(cfg), std::move(sink));

    const Bytes nonce_req = session.start();
    A16 nonce_client{};
    std::copy_n(nonce_req.begin() + 24, 16, nonce_client.begin());
    A16 nonce_server{};
    nonce_server.fill(0xab);

    Bytes nonce_ans_payload = cat({le32(0x7acb87aa), Bytes(me_secret.begin(), me_secret.begin() + 4),
                                   le32(1), le32(static_cast<std::uint32_t>(kNow)),
                                   Bytes(nonce_server.begin(), nonce_server.end())});
    Bytes nonce_ans = cat({le32(static_cast<std::uint32_t>(nonce_ans_payload.size() + 12)),
                           le32(static_cast<std::uint32_t>(-2)), nonce_ans_payload});
    nonce_ans = cat({nonce_ans, le32(crypto::crc32(nonce_ans))});

    Bytes to_me;
    EXPECT_EQ(session.feed(nonce_ans, to_me), Status::Ok);

    MiddleProxyKdfInput kdf;
    kdf.nonce_server = nonce_server;
    kdf.nonce_client = nonce_client;
    kdf.client_timestamp = static_cast<std::uint32_t>(kNow);
    kdf.server = server;
    kdf.local = local;
    kdf.secret = me_secret;
    const auto keys = derive_middle_proxy_keys(kdf);
    me_enc = std::make_unique<crypto::AesCbc>(keys.read_key, keys.read_iv);

    // Decrypt the client's RPC_HANDSHAKE to echo sender_pid back as peer_pid.
    crypto::AesCbc me_dec(keys.write_key, keys.write_iv);
    Bytes hs_req = to_me;
    me_dec.decrypt(hs_req);
    Bytes sender_pid(hs_req.begin() + 16, hs_req.begin() + 28);
    Bytes server_pid(12, 0x55);

    Bytes hs_ans_payload = cat({le32(0x7682eef5), le32(0), server_pid, sender_pid});
    Bytes hs_ans = cat({le32(static_cast<std::uint32_t>(hs_ans_payload.size() + 12)),
                        le32(static_cast<std::uint32_t>(-1)), hs_ans_payload});
    hs_ans = cat({hs_ans, le32(crypto::crc32(hs_ans))});
    while (hs_ans.size() % 16 != 0) hs_ans = cat({hs_ans, le32(4)});
    me_enc->encrypt(hs_ans);

    to_me.clear();
    EXPECT_EQ(session.feed(hs_ans, to_me), Status::Ok);
    EXPECT_TRUE(session.ready());
    return session;
  };

  CaptureSink* sink_a = nullptr;
  CaptureSink* sink_b = nullptr;
  std::unique_ptr<crypto::AesCbc> me_enc_a, me_enc_b;
  auto session_a = make_ready(sink_a, me_enc_a);
  auto session_b = make_ready(sink_b, me_enc_b);

  const MiddleEndSession::ConnId cid{1, 2, 3, 4, 5, 6, 7, 8};
  const Endpoint peer_v4 = Endpoint::v4({198, 51, 100, 7}, 40000);
  const Endpoint peer_v6 = Endpoint::v6(arr<16>(from_hex("20010db8000000000000000000000001")), 44321);
  const AdTag tag{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}};
  const Bytes msg(128, 0x7e);

  Bytes out_a, out_b;
  ASSERT_EQ(session_a.encode_client_message(cid, msg, peer_v4, ProtoTag::Secure, true, out_a),
            Status::Ok);
  ASSERT_EQ(session_b.encode_client_message(cid, msg, peer_v4.wire20(), ProtoTag::Secure, true,
                                            out_b),
            Status::Ok);
  EXPECT_EQ(out_a, out_b);

  ASSERT_EQ(session_a.encode_client_message(cid, msg, peer_v6, ProtoTag::Intermediate, false, out_a,
                                            &tag),
            Status::Ok);
  ASSERT_EQ(session_b.encode_client_message(cid, msg, peer_v6.wire20(), ProtoTag::Intermediate,
                                            false, out_b, &tag),
            Status::Ok);
  EXPECT_EQ(out_a, out_b);

  // Exercise the default-initializing plaintext decrypt buffer with a 32 KiB RPC_PROXY_ANS.
  Bytes large_payload(32768);
  for (std::size_t i = 0; i < large_payload.size(); ++i) {
    large_payload[i] = static_cast<std::uint8_t>((i * 31 + 7) & 0xffu);
  }
  Bytes ans_payload = cat({le32(0x4403da0d), le32(0), Bytes(cid.begin(), cid.end()), large_payload});
  Bytes ans_frame = cat({le32(static_cast<std::uint32_t>(ans_payload.size() + 12)), le32(0),
                         ans_payload});
  ans_frame = cat({ans_frame, le32(crypto::crc32(ans_frame))});
  while (ans_frame.size() % 16 != 0) ans_frame = cat({ans_frame, le32(4)});
  me_enc_a->encrypt(ans_frame);

  Bytes to_me;
  ASSERT_EQ(session_a.feed(ans_frame, to_me), Status::Ok);
  ASSERT_EQ(sink_a->payloads.size(), 1u);
  EXPECT_EQ(sink_a->payloads[0], large_payload);
}

TEST(Crypto, Crc32cMatchesPortableAcrossSizesAndAlignments) {
  std::vector<std::uint8_t> buf(131072 + 16);
  for (std::size_t i = 0; i < buf.size(); ++i) {
    buf[i] = static_cast<std::uint8_t>((i * 131 + 17) ^ (i >> 5));
  }
  const std::array<std::size_t, 16> sizes{
      0, 1, 3, 7, 8, 15, 16, 63, 64, 127, 128, 129, 255, 1024, 16385, 131072};
  for (const std::size_t off : {0u, 1u, 3u, 7u, 15u}) {
    for (const std::size_t sz : sizes) {
      const std::span<const std::uint8_t> slice(buf.data() + off, sz);
      EXPECT_EQ(crypto::crc32c(slice), crypto::crc32c_portable(slice))
          << "off=" << off << " sz=" << sz;
    }
  }
}

TEST(Crypto, AesCtrMatchesEvpAcrossWrapAndReleaseIdle) {
  std::array<std::uint8_t, 32> key{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 7 + 3);
  // Low 64-bit counter within 3 blocks of 64-bit wrap (hi increments cleanly).
  const std::array<std::uint8_t, 16> iv{
      0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd};

  std::vector<std::uint8_t> plain(4096 + 17);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 29 + 5) & 0xffu);
  }

  std::vector<std::uint8_t> expected(plain.size());
  {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    ASSERT_NE(ctx, nullptr);
    int out_len = 0;
    ASSERT_EQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, key.data(), iv.data()), 1);
    ASSERT_EQ(EVP_EncryptUpdate(ctx, expected.data(), &out_len, plain.data(),
                                static_cast<int>(plain.size())),
              1);
    ASSERT_EQ(out_len, static_cast<int>(plain.size()));
    EVP_CIPHER_CTX_free(ctx);
  }

  // Single-shot > 256 B across 64-bit counter wrap.
  std::vector<std::uint8_t> actual = plain;
  crypto::AesCtr ctr(key, iv);
  ctr.apply(actual);
  EXPECT_EQ(actual, expected);

  // Split across short (<= 256 B), release_idle(), large (> 256 B), skip(), and tail.
  crypto::AesCtr ctr2(key, iv);
  std::vector<std::uint8_t> piece = plain;
  ctr2.apply(std::span(piece).subspan(0, 19));
  ctr2.release_idle();
  ctr2.apply(std::span(piece).subspan(19, 1300));
  ctr2.release_idle();
  ctr2.apply(std::span(piece).subspan(1319));
  EXPECT_EQ(piece, expected);

  // Verify release_idle() + skip() matches uninterrupted offset.
  crypto::AesCtr ctr3(key, iv);
  ctr3.apply(std::span(plain).subspan(0, 5));  // populate partial keystream
  ctr3.release_idle();
  ctr3.skip(1000);
  std::vector<std::uint8_t> tail(plain.begin() + 1005, plain.end());
  ctr3.apply(tail);
  EXPECT_EQ(tail, std::vector<std::uint8_t>(expected.begin() + 1005, expected.end()));
}

TEST(Crypto, AesCbcDecryptMatchesEvpInPlaceDisjointOverlapAndChaining) {
  std::array<std::uint8_t, 32> key{};
  std::array<std::uint8_t, 16> iv{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 11 + 1);
  for (std::size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<std::uint8_t>(i * 13 + 9);

  std::vector<std::uint8_t> plain(16384);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 37 + 19) & 0xffu);
  }
  std::vector<std::uint8_t> cipher = plain;
  crypto::AesCbc enc(key, iv);
  enc.encrypt(cipher);

  // In-place multi-call IV chaining covering small, odd-block, and large chunks.
  {
    crypto::AesCbc dec(key, iv);
    std::vector<std::uint8_t> out = cipher;
    std::size_t off = 0;
    for (const std::size_t chunk : {16u, 48u, 128u, 192u, 256u, 384u, 4096u}) {
      dec.decrypt(std::span(out).subspan(off, chunk));
      off += chunk;
    }
    dec.decrypt(std::span(out).subspan(off));
    EXPECT_EQ(out, plain);
  }

  // Disjoint buffers.
  {
    crypto::AesCbc dec(key, iv);
    std::vector<std::uint8_t> out(cipher.size());
    dec.decrypt(cipher, out);
    EXPECT_EQ(out, plain);
  }

  // Partial overlapping buffers (shift left and shift right).
  {
    crypto::AesCbc dec(key, iv);
    std::vector<std::uint8_t> buf(cipher.size() + 32);
    std::copy(cipher.begin(), cipher.end(), buf.begin() + 32);
    dec.decrypt(std::span(buf).subspan(32, cipher.size()),
                std::span(buf).subspan(0, cipher.size()));
    EXPECT_EQ(std::vector<std::uint8_t>(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(cipher.size())),
              plain);
  }
  {
    crypto::AesCbc dec(key, iv);
    std::vector<std::uint8_t> buf(cipher.size() + 32);
    std::copy(cipher.begin(), cipher.end(), buf.begin());
    dec.decrypt(std::span(buf).subspan(0, cipher.size()),
                std::span(buf).subspan(32, cipher.size()));
    EXPECT_EQ(std::vector<std::uint8_t>(buf.begin() + 32, buf.end()), plain);
  }
}

TEST(Crypto, X25519BatchMatchesSingleForVariedSizes) {
  // RFC 7748 §6.1 scalar -> public key vector.
  const auto rfc_priv = arr<32>(
      from_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"));
  const auto rfc_pub = arr<32>(
      from_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));
  EXPECT_EQ(crypto::x25519_public_key(rfc_priv), rfc_pub);

  // Edge keys: RFC vector, all-0x00, all-0xFF, digits hitting ±8 and 0 across positions.
  std::vector<std::array<std::uint8_t, 32>> edge_priv;
  edge_priv.push_back(rfc_priv);
  std::array<std::uint8_t, 32> z{};
  edge_priv.push_back(z);
  std::array<std::uint8_t, 32> ff{};
  ff.fill(0xffu);
  edge_priv.push_back(ff);
  std::array<std::uint8_t, 32> alt88{};
  alt88.fill(0x88u);
  edge_priv.push_back(alt88);
  std::array<std::uint8_t, 32> alt08{};
  alt08.fill(0x08u);
  edge_priv.push_back(alt08);
  std::array<std::uint8_t, 32> alt7f{};
  alt7f.fill(0x7fu);
  edge_priv.push_back(alt7f);
  std::array<std::uint8_t, 32> alt80{};
  alt80.fill(0x80u);
  edge_priv.push_back(alt80);
  std::array<std::uint8_t, 32> high_only{};
  high_only[31] = 0x40u;
  edge_priv.push_back(high_only);
  std::vector<std::array<std::uint8_t, 32>> edge_pub(edge_priv.size());
  crypto::x25519_public_key_batch(edge_priv, edge_pub);
  EXPECT_EQ(edge_pub[0], rfc_pub);
  for (std::size_t i = 0; i < edge_priv.size(); ++i) {
    EXPECT_EQ(edge_pub[i], crypto::x25519_public_key(edge_priv[i])) << "edge i=" << i;
  }

  for (const std::size_t count : {0u, 1u, 2u, 3u, 4u, 5u, 7u, 8u, 31u, 32u, 33u, 64u, 65u}) {
    std::vector<std::array<std::uint8_t, 32>> priv(count);
    std::vector<std::array<std::uint8_t, 32>> pub_batch(count);
    for (std::size_t i = 0; i < count; ++i) {
      for (std::size_t j = 0; j < 32; ++j) {
        priv[i][j] = static_cast<std::uint8_t>((i * 43 + j * 17 + 9) & 0xffu);
      }
    }
    crypto::x25519_public_key_batch(priv, pub_batch);
    for (std::size_t i = 0; i < count; ++i) {
      EXPECT_EQ(pub_batch[i], crypto::x25519_public_key(priv[i]))
          << "count=" << count << " i=" << i;
    }
  }

  // 10,000 pseudorandom keys cross-checked against the scalar path.
  constexpr std::size_t kMany = 10000;
  std::mt19937_64 rng(0x25519a4cULL);
  std::vector<std::array<std::uint8_t, 32>> many_priv(kMany);
  std::vector<std::array<std::uint8_t, 32>> many_pub(kMany);
  for (std::size_t i = 0; i < kMany; ++i) {
    for (std::size_t w = 0; w < 4; ++w) {
      const std::uint64_t val = rng();
      std::memcpy(many_priv[i].data() + w * 8, &val, 8);
    }
  }
  crypto::x25519_public_key_batch(many_priv, many_pub);
  for (std::size_t i = 0; i < kMany; ++i) {
    ASSERT_EQ(many_pub[i], crypto::x25519_public_key(many_priv[i])) << "many i=" << i;
  }
}

TEST(Crypto, AesCbcDecryptWideVaesSizesMatchOpenSsl) {
  std::array<std::uint8_t, 32> key{};
  std::array<std::uint8_t, 16> iv{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 23 + 3);
  for (std::size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<std::uint8_t>(i * 29 + 7);

  constexpr std::size_t kMaxSize = 4096;
  Bytes plain(kMaxSize);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 73 + 41) & 0xffu);
  }
  Bytes cipher(kMaxSize);
  {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        &EVP_CIPHER_CTX_free);
    ASSERT_NE(ctx, nullptr);
    ASSERT_EQ(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_cbc(), nullptr, key.data(), iv.data()), 1);
    ASSERT_EQ(EVP_CIPHER_CTX_set_padding(ctx.get(), 0), 1);
    int out_len = 0;
    ASSERT_EQ(EVP_EncryptUpdate(ctx.get(), cipher.data(), &out_len, plain.data(),
                                static_cast<int>(plain.size())),
              1);
    ASSERT_EQ(out_len, static_cast<int>(plain.size()));
  }

  for (std::size_t sz = 0; sz <= kMaxSize; sz += 16) {
    const auto c_slice = std::span<const std::uint8_t>(cipher).first(sz);
    const auto p_slice = std::span<const std::uint8_t>(plain).first(sz);
    Bytes in_place(c_slice.begin(), c_slice.end());
    Bytes out_of_place(sz, 0xaa);
    crypto::AesCbc dec_in(key, iv);
    crypto::AesCbc dec_out(key, iv);
    dec_in.decrypt(in_place);
    dec_out.decrypt(c_slice, out_of_place);
    ASSERT_EQ(in_place.size(), p_slice.size()) << "sz=" << sz;
    ASSERT_TRUE(std::equal(in_place.begin(), in_place.end(), p_slice.begin())) << "in sz=" << sz;
    ASSERT_TRUE(std::equal(out_of_place.begin(), out_of_place.end(), p_slice.begin()))
        << "out sz=" << sz;
  }
}

TEST(Crypto, Crc32cHybridVpclmulMatchesPortableAcrossThresholdsAndAlignments) {
  std::mt19937 rng(0x48594232u);
  Bytes storage(131072 + 16);
  for (auto& byte : storage) byte = static_cast<std::uint8_t>(rng());
  const std::array<std::size_t, 31> sizes{
      0,    1,    7,     15,    16,    63,    64,    127,   128,   129,
      255,  256,  511,   1007,  1008,  1023,  1024,  1025,  1151,  1184,
      2048, 4096, 16384, 16401, 32768, 65535, 65536, 65537, 65663, 65664, 131072};
  for (std::size_t off = 0; off < 16; ++off) {
    for (const std::size_t sz : sizes) {
      const auto slice = std::span<const std::uint8_t>(storage).subspan(off, sz);
      const std::uint32_t expected = crypto::crc32c_portable(slice);
      ASSERT_EQ(crypto::crc32c(slice), expected) << "off=" << off << " sz=" << sz;
      const std::size_t split = sz / 3;
      const std::uint32_t inc =
          crypto::crc32c_update(crypto::crc32c_update(0, slice.first(split)), slice.subspan(split));
      ASSERT_EQ(inc, expected) << "inc off=" << off << " sz=" << sz;
    }
  }
}

TEST(Crypto, AesCbcEncryptMatchesEvpInPlaceDisjointOverlapAndChaining) {
  std::array<std::uint8_t, 32> key{};
  std::array<std::uint8_t, 16> iv{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 19 + 5);
  for (std::size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<std::uint8_t>(i * 7 + 13);

  std::vector<std::uint8_t> plain(16384);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 41 + 23) & 0xffu);
  }

  std::vector<std::uint8_t> expected(plain.size());
  {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    ASSERT_NE(ctx, nullptr);
    ASSERT_EQ(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv.data()), 1);
    ASSERT_EQ(EVP_CIPHER_CTX_set_padding(ctx, 0), 1);
    int out_len = 0;
    ASSERT_EQ(EVP_EncryptUpdate(ctx, expected.data(), &out_len, plain.data(),
                                static_cast<int>(plain.size())),
              1);
    ASSERT_EQ(out_len, static_cast<int>(plain.size()));
    EVP_CIPHER_CTX_free(ctx);
  }

  // In-place multi-call IV chaining.
  {
    crypto::AesCbc enc(key, iv);
    std::vector<std::uint8_t> out = plain;
    std::size_t off = 0;
    for (const std::size_t chunk : {16u, 32u, 48u, 128u, 192u, 256u, 1024u, 4096u}) {
      enc.encrypt(std::span(out).subspan(off, chunk));
      off += chunk;
    }
    enc.encrypt(std::span(out).subspan(off));
    EXPECT_EQ(out, expected);
  }

  // Disjoint out-of-place encrypt.
  {
    crypto::AesCbc enc(key, iv);
    std::vector<std::uint8_t> out(plain.size());
    enc.encrypt(plain, out);
    EXPECT_EQ(out, expected);
    EXPECT_THROW(enc.encrypt(plain, std::span(out).first(16)), std::invalid_argument);
  }

  // Partial overlap (shift left and shift right).
  {
    crypto::AesCbc enc(key, iv);
    std::vector<std::uint8_t> buf(plain.size() + 32);
    std::copy(plain.begin(), plain.end(), buf.begin() + 32);
    enc.encrypt(std::span(buf).subspan(32, plain.size()), std::span(buf).subspan(0, plain.size()));
    EXPECT_EQ(std::vector<std::uint8_t>(buf.begin(),
                                        buf.begin() + static_cast<std::ptrdiff_t>(plain.size())),
              expected);
  }
  {
    crypto::AesCbc enc(key, iv);
    std::vector<std::uint8_t> buf(plain.size() + 32);
    std::copy(plain.begin(), plain.end(), buf.begin());
    enc.encrypt(std::span(buf).subspan(0, plain.size()), std::span(buf).subspan(32, plain.size()));
    EXPECT_EQ(std::vector<std::uint8_t>(buf.begin() + 32, buf.end()), expected);
  }

  // Move-from and wipe() reject subsequent operations.
  {
    crypto::AesCbc a(key, iv);
    crypto::AesCbc b(std::move(a));
    std::vector<std::uint8_t> blk(16, 0x11);
    EXPECT_THROW(a.encrypt(blk), std::runtime_error);
    b.encrypt(blk);
    b.wipe();
    EXPECT_THROW(b.encrypt(blk), std::runtime_error);
    EXPECT_THROW(b.decrypt(blk), std::runtime_error);
  }
}

TEST(Crypto, Sha256AndHmacMidstateMatchOpenSslAcrossBoundaries) {
  const auto openssl_sha256 = [](std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, 32> out{};
    unsigned int len = 0;
    EXPECT_EQ(EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_sha256(), nullptr), 1);
    EXPECT_EQ(len, out.size());
    return out;
  };
  const auto openssl_hmac = [](std::span<const std::uint8_t> key,
                               std::span<const std::uint8_t> data) {
    std::array<std::uint8_t, 32> hashed_key{};
    if (key.size() > 64) {
      unsigned int klen = 0;
      EXPECT_EQ(EVP_Digest(key.data(), key.size(), hashed_key.data(), &klen, EVP_sha256(), nullptr),
                1);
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
    std::vector<std::uint8_t> inner_in;
    inner_in.insert(inner_in.end(), ipad.begin(), ipad.end());
    inner_in.insert(inner_in.end(), data.begin(), data.end());
    std::array<std::uint8_t, 32> inner{};
    unsigned int len = 0;
    EXPECT_EQ(EVP_Digest(inner_in.data(), inner_in.size(), inner.data(), &len, EVP_sha256(),
                         nullptr),
              1);
    std::array<std::uint8_t, 96> outer_in{};
    std::copy(opad.begin(), opad.end(), outer_in.begin());
    std::copy(inner.begin(), inner.end(), outer_in.begin() + 64);
    std::array<std::uint8_t, 32> out{};
    EXPECT_EQ(EVP_Digest(outer_in.data(), outer_in.size(), out.data(), &len, EVP_sha256(), nullptr),
              1);
    return out;
  };

  A16 key16{};
  for (std::size_t i = 0; i < key16.size(); ++i) key16[i] = static_cast<std::uint8_t>(i * 13 + 7);
  const crypto::HmacSha256Key keyed(key16);

  Bytes buf(4096);
  for (std::size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<std::uint8_t>((i * 29 + 3) & 0xffu);

  for (std::size_t sz = 0; sz <= 200; ++sz) {
    const auto slice = std::span<const std::uint8_t>(buf).first(sz);
    EXPECT_EQ(crypto::sha256(slice), openssl_sha256(slice)) << "sha256 sz=" << sz;
    EXPECT_EQ(crypto::hmac_sha256(key16, slice), openssl_hmac(key16, slice)) << "hmac sz=" << sz;
    EXPECT_EQ(keyed.mac(slice), openssl_hmac(key16, slice)) << "keyed sz=" << sz;
  }
  for (const std::size_t sz : {55u, 56u, 63u, 64u, 65u, 119u, 120u, 128u, 1024u, 4096u}) {
    const auto slice = std::span<const std::uint8_t>(buf).first(sz);
    EXPECT_EQ(crypto::sha256(slice), openssl_sha256(slice)) << "sha256 sz=" << sz;
    EXPECT_EQ(keyed.mac(slice), openssl_hmac(key16, slice)) << "keyed sz=" << sz;
    // Split mac(a, b, c) across block boundaries.
    const std::size_t s1 = sz / 3;
    const std::size_t s2 = sz / 2;
    EXPECT_EQ(keyed.mac(slice.first(s1), slice.subspan(s1, s2 - s1), slice.subspan(s2)),
              openssl_hmac(key16, slice))
        << "split sz=" << sz;
  }

  // Key > 64 bytes.
  const Bytes long_key(131, 0xaa);
  const auto sample = std::span<const std::uint8_t>(buf).first(128);
  EXPECT_EQ(crypto::hmac_sha256(long_key, sample), openssl_hmac(long_key, sample));
  EXPECT_EQ(crypto::hmac_sha256(long_key, sample.first(55), sample.subspan(55)),
            openssl_hmac(long_key, sample));
}

TEST(Crypto, Crc32VpclmulAndIncrementalUpdateMatchReference) {
  const auto reference = [](std::span<const std::uint8_t> data) {
    std::uint32_t crc = 0xffffffffu;
    for (const auto byte : data) {
      crc ^= byte;
      for (int bit = 0; bit < 8; ++bit) {
        crc = (crc >> 1) ^ ((crc & 1u) ? 0xedb88320u : 0u);
      }
    }
    return crc ^ 0xffffffffu;
  };
  const auto reference_c = [](std::span<const std::uint8_t> data) {
    std::uint32_t crc = 0xffffffffu;
    for (const auto byte : data) {
      crc ^= byte;
      for (int bit = 0; bit < 8; ++bit) {
        crc = (crc >> 1) ^ ((crc & 1u) ? 0x82f63b78u : 0u);
      }
    }
    return crc ^ 0xffffffffu;
  };

  Bytes storage(131072 + 16);
  for (std::size_t i = 0; i < storage.size(); ++i) {
    storage[i] = static_cast<std::uint8_t>((i * 131 + 17) ^ (i >> 5));
  }
  const std::array<std::size_t, 16> sizes{
      0, 1, 7, 16, 63, 64, 127, 128, 129, 255, 256, 257, 384, 1024, 16401, 131072};
  for (const std::size_t off : {0u, 1u, 3u, 7u, 15u}) {
    for (const std::size_t sz : sizes) {
      const auto slice = std::span<const std::uint8_t>(storage).subspan(off, sz);
      EXPECT_EQ(crypto::crc32(slice), reference(slice)) << "crc32 off=" << off << " sz=" << sz;
      const std::size_t split = sz / 3;
      const std::uint32_t inc =
          crypto::crc32_update(crypto::crc32_update(0, slice.first(split)), slice.subspan(split));
      EXPECT_EQ(inc, reference(slice)) << "crc32_update off=" << off << " sz=" << sz;
      const std::uint32_t inc_c =
          crypto::crc32c_update(crypto::crc32c_update(0, slice.first(split)), slice.subspan(split));
      EXPECT_EQ(inc_c, reference_c(slice)) << "crc32c_update off=" << off << " sz=" << sz;
    }
  }
}

TEST(Crypto, AesCtrVaesMatchesEvpAcrossTlsRecordsAndRepeatedSmallCalls) {
  const auto openssl_aes_ctr = [](const A32& key, const A16& iv,
                                  std::span<const std::uint8_t> in) {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(),
                                                                        &EVP_CIPHER_CTX_free);
    EXPECT_NE(ctx, nullptr);
    EXPECT_EQ(EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key.data(), iv.data()), 1);
    Bytes out(in.size());
    int out_len = 0;
    if (!in.empty()) {
      EXPECT_EQ(EVP_EncryptUpdate(ctx.get(), out.data(), &out_len, in.data(),
                                  static_cast<int>(in.size())),
                1);
      EXPECT_EQ(out_len, static_cast<int>(in.size()));
    }
    return out;
  };

  A32 key{};
  A16 iv{};
  for (std::size_t i = 0; i < key.size(); ++i) key[i] = static_cast<std::uint8_t>(i * 3 + 17);
  for (std::size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<std::uint8_t>(i * 5 + 1);

  Bytes plain(65536);
  for (std::size_t i = 0; i < plain.size(); ++i) {
    plain[i] = static_cast<std::uint8_t>((i * 53 + 11) & 0xffu);
  }

  for (const std::size_t sz : {0u, 1u, 15u, 16u, 64u, 127u, 128u, 129u, 255u, 256u, 257u, 383u,
                               384u, 511u, 1024u, 16384u, 16401u, 32802u, 65536u}) {
    const auto slice = std::span<const std::uint8_t>(plain).first(sz);
    const Bytes expected = openssl_aes_ctr(key, iv, slice);
    Bytes in_place(slice.begin(), slice.end());
    Bytes out_of_place(sz);
    crypto::AesCtr ctr_in(key, iv);
    crypto::AesCtr ctr_out(key, iv);
    ctr_in.apply(in_place);
    ctr_out.apply(slice, out_of_place);
    EXPECT_EQ(in_place, expected) << "sz=" << sz;
    EXPECT_EQ(out_of_place, expected) << "sz=" << sz;
  }

  // Repeated <= 256 B calls reusing pooled/cached round keys.
  {
    const Bytes expected = openssl_aes_ctr(key, iv, std::span<const std::uint8_t>(plain).first(6400));
    Bytes actual(plain.begin(), plain.begin() + 6400);
    crypto::AesCtr ctr(key, iv);
    for (std::size_t off = 0; off < actual.size(); off += 64) {
      ctr.apply(std::span<std::uint8_t>(actual).subspan(off, 64));
    }
    EXPECT_EQ(actual, expected);
  }
  // Repeated 16401 B TLS records hitting VAES 8-way + 4-way + VEX tail.
  {
    const Bytes expected = openssl_aes_ctr(key, iv, std::span<const std::uint8_t>(plain).first(49203));
    Bytes actual(plain.begin(), plain.begin() + 49203);
    crypto::AesCtr ctr(key, iv);
    for (std::size_t off = 0; off < actual.size(); off += 16401) {
      ctr.apply(std::span<std::uint8_t>(actual).subspan(off, 16401));
    }
    EXPECT_EQ(actual, expected);
  }
}

}  // namespace mtdd::protocol
