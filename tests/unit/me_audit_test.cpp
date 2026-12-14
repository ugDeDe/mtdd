// Regression tests for five ME/relay audit findings:
//   1. close_client() must not advance ME write_seq/CBC when the close frame
//      cannot be staged.
//   2. An ME FIN/EPOLLRDHUP must drain the readable tail before failing, even
//      when the tail exceeds one kReadBatch read event.
//   3. Partially staged client wire must not retain an unbounded consumed
//      prefix.
//   4. A positive sub-millisecond deadline must not become epoll_wait(..., 0).
//   5. ME reassembly growth must be admitted against the global buffer budget.
//
// The runtime reactor model lives in src/runtime/internal.hpp and names the
// private nested type Runtime::Impl. Exposing it through a test-only friend in
// the public header would change the production API for tests alone, so the
// access adjustment is confined to this translation unit.

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "mtdd/config.hpp"
#include "mtdd/control.hpp"
#include "mtdd/io.hpp"
#include "mtdd/metadata.hpp"
#include "mtdd/protocol.hpp"
#include "mtdd/runtime_support.hpp"
#include "../support/fake_tls_fixture.hpp"

#define private public
#include "mtdd/runtime.hpp"
#undef private
#include "../../src/runtime/internal.hpp"

namespace {

using namespace mtdd::protocol;

using Bytes = std::vector<std::uint8_t>;
using A16 = std::array<std::uint8_t, 16>;
using A32 = std::array<std::uint8_t, 32>;

Bytes from_hex(std::string_view hex) {
    Bytes out;
    out.reserve(hex.size() / 2);
    const auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (std::size_t i = 0; i + 1 < hex.size(); i += 2) {
        const int hi = nib(hex[i]);
        const int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) throw std::invalid_argument("bad hex");
        out.push_back(static_cast<std::uint8_t>((hi << 4) | lo));
    }
    return out;
}

template <std::size_t N>
std::array<std::uint8_t, N> arr(const Bytes& b) {
    std::array<std::uint8_t, N> out{};
    std::copy_n(b.begin(), std::min(b.size(), N), out.begin());
    return out;
}

Bytes cat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
}

Bytes le32(std::uint32_t v) {
    return {static_cast<std::uint8_t>(v), static_cast<std::uint8_t>(v >> 8),
            static_cast<std::uint8_t>(v >> 16), static_cast<std::uint8_t>(v >> 24)};
}

const A32 kMeSecret = [] {
    A32 s{};
    for (int i = 0; i < 32; ++i) s[i] = static_cast<std::uint8_t>(i);
    return s;
}();
const Endpoint kMeServer = Endpoint::v4({149, 154, 175, 50}, 8888);
const Endpoint kMeLocal = Endpoint::v4({203, 0, 113, 9}, 54321);
const Endpoint kMeAdvertised = Endpoint::v4({203, 0, 113, 9}, 443);
const std::array<std::uint8_t, 16> kAdTag{0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0,
                                          0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
constexpr std::uint16_t kMeProcessId = 0x1f3a;
constexpr std::uint32_t kMeProcessTime = 1600000000u;
constexpr std::int64_t kNow = 1600000000;
constexpr std::string_view kHandshakeAnswerEnc =
    "ca56a51dead27a7ec16e658762b13591dfd6e87a9bcae4d3896b8f8fae573601"
    "f339b98bfa546aff74a6a4ad662d08d6";

Bytes me_plain_frame(std::int32_t seq, std::span<const std::uint8_t> payload) {
    if (payload.size() % 4 != 0) throw std::invalid_argument("unaligned payload");
    Bytes f = cat({le32(static_cast<std::uint32_t>(payload.size() + 12)),
                   le32(static_cast<std::uint32_t>(seq))});
    f.insert(f.end(), payload.begin(), payload.end());
    return cat({f, le32(crypto::crc32(f))});
}

Bytes me_encrypted_frame(crypto::AesCbc& cbc, std::int32_t seq,
                         std::span<const std::uint8_t> payload) {
    Bytes f = me_plain_frame(seq, payload);
    while (f.size() % 16 != 0) f = cat({f, le32(4)});
    cbc.encrypt(f);
    return f;
}

struct TestSink : MiddleEndSession::Sink {
    void on_proxy_payload(const MiddleEndSession::ConnId&,
                          std::span<const std::uint8_t>) override {}
    void on_quick_ack(const MiddleEndSession::ConnId&,
                      std::array<std::uint8_t, 4>) override {}
    void on_remote_close(const MiddleEndSession::ConnId&) override {}
};

MiddleEndConfig me_config(std::size_t max_frame = 1u << 20) {
    MiddleEndConfig cfg;
    cfg.secret.assign(kMeSecret.begin(), kMeSecret.end());
    cfg.server = kMeServer;
    cfg.local = kMeLocal;
    cfg.advertised = kMeAdvertised;
    cfg.ad_tag.bytes = kAdTag;
    cfg.max_frame = max_frame;
    cfg.process_id = kMeProcessId;
    cfg.process_time = kMeProcessTime;
    cfg.random = [](std::span<std::uint8_t> out) {
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(i);
        }
    };
    cfg.clock = [] { return kNow; };
    return cfg;
}

Bytes nonce_answer() {
    Bytes n(16);
    for (int i = 0; i < 16; ++i) n[i] = static_cast<std::uint8_t>(0xa0 + i);
    return me_plain_frame(
        -2, cat({from_hex("aa87cb7a"), Bytes(kMeSecret.begin(), kMeSecret.begin() + 4),
                 le32(1), le32(1600000000), n}));
}

MiddleProxyKeys keys_for(const MiddleEndConfig& cfg) {
    MiddleProxyKdfInput in;
    in.nonce_server = arr<16>([&] {
        Bytes n(16);
        for (int i = 0; i < 16; ++i) n[i] = static_cast<std::uint8_t>(0xa0 + i);
        return n;
    }());
    in.nonce_client = arr<16>(Bytes{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15});
    in.client_timestamp = 1600000000;
    in.server = cfg.server;
    in.local = cfg.local;
    in.secret = cfg.secret;
    return derive_middle_proxy_keys(in);
}

A16 last_block(std::span<const std::uint8_t> b) {
    A16 out{};
    std::copy(b.end() - 16, b.end(), out.begin());
    return out;
}

struct ReadyMe {
    std::unique_ptr<MiddleEndSession> session;
    Bytes handshake_request_enc;
    Bytes handshake_answer_enc;
    std::unique_ptr<crypto::AesCbc> read_enc;
    std::unique_ptr<crypto::AesCbc> write_dec;  // proxy -> ME, after the handshake request
};

ReadyMe make_ready_config(MiddleEndConfig cfg) {
    const auto k = keys_for(cfg);
    ReadyMe out;
    out.session = std::make_unique<MiddleEndSession>(std::move(cfg),
                                                     std::make_unique<TestSink>());
    const auto start = out.session->start();
    if (start.size() != 44u) throw std::runtime_error("ME start size");
    std::vector<std::uint8_t> to_me;
    if (out.session->feed(nonce_answer(), to_me) != Status::Ok) {
        throw std::runtime_error("ME nonce feed");
    }
    out.handshake_request_enc = to_me;
    if (out.handshake_request_enc.size() != 48u) {
        throw std::runtime_error("ME handshake request size");
    }
    out.handshake_answer_enc = from_hex(kHandshakeAnswerEnc);
    to_me.clear();
    if (out.session->feed(out.handshake_answer_enc, to_me) != Status::Ok ||
        !out.session->ready()) {
        throw std::runtime_error("ME handshake answer");
    }
    out.read_enc =
        std::make_unique<crypto::AesCbc>(k.read_key, last_block(out.handshake_answer_enc));
    out.write_dec =
        std::make_unique<crypto::AesCbc>(k.write_key, last_block(out.handshake_request_enc));
    return out;
}

ReadyMe make_ready(std::size_t max_frame = 1u << 20) {
    return make_ready_config(me_config(max_frame));
}

// Minimal reactor owner matching the production construction order.
class AuditReactor {
public:
    explicit AuditReactor(const char* tag) {
        static std::uint64_t sequence = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("mtdd-me-audit-" + std::to_string(::getpid()) + "-" + tag + "-" +
                 std::to_string(sequence++));
        std::filesystem::create_directories(path_);
        config.proxy_host = "127.0.0.1";
        config.proxy_port = 0;
        config.ad_tag.fill(1);
        config.max_frame_bytes = 4096;
        config.connection_queue_bytes = 4096;
        config.global_buffer_bytes = 1U << 20;
        config.me_config_path = path_ / "absent-me-config";
        config.me_secret_path = path_ / "absent-me-secret";
        auto opened = mtdd::control::UserStore::open((path_ / "users.json").string());
        if (!opened) throw std::runtime_error("open test store");
        store = std::make_unique<mtdd::control::UserStore>(std::move(opened).value());
        metadata = std::make_unique<mtdd::MetadataProvider>(config);
        reactor = std::make_unique<mtdd::Runtime::Impl>(config, *store, stats, *metadata,
                                                        barrier);
    }

    ~AuditReactor() {
        reactor.reset();
        metadata.reset();
        store.reset();
        std::error_code ec;
        std::filesystem::remove(path_ / "users.json", ec);
        std::filesystem::remove(path_, ec);
    }

    AuditReactor(const AuditReactor&) = delete;
    AuditReactor& operator=(const AuditReactor&) = delete;

    std::filesystem::path path_;
    mtdd::Config config;
    mtdd::control::Statistics stats{100};
    mtdd::RevisionBarrier barrier;
    std::unique_ptr<mtdd::control::UserStore> store;
    std::unique_ptr<mtdd::MetadataProvider> metadata;
    std::unique_ptr<mtdd::Runtime::Impl> reactor;
};

TEST(MeAudit, NormalCloseMustNotLoseAdvancedCbcFrame) {
    AuditReactor test("close");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.frame_bytes = test.reactor->me_frame_capacity();
    auto client = std::make_unique<mtdd::Runtime::Impl::Client>();
    client->token = 12345;
    me.link_client(*client);
    test.reactor->clients_.emplace(client->token, std::move(client));
    const auto seq_before = me.session->write_seq();
    test.reactor->close_client(12345);
    EXPECT_TRUE(me.failure_deferred || me.session->write_seq() == seq_before)
        << "CBC/seq advanced but the close frame was discarded";
}

// Logical closes are staged like requests: a burst of closes on one shared ME
// socket leaves in one write before the next epoll_wait, as one in-order,
// seq/CBC-continuous stream the ME decodes frame by frame.
TEST(MeAudit, LogicalClosesAreBatchedIntoOneWriteInEncodeOrder) {
    AuditReactor test("close-batch");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.dc = 2;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.out.emplace(test.config.connection_queue_bytes);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    test.reactor->me_by_token_[me.token] = &me;
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);

    constexpr int kClients = 3;
    const std::int32_t seq_before = me.session->write_seq();
    for (int i = 0; i < kClients; ++i) {
        auto client = std::make_unique<mtdd::Runtime::Impl::Client>();
        client->token = 5000U + static_cast<std::uint64_t>(i);
        me.link_client(*client);
        client->conn_id.fill(static_cast<std::uint8_t>(0x40 + i));
        test.reactor->clients_.emplace(client->token, std::move(client));
    }
    for (int i = 0; i < kClients; ++i) {
        test.reactor->close_client(5000U + static_cast<std::uint64_t>(i));
    }
    ASSERT_FALSE(me.failure_deferred);
    ASSERT_EQ(me.session->write_seq(), seq_before + kClients);
    std::array<std::uint8_t, 512> wire{};
    EXPECT_LT(::recv(peer.get(), wire.data(), wire.size(), MSG_DONTWAIT), 0)
        << "a close was written on its own instead of with the batch";
    const auto now = mtdd::Runtime::Impl::Clock::now();
    EXPECT_EQ(test.reactor->wait_timeout_ms(now), 0) << "staged closes must not wait in epoll";

    test.reactor->flush_pending_me(now);
    const ssize_t got = ::recv(peer.get(), wire.data(), wire.size(), MSG_DONTWAIT);
    ASSERT_EQ(got, static_cast<ssize_t>(kClients * mtdd::detail::kEncodedCloseFrameBytes));
    Bytes stream(wire.begin(), wire.begin() + got);
    ready.write_dec->decrypt(stream);
    const auto rd32 = [&](std::size_t at) {
        return static_cast<std::uint32_t>(stream[at]) |
               static_cast<std::uint32_t>(stream[at + 1]) << 8 |
               static_cast<std::uint32_t>(stream[at + 2]) << 16 |
               static_cast<std::uint32_t>(stream[at + 3]) << 24;
    };
    for (int i = 0; i < kClients; ++i) {
        const std::size_t at = static_cast<std::size_t>(i) * mtdd::detail::kEncodedCloseFrameBytes;
        EXPECT_EQ(rd32(at), 24U) << "frame " << i;
        EXPECT_EQ(static_cast<std::int32_t>(rd32(at + 4)), seq_before + i) << "frame " << i;
        EXPECT_EQ(rd32(at + 8), 0x1fcf425dU) << "frame " << i;  // RPC_CLOSE_CONN
        for (std::size_t b = 0; b < 8; ++b) {
            EXPECT_EQ(stream[at + 12 + b], 0x40 + i) << "frame " << i << " conn id byte " << b;
        }
    }
    EXPECT_TRUE(me.out->empty());
    EXPECT_TRUE(test.reactor->me_flush_tokens_.empty());
    test.reactor->me_by_token_.erase(me.token);
    test.reactor->remove_target(me.token);
}

TEST(MeAudit, MeFinMustReadPendingPayloadBeforeFailure) {
    AuditReactor test("fin");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd witness(::dup(me.fd.get()));
    mtdd::io::UniqueFd peer(sockets[1]);
    const auto wire = me_encrypted_frame(*ready.read_enc, 0,
                                         cat({from_hex("a234b65e"), Bytes(8, 0x11)}));
    ASSERT_EQ(::send(peer.get(), wire.data(), wire.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(wire.size()));
    ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);
    test.reactor->update_me_interest(me);
    test.reactor->handle_me(me, EPOLLIN | EPOLLRDHUP,
                            mtdd::Runtime::Impl::Clock::now());
    std::array<std::uint8_t, 256> unread{};
    EXPECT_LE(::recv(witness.get(), unread.data(), unread.size(), MSG_DONTWAIT), 0)
        << "ME FIN discarded the readable RPC tail";
    test.reactor->remove_target(me.token);
}

TEST(MeAudit, MeFinLargeTailIsReadAcrossEvents) {
    AuditReactor test("fin-tail");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd witness(::dup(me.fd.get()));
    mtdd::io::UniqueFd peer(sockets[1]);
    // The AF_UNIX default buffer is too small for an 80 KiB tail in one write.
    const int socket_buffer = 512 * 1024;
    ASSERT_EQ(::setsockopt(me.fd.get(), SOL_SOCKET, SO_RCVBUF, &socket_buffer,
                           sizeof(socket_buffer)), 0);
    ASSERT_EQ(::setsockopt(peer.get(), SOL_SOCKET, SO_SNDBUF, &socket_buffer,
                           sizeof(socket_buffer)), 0);

    // 5 * 16 KiB: me_plain_frame(len 16380) + one 4-byte pad block = 16384 wire
    // bytes, so the tail spans three read batches (2 * kReadBatch + 16 KiB).
    constexpr std::size_t kPayloadBytes = 16368;
    constexpr int kFrameCount = 5;
    const Bytes type = le32(0x11223344u); // unknown RPC: counted and ignored
    Bytes wire;
    for (int i = 0; i < kFrameCount; ++i) {
        Bytes payload(kPayloadBytes, 0x5a);
        std::copy(type.begin(), type.end(), payload.begin());
        const auto frame = me_encrypted_frame(*ready.read_enc, i, payload);
        ASSERT_EQ(frame.size(), 16384u);
        wire.insert(wire.end(), frame.begin(), frame.end());
    }
    std::size_t sent = 0;
    while (sent < wire.size()) {
        const ssize_t n = ::send(peer.get(), wire.data() + sent, wire.size() - sent, MSG_NOSIGNAL);
        ASSERT_GT(n, 0);
        sent += static_cast<std::size_t>(n);
    }
    ASSERT_EQ(sent, wire.size());
    ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);

    test.reactor->update_me_interest(me);
    // EPOLLIN | EPOLLRDHUP without EPOLLHUP: the drain must be resumed by
    // further level-triggered events instead of failing on the first batch.
    for (int i = 0; i < 16 && me.state == mtdd::Runtime::Impl::MeConn::State::ready; ++i) {
        test.reactor->handle_me(me, EPOLLIN | EPOLLRDHUP, mtdd::Runtime::Impl::Clock::now());
    }

    std::array<std::uint8_t, 65536> unread{};
    EXPECT_LE(::recv(witness.get(), unread.data(), unread.size(), MSG_DONTWAIT), 0)
        << "ME FIN discarded the tail beyond one read batch";
    EXPECT_EQ(me.rx_bytes, static_cast<std::uint64_t>(wire.size()))
        << "rx_bytes must reflect every byte actually read from the socket";
    EXPECT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::backoff)
        << "the drained FIN must still fail the session afterwards";
    test.reactor->remove_target(me.token);
}

TEST(MeAudit, PartialStagingMustNotRetainUnboundedConsumedPrefix) {
    AuditReactor test("stage");
    mtdd::Runtime::Impl::Client client;
    client.out.emplace(4096);
    client.s2c_wire.assign(8000, 0x11);
    client.s2c_offset = 7000;
    const Bytes next(7000, 0x22);
    ASSERT_TRUE(test.reactor->push_client_wire(client, next, false));
    EXPECT_LE(client.s2c_wire.size(), test.config.max_frame_bytes + 4096)
        << "logical pending fits the cap but the consumed prefix keeps growing";
}

TEST(MeAudit, FutureSubmillisecondDeadlineMustNotBusyPoll) {
    AuditReactor test("poll");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    test.reactor->next_poll_ = now + std::chrono::seconds(1);
    test.reactor->next_gauge_ = now + std::chrono::seconds(1);
    test.reactor->deadlines_.set(12345, now + std::chrono::microseconds(500));
    EXPECT_GE(test.reactor->wait_timeout_ms(now), 1)
        << "positive delay became epoll_wait(..., 0)";
}

TEST(MeAudit, RefundingUnusedMediaCreditWithoutWaitersDoesNotBusyPoll) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("refund");
    auto& reactor = *test.reactor;
    const auto now = Impl::Clock::now();
    reactor.next_poll_ = reactor.next_gauge_ = now + std::chrono::seconds(1);
    Impl::Client client;
    client.media[1] = true;
    client.rate_down = 1024 * 1024;
    reactor.shared_->media[1].total_rate = client.rate_down;
    ASSERT_FALSE(reactor.precharge_media_request(client, now));
    ASSERT_GT(client.precharge_down, 0u);
    reactor.refund_precharge(client);
    ASSERT_TRUE(reactor.rate_clients_.empty());
    EXPECT_GT(reactor.wait_timeout_ms(now), 0);
}

TEST(MeAudit, ResumingHeldMediaRequestPreservesItsNextPauseDeadline) {
    using Impl = mtdd::Runtime::Impl;
    Impl::MeConn me;
    AuditReactor test("resume");
    auto& reactor = *test.reactor;
    me.state = Impl::MeConn::State::ready;
    me.session = make_ready().session;
    me.out.emplace(test.config.connection_queue_bytes);
    auto& client = *(reactor.clients_[12345] = std::make_unique<Impl::Client>());
    client.token = 12345;
    me.link_client(client);
    client.phase = Impl::Client::Phase::relay;
    client.tls.emplace(mtdd::test::ready_fake_tls());
    client.media[1] = true;
    client.rate_down = 65536;
    reactor.shared_->media[1].total_rate = client.rate_down;
    client.c2s.push_back({Bytes(16, 1), false});
    client.c2s_capacity = client.c2s.front().data.capacity();
    const auto now = Impl::Clock::now();
    reactor.pause_rate(client, false, 0, false);
    reactor.process_rate_resumes(now);
    ASSERT_TRUE(reactor.clients_.contains(12345));
    ASSERT_TRUE(client.c2s.empty());
    ASSERT_TRUE(client.rate_pause_s2c);
    EXPECT_LT(reactor.next_rate_resume_, Impl::Time::max());
    reactor.process_rate_resumes(now + std::chrono::seconds(3));
    EXPECT_FALSE(client.rate_pause_s2c);
    EXPECT_TRUE(reactor.rate_clients_.empty());
}

TEST(MeAudit, StagedFrameCapacityStaysChargedUntilTheLastByteMoves) {
    AuditReactor test("frame-capacity");
    auto& reactor = *test.reactor;
    mtdd::Runtime::Impl::MeConn me;
    me.out.emplace(4096);
    Bytes payload(5000, 0x11);
    payload.reserve(12000);
    const auto reserved = payload.capacity();
    ASSERT_TRUE(reactor.push_me_frame(me, std::move(payload)));
    ASSERT_EQ(me.frames.size(), 1U);
    EXPECT_EQ(me.frames.front().offset, 4096U);
    EXPECT_EQ(me.accounted, reserved + me.out->capacity_bytes());
    ASSERT_TRUE(reactor.stage_me_bytes(me, Bytes(32, 0x22)));
    reactor.reaccount(me);
    EXPECT_EQ(me.accounted, reserved + me.frames.back().bytes.capacity() + me.out->capacity_bytes());
    me.out->clear();
    reactor.pump_me_out(me);
    EXPECT_TRUE(me.frames.empty());
    EXPECT_EQ(me.accounted, me.out->capacity_bytes());
    EXPECT_EQ(me.frame_bytes, 0U);
}

TEST(MeAudit, WriterReconnectOnlyTouchesItsRemainingClients) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("writer-members");
    auto& reactor = *test.reactor;
    Impl::MeConn writer, other;
    const auto now = Impl::Clock::now();
    for (std::uint64_t token = 200; token < 204; ++token) {
        auto& client = *(reactor.clients_[token] = std::make_unique<Impl::Client>());
        client.token = token;
        client.last_activity = now;
        client.deadline_kind = Impl::Client::DeadlineKind::wait_me;
        reactor.attach_to_me(client, token == 203 ? other : writer);
    }
    reactor.close_client(201);
    reactor.on_me_ready(writer, now);
    EXPECT_EQ(reactor.clients_.at(200)->deadline_kind, Impl::Client::DeadlineKind::idle);
    EXPECT_EQ(reactor.clients_.at(202)->deadline_kind, Impl::Client::DeadlineKind::idle);
    EXPECT_EQ(reactor.clients_.at(203)->deadline_kind, Impl::Client::DeadlineKind::wait_me);
    reactor.close_me_clients(writer);
    EXPECT_EQ(writer.clients, 0U);
    EXPECT_EQ(reactor.clients_.size(), 1U);
    EXPECT_TRUE(reactor.clients_.contains(203));
    reactor.close_me_clients(other);
}

TEST(MeAudit, FallbackBurstUsesLargerReadOnlyWithBudgetAndBufferRoom) {
    AuditReactor test("fallback-burst");
    auto& reactor = *test.reactor;
    using Impl = mtdd::Runtime::Impl;
    Impl::Client client;
    client.phase = Impl::Client::Phase::fallback;
    client.fb().backend_connecting = true;
    client.fb().c2b.emplace(128 * 1024);
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    client.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    reactor.read_buffer_.resize(65536);
    const int send_buffer = 128 * 1024;
    ASSERT_EQ(::setsockopt(peer.get(), SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)), 0);
    const Bytes data(96 * 1024, 0x35);
    ASSERT_EQ(::send(peer.get(), data.data(), data.size(), 0), static_cast<ssize_t>(data.size()));
    reactor.budget_used_ = test.config.global_buffer_bytes - mtdd::detail::kClientReadReservation;
    reactor.read_fallback_client(client, Impl::Clock::now());
    EXPECT_EQ(client.fb().c2b->bytes(), 32768U);
    reactor.budget_used_ = 0;
    reactor.read_fallback_client(client, Impl::Clock::now());
    EXPECT_EQ(client.fb().c2b->bytes(), data.size());
}

TEST(MeAudit, FallbackClosesOnSecondEofOnlyAfterBothQueuesDrain) {
    AuditReactor test("fallback-second-eof");
    auto& reactor = *test.reactor;
    using Impl = mtdd::Runtime::Impl;
    for (const bool pending : {false, true}) {
        const auto token = reactor.add_target({Impl::Kind::client, nullptr});
        auto& client = *(reactor.clients_[token] = std::make_unique<Impl::Client>());
        client.token = token;
        client.phase = Impl::Client::Phase::fallback;
        client.fb().backend_eof = true;
        client.fb().c2b.emplace(1024);
        client.out.emplace(1024);
        if (pending) {
            ASSERT_EQ(client.out->append(Bytes{42}), mtdd::io::AppendStatus::ok);
        }
        int sockets[2];
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
        client.fd.reset(sockets[0]);
        mtdd::io::UniqueFd peer(sockets[1]);
        ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);
        reactor.handle_fallback_client(client, EPOLLIN, Impl::Clock::now());
        EXPECT_EQ(reactor.clients_.contains(token), pending);
        reactor.close_client(token);
    }
}

TEST(MeAudit, FallbackTracksBothHalfClosesOnceAndExpiresStalledDrain) {
    AuditReactor test("fallback-drain");
    auto& reactor = *test.reactor;
    using Impl = mtdd::Runtime::Impl;
    constexpr std::uint64_t token = 12345;
    auto& client = *(reactor.clients_[token] = std::make_unique<Impl::Client>());
    client.token = token;
    client.phase = Impl::Client::Phase::fallback;
    client.fb().backend_connecting = false;
    const auto now = Impl::Clock::now();
    reactor.handle_fallback_client(client, EPOLLRDHUP, now);
    reactor.handle_fallback_backend(client, EPOLLRDHUP, now);
    ASSERT_EQ(reactor.fallback_clients_.size(), 1U);
    EXPECT_EQ(reactor.fallback_clients_.front(), token);
    reactor.finish_fallback_pairs(now + test.config.shutdown_timeout);
    EXPECT_FALSE(reactor.clients_.contains(token));
    EXPECT_TRUE(reactor.fallback_clients_.empty());
}

TEST(MeAudit, PartialMeSendRetainsTailWithoutCopyAndDrainsBeforeOverflow) {
    AuditReactor test("me-partial");
    auto& reactor = *test.reactor;
    using Impl = mtdd::Runtime::Impl;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    me.token = reactor.add_target({Impl::Kind::me, &me});
    me.out.emplace(65536);
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    const int small = 4096;
    ASSERT_EQ(::setsockopt(me.fd.get(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    Bytes expected(65536);
    for (std::size_t i = 0; i < expected.size(); ++i) {
        expected[i] = static_cast<std::uint8_t>(i % 251);
    }
    me.fast_out.assign(expected.begin(), expected.end());
    reactor.pump_me_out(me);
    ASSERT_GT(me.tx_bytes, 0U);
    ASSERT_LT(me.tx_bytes, expected.size());
    EXPECT_EQ(me.out->capacity_bytes(), 0U);
    EXPECT_EQ(me.pending_out_bytes(), expected.size() - me.tx_bytes);
    EXPECT_NE(me.armed & EPOLLOUT, 0U);
    const Bytes tail(65536, 0xff);
    ASSERT_TRUE(reactor.stage_me_bytes(me, tail));
    expected.insert(expected.end(), tail.begin(), tail.end());
    EXPECT_EQ(me.pending_out_bytes() + me.frame_bytes, expected.size() - me.tx_bytes);
    EXPECT_LE(me.pending_out_bytes(), me.out->max_bytes());
    Bytes received(expected.size());
    for (std::size_t offset = 0; offset < received.size();) {
        const auto n = ::recv(peer.get(), received.data() + offset, received.size() - offset, 0);
        ASSERT_GT(n, 0);
        offset += static_cast<std::size_t>(n);
        reactor.pump_me_out(me);
    }
    EXPECT_EQ(received, expected);
    EXPECT_EQ(me.tx_bytes, expected.size());
    EXPECT_FALSE(me.has_pending_out());
    EXPECT_EQ(me.armed & EPOLLOUT, 0U);
}

TEST(MeAudit, DirectSendQueuesOnlyUnwrittenBytesAndPreservesOrder) {
    AuditReactor test("direct-send");
    auto& reactor = *test.reactor;
    mtdd::Runtime::Impl::Client client;
    if (!reactor.epoll_.valid()) reactor.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(reactor.epoll_.valid());
    client.direct().token =
        reactor.add_target({mtdd::Runtime::Impl::Kind::direct_backend, nullptr, 1});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    client.direct().fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    client.direct().out.emplace(128 * 1024);
    const int small = 4096;
    ASSERT_EQ(::setsockopt(sockets[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    const Bytes first(32, 1), bulk(65536, 2), last(256, 3);
    ASSERT_TRUE(reactor.send_direct_bytes(client, first));
    EXPECT_EQ(client.direct().out->capacity_bytes(), 0U);
    ASSERT_TRUE(reactor.send_direct_bytes(client, bulk));
    const auto pending = client.direct().out->bytes();
    ASSERT_GT(pending, 0U);
    ASSERT_LT(pending, bulk.size());
    EXPECT_NE(client.direct().armed & EPOLLOUT, 0U);
    EXPECT_FALSE(client.direct().flush.pending());
    ASSERT_TRUE(reactor.send_direct_bytes(client, last));
    EXPECT_FALSE(client.direct().flush.pending());
    EXPECT_EQ(client.direct().out->bytes(), pending + last.size());
    Bytes expected = first;
    expected.insert(expected.end(), bulk.begin(), bulk.end());
    expected.insert(expected.end(), last.begin(), last.end());
    Bytes received(expected.size());
    for (std::size_t offset = 0; offset < received.size();) {
        const auto n = ::recv(peer.get(), received.data() + offset, received.size() - offset, 0);
        ASSERT_GT(n, 0);
        offset += static_cast<std::size_t>(n);
        reactor.flush_direct(client);
    }
    EXPECT_EQ(received, expected);
    EXPECT_EQ(reactor.direct_tx_bytes_[client.route_dc], expected.size());
    EXPECT_TRUE(client.direct().out->empty());
    EXPECT_EQ(client.direct().armed & EPOLLOUT, 0U);

    client.direct().connecting = true;
    ASSERT_TRUE(reactor.send_direct_bytes(client, first));
    EXPECT_EQ(client.direct().out->bytes(), first.size());
    EXPECT_EQ(reactor.direct_tx_bytes_[client.route_dc], expected.size());
}

// accept_clients(): a lone connection is accepted with one accept4 (no
// EAGAIN-only probe); a backlog grows the burst once the listener is ready
// again on the next round of an epoll_wait that did not sleep, and every
// queued connection is accepted with a single EAGAIN at the end.
TEST(MeAudit, AcceptBurstGrowsOnlyOnABacklog) {
    AuditReactor test("accept-burst");
    auto& reactor = *test.reactor;
    if (!reactor.epoll_.valid()) reactor.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(reactor.epoll_.valid());
    const auto connect_one = [&] {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(reactor.port());
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        EXPECT_EQ(::connect(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)), 0);
        return mtdd::io::UniqueFd(fd);
    };
    const auto eagain = [] {
        return mtdd::detail::reactor_syscall_telemetry().accept_eagain.load();
    };
    std::vector<mtdd::io::UniqueFd> peers;
    std::uint64_t round = 100;
    const auto event = [&](bool slept) {
        reactor.wait_round_ = ++round;
        reactor.wait_slept_ = slept;
        reactor.accept_clients(std::chrono::steady_clock::now());
    };

    // Lone connections on an idle reactor (its waits sleep): one accept each.
    const auto lone_before = eagain();
    for (std::size_t i = 1; i <= 4; ++i) {
        peers.push_back(connect_one());
        event(true);
        EXPECT_EQ(reactor.clients_.size(), i);
        EXPECT_EQ(reactor.accept_burst_, 1U);
    }
    EXPECT_EQ(eagain(), lone_before);

    // A backlog of 20 found by waits that did not sleep.
    for (int i = 0; i < 20; ++i) peers.push_back(connect_one());
    const auto backlog_before = eagain();
    std::vector<std::size_t> bursts;
    for (int i = 0; i < 12 && reactor.clients_.size() < 24; ++i) {
        event(false);
        bursts.push_back(reactor.accept_burst_);
    }
    EXPECT_EQ(reactor.clients_.size(), 24U);
    EXPECT_EQ(bursts.front(), 2U);  // the lone burst just before was adjacent
    EXPECT_GE(*std::max_element(bursts.begin(), bursts.end()), 8U);
    // Drained: one EAGAIN in all, and the burst is back to one.
    EXPECT_EQ(eagain() - backlog_before, 1U);
    EXPECT_EQ(reactor.accept_burst_, 1U);
}

TEST(MeAudit, DrainingAnIdleQueueMakesItEligibleForAnotherTrim) {
    AuditReactor test("idle-trim");
    auto& reactor = *test.reactor;
    mtdd::Runtime::Impl::Client client;
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    client.direct().fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    client.direct().out.emplace(4096);
    ASSERT_EQ(client.direct().out->append(Bytes(256, 1)), mtdd::io::AppendStatus::ok);
    reactor.trim_idle_client(client);
    EXPECT_TRUE(client.idle_trimmed);
    EXPECT_EQ(client.direct().out->bytes(), 256U);
    reactor.flush_direct(client);
    ASSERT_TRUE(client.direct().out->empty());
    EXPECT_FALSE(client.idle_trimmed);
    reactor.trim_idle_client(client);
    EXPECT_EQ(client.accounted, 0U);
    EXPECT_TRUE(client.idle_trimmed);
}

// Direct and fallback state lives outside Client: the shared paths (accounting,
// idle trim, gauges, close) read it without creating it, so an ME client never
// pays for it, and closing a client releases what was created.
TEST(MeAudit, RouteSideStateIsCreatedOnlyOnFirstUse) {
    AuditReactor test("route-state");
    auto& reactor = *test.reactor;
    auto owned = std::make_unique<mtdd::Runtime::Impl::Client>();
    auto& client = *owned;
    client.token = 4242;
    reactor.reaccount(client);
    reactor.trim_idle_client(client);
    EXPECT_EQ(client.direct_link, nullptr);
    EXPECT_EQ(client.fallback_link, nullptr);
    EXPECT_FALSE(client.direct_backlog());
    EXPECT_EQ(client.direct_view().token, 0U);
    EXPECT_FALSE(client.direct_view().out.has_value());
    EXPECT_EQ(client.c2b(), nullptr);
    EXPECT_EQ(client.backend_token(), 0U);

    client.direct().out.emplace(4096);
    ASSERT_EQ(client.direct().out->append(Bytes(16, 1)), mtdd::io::AppendStatus::ok);
    EXPECT_TRUE(client.direct_backlog());
    client.fb().c2b.emplace(4096);
    ASSERT_EQ(client.fb().c2b->append(Bytes(8, 2)), mtdd::io::AppendStatus::ok);
    ASSERT_NE(client.c2b(), nullptr);
    EXPECT_EQ(client.c2b()->bytes(), 8U);
    reactor.reaccount(client);
    EXPECT_EQ(client.accounted,
              client.direct().out->capacity_bytes() + client.c2b()->capacity_bytes());

    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    client.direct().fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    reactor.clients_.emplace(client.token, std::move(owned));
    reactor.close_client(4242);
    EXPECT_EQ(reactor.clients_.count(4242), 0U);
    char byte = 0;
    EXPECT_EQ(::recv(peer.get(), &byte, 1, 0), 0) << "the Direct socket outlived its client";

    mtdd::Runtime::Impl::Client recycled;
    recycled.direct().token = 1;
    recycled.fb().backend_token = 2;
    recycled = mtdd::Runtime::Impl::Client{};
    EXPECT_EQ(recycled.direct_link, nullptr);
    EXPECT_EQ(recycled.fallback_link, nullptr);
}

TEST(MeAudit, LiveQuotaReloadAndCloseAffectOnlyTheMatchingUsersRemainingSessions) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("quota-reload");
    auto& reactor = *test.reactor;
    const auto now = Impl::Clock::now();
    auto users = std::make_shared<mtdd::control::UserSnapshot>();
    users->users.resize(2);
    users->users[0].name = "alice";
    users->users[1].name = "bob";
    for (auto& user : users->users) user.enabled = true;
    reactor.users_snapshot_ = users;
    for (std::uint64_t token = 1; token <= 4; ++token) {
        const auto& user = users->users[token == 4 ? 1 : 0];
        auto& client = *(reactor.clients_[token] = std::make_unique<Impl::Client>());
        client.token = token;
        client.user_name = user.name;
        ASSERT_TRUE(reactor.admit_user(client, user, now));
    }
    const auto reload = [&](std::optional<std::uint64_t> quota) {
        auto next = std::make_shared<mtdd::control::UserSnapshot>(*reactor.users_snapshot_);
        next->users[0].policy.data_quota_bytes = quota;
        ++next->revision;
        reactor.users_snapshot_ = next;
        reactor.apply_user_snapshot(false);
    };
    reload(1000);
    reactor.close_client(2);
    reload(std::nullopt);
    test.stats.user("alice")->set_quota_used_bytes(1000);
    reactor.sweep_user_policy(now);
    ASSERT_EQ(reactor.clients_.size(), 3U);
    reload(1001);
    reactor.sweep_user_policy(now);
    ASSERT_EQ(reactor.clients_.size(), 3U);
    reload(1000);
    reactor.sweep_user_policy(now);
    ASSERT_EQ(reactor.clients_.size(), 1U);
    EXPECT_TRUE(reactor.clients_.contains(4));
}

TEST(MeAudit, IdleTrimPreservesPendingRequestOrderAndReleasesDrainedOverflow) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("request-queue");
    Impl::Client client;
    auto& queue = client.c2s;
    for (unsigned round = 0; round < 2; ++round) {
        for (unsigned i = 0; i < 80; ++i) {
            queue.push_back({{static_cast<std::uint8_t>(i), 0, 0, 0}, i % 2 != 0});
            if (i == 0) {
                EXPECT_FALSE(queue.has_overflow_storage());
            }
        }
        test.reactor->trim_idle_client(client);
        for (unsigned i = 0; i < 80; ++i) {
            ASSERT_FALSE(queue.empty());
            EXPECT_EQ(queue.front().data.at(0), i);
            EXPECT_EQ(queue.front().quick_ack, i % 2 != 0);
            queue.pop_front();
        }
        ASSERT_TRUE(queue.empty());
        test.reactor->trim_idle_client(client);
        EXPECT_FALSE(queue.has_overflow_storage());
    }
}

TEST(MeAudit, IncompleteMeFrameMustRespectGlobalBufferBudget) {
    AuditReactor test("budget");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    const Bytes body(128 * 1024, 0x11);
    const auto wire = me_encrypted_frame(*ready.read_enc, 0, body);
    ASSERT_EQ(::send(peer.get(), wire.data(), 32768, MSG_NOSIGNAL), 32768);
    // Other live queues leave only 16 KiB of the envelope free.
    test.reactor->budget_used_ = test.config.global_buffer_bytes - 16384;
    test.reactor->read_me(me, mtdd::Runtime::Impl::Clock::now());
    EXPECT_LE(test.reactor->budget_used_, test.config.global_buffer_bytes)
        << "ME reassembly grew past the hard relay-buffer envelope";
    test.reactor->remove_target(me.token);
}

TEST(MeAudit, MeBudgetPauseAndResumeAreVisiblePerWorker) {
    AuditReactor test("me-budget-diag");
    auto ready = make_ready();
    auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto& me = *owned;
    me.dc = 2;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    me.clients = 3;
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 1;
    pool.serving_generation = 1;
    pool.scale_target = 1;
    pool.conns.push_back(std::move(owned));

    const auto paused_at = mtdd::Runtime::Impl::Clock::now();
    // The local partition is exhausted: read_me must pause instead of failing
    // the shared session, and the transition is counted once.
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->read_me(me, paused_at);
    EXPECT_TRUE(me.budget_paused);
    EXPECT_EQ(me.budget_pauses, 1u);
    EXPECT_EQ(me.armed & EPOLLIN, 0u)
        << "a paused ME read must leave the epoll read mask";
    test.reactor->publish_me_worker_diagnostics(2, paused_at + std::chrono::milliseconds{250});
    auto snapshot = test.stats.snapshot();
    ASSERT_EQ(snapshot.workers.size(), 1u);
    const auto& paused = snapshot.workers[0].me_dcs.at("2");
    EXPECT_EQ(paused.budget_paused_connections, 1u);
    EXPECT_EQ(paused.bound_clients_on_paused, 3u)
        << "the blast radius is every client multiplexed on the paused ME";
    EXPECT_EQ(paused.read_armed_connections, 0u);
    EXPECT_EQ(paused.current_pause_age_ms, 250u);
    EXPECT_GE(paused.max_pause_age_ms, 250u);
    EXPECT_EQ(paused.budget_pauses_total, 1u);
    EXPECT_EQ(paused.budget_resumes_total, 0u);

    // Slack returns: the same housekeeping path resumes and re-arms the read,
    // and the completed pause duration is retained.
    test.reactor->budget_used_ = 0;
    test.reactor->unpause_clients_if_possible(paused_at + std::chrono::milliseconds{250});
    EXPECT_FALSE(me.budget_paused);
    EXPECT_EQ(me.budget_resumes, 1u);
    EXPECT_GE(me.budget_pause_max_ms, 250u);
    EXPECT_NE(me.armed & EPOLLIN, 0u) << "resume did not re-arm the read";
    test.reactor->publish_me_worker_diagnostics(2, paused_at + std::chrono::milliseconds{300});
    snapshot = test.stats.snapshot();
    const auto& resumed = snapshot.workers[0].me_dcs.at("2");
    EXPECT_EQ(resumed.budget_paused_connections, 0u);
    EXPECT_EQ(resumed.bound_clients_on_paused, 0u);
    EXPECT_EQ(resumed.read_armed_connections, 1u);
    EXPECT_EQ(resumed.current_pause_age_ms, 0u);
    EXPECT_GE(resumed.max_pause_age_ms, 250u);
    EXPECT_EQ(resumed.budget_pauses_total, 1u);
    EXPECT_EQ(resumed.budget_resumes_total, 1u);

    test.reactor->remove_target(me.token);
    test.reactor->me_pool_.clear();
}

// A paused member that retires without resuming keeps its pause in the
// published maximum, and retirement is not counted as a resume.
TEST(MeAudit, BudgetPauseMaxSurvivesPausedRetirement) {
    AuditReactor test("me-budget-retire");
    auto ready = make_ready();
    auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto& me = *owned;
    me.dc = 2;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 1;
    pool.serving_generation = 1;
    pool.scale_target = 1;
    pool.conns.push_back(std::move(owned));

    test.reactor->update_me_interest(me);
    ASSERT_NE(me.armed & EPOLLIN, 0u);
    const auto paused_at = mtdd::Runtime::Impl::Clock::now();
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->read_me(me, paused_at);
    ASSERT_TRUE(me.budget_paused);
    ASSERT_EQ(me.budget_pauses, 1u);

    // The running pause is visible before retirement.
    test.reactor->publish_me_worker_diagnostics(
        2, paused_at + std::chrono::milliseconds{250});
    auto snapshot = test.stats.snapshot();
    EXPECT_EQ(snapshot.workers[0].me_dcs.at("2").max_pause_age_ms, 250u);

    // Retire the still-paused member without ever resuming it. The elapsed
    // pause must be folded into the retained maximum before the object dies.
    me.draining = true;
    me.draining_deadline = paused_at;
    test.reactor->reap_me_pool(paused_at + std::chrono::seconds{2});
    ASSERT_TRUE(pool.conns.empty());

    test.reactor->publish_me_worker_diagnostics(
        2, paused_at + std::chrono::seconds{2});
    snapshot = test.stats.snapshot();
    const auto& retired = snapshot.workers[0].me_dcs.at("2");
    EXPECT_EQ(retired.budget_paused_connections, 0u)
        << "a retired member is not a currently paused socket";
    EXPECT_EQ(retired.current_pause_age_ms, 0u);
    EXPECT_GE(retired.max_pause_age_ms, 2000u)
        << "the maximum dropped when a paused member retired";
    EXPECT_EQ(retired.budget_pauses_total, 1u);
    EXPECT_EQ(retired.budget_resumes_total, 0u)
        << "retirement without a resume must not count as one";

    // Future samples must never go back below that observed maximum.
    test.reactor->publish_me_worker_diagnostics(
        2, paused_at + std::chrono::seconds{10});
    snapshot = test.stats.snapshot();
    EXPECT_GE(snapshot.workers[0].me_dcs.at("2").max_pause_age_ms, 2000u);

    test.reactor->me_pool_.clear();
}

// A pause its socket's failure ended is not a currently paused socket and
// is not counted as a resume when housekeeping clears the relay flag.
TEST(MeAudit, BudgetPausedBackoffMemberIsNotACurrentlyPausedSocket) {
    AuditReactor test("me-budget-backoff");
    auto ready = make_ready();
    auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto& me = *owned;
    me.dc = 2;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    me.clients = 2;
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 1;
    pool.serving_generation = 1;
    pool.scale_target = 1;
    pool.conns.push_back(std::move(owned));

    test.reactor->update_me_interest(me);
    ASSERT_NE(me.armed & EPOLLIN, 0u);
    const auto paused_at = mtdd::Runtime::Impl::Clock::now();
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->read_me(me, paused_at);
    ASSERT_TRUE(me.budget_paused);
    ASSERT_EQ(me.budget_pauses, 1u);

    // Fail the socket while it is budget-paused. The relay flag is retained
    // (existing behavior) but the member now has no fd and no clients.
    test.reactor->fail_me(me, paused_at + std::chrono::milliseconds{150});
    ASSERT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::backoff);
    ASSERT_FALSE(me.fd.valid());
    ASSERT_TRUE(me.budget_paused)
        << "diagnostics must not clear the existing relay gate";
    ASSERT_GT(me.next_attempt, paused_at + std::chrono::milliseconds{150})
        << "the failed member must still be scheduled for retry";

    test.reactor->publish_me_worker_diagnostics(
        2, paused_at + std::chrono::seconds{5});
    auto snapshot = test.stats.snapshot();
    const auto& backoff = snapshot.workers[0].me_dcs.at("2");
    EXPECT_EQ(backoff.budget_paused_connections, 0u)
        << "a closed/backoff member without a socket was reported as paused";
    EXPECT_EQ(backoff.bound_clients_on_paused, 0u);
    EXPECT_EQ(backoff.current_pause_age_ms, 0u);
    EXPECT_GE(backoff.max_pause_age_ms, 150u)
        << "the terminal pause duration was not retained";
    EXPECT_EQ(backoff.budget_pauses_total, 1u);
    EXPECT_EQ(backoff.budget_resumes_total, 0u);

    // Housekeeping still clears the retained relay flag and re-arms nothing
    // without a socket, but that terminal clear is not a resume.
    test.reactor->budget_used_ = 0;
    test.reactor->unpause_clients_if_possible(
        paused_at + std::chrono::seconds{5});
    EXPECT_FALSE(me.budget_paused);
    EXPECT_EQ(me.budget_resumes, 0u)
        << "a terminal pause was counted as a successful resume";
    test.reactor->publish_me_worker_diagnostics(
        2, paused_at + std::chrono::seconds{6});
    snapshot = test.stats.snapshot();
    EXPECT_EQ(snapshot.workers[0].me_dcs.at("2").budget_resumes_total, 0u);
    EXPECT_GE(snapshot.workers[0].me_dcs.at("2").max_pause_age_ms, 150u);

    test.reactor->remove_target(me.token);
    test.reactor->me_pool_.clear();
}

// A valid RPC_PROXY_ANS whose payload this client's encoder rejects (empty or
// unaligned) is a fault of that answer only: the client is closed, the shared
// ME writer and the other clients multiplexed on it keep working.
TEST(MeAudit, ClientAnswerEncodingFailureClosesOnlyThatClient) {
    AuditReactor test("me-answer-contain");
    auto ready = make_ready();
    auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto& me = *owned;
    me.dc = 2;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 1;
    pool.serving_generation = 1;
    pool.scale_target = 1;
    pool.conns.push_back(std::move(owned));

    const auto add_client = [&](std::uint64_t token, std::uint8_t id_byte) {
        auto client = std::make_unique<mtdd::Runtime::Impl::Client>();
        client->token = token;
        me.link_client(*client);
        client->phase = mtdd::Runtime::Impl::Client::Phase::relay;
        client->tls.emplace(mtdd::test::ready_fake_tls());
        client->out.emplace(test.config.connection_queue_bytes);
        client->metrics = std::make_shared<mtdd::control::UserMetrics>();
        client->conn_id.fill(id_byte);
        client->conn_registered = true;
        auto* raw = client.get();
        test.reactor->clients_by_conn_.emplace(client->conn_id, raw);
        test.reactor->clients_.emplace(token, std::move(client));
        return raw;
    };

    auto* good = add_client(20202, 0x22);
    const auto good_conn = good->conn_id;

    const std::vector<Bytes> bad_payloads = {Bytes{}, Bytes{0x01, 0x02, 0x03}};
    std::uint64_t bad_token = 30303;
    for (const auto& bad_payload : bad_payloads) {
        auto* bad = add_client(bad_token, static_cast<std::uint8_t>(bad_token));
        const auto bad_conn = bad->conn_id;
        const auto seq_before = me.session->write_seq();
        const auto dropped_before = me.ans_dropped_other;
        test.reactor->deliver_payload(me, bad_conn, bad_payload,
                                      mtdd::Runtime::Impl::Clock::now());

        EXPECT_TRUE(bad->close_requested)
            << "the client whose answer could not be encoded was not closed";
        EXPECT_EQ(me.ans_dropped_other, dropped_before + 1);
        ASSERT_FALSE(me.failure_deferred)
            << "a client answer encoding error failed the shared ME writer";
        ASSERT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::ready);
        ASSERT_TRUE(me.session && me.session->ready());
        EXPECT_EQ(me.session->write_seq(), seq_before);

        test.reactor->process_deferred();
        EXPECT_EQ(test.reactor->clients_.count(bad_token), 0u);
        EXPECT_EQ(me.clients, 1u) << "closing one client disturbed its siblings";
        EXPECT_EQ(test.reactor->clients_by_conn_.count(good_conn), 1u);
        EXPECT_EQ(good->me, &me);
        EXPECT_FALSE(good->close_requested);
        ++bad_token;
    }

    // The sibling still receives a valid answer through the same writer.
    const Bytes good_payload{0x0a, 0x0b, 0x0c, 0x0d};
    const auto delivered_before = me.ans_delivered;
    test.reactor->deliver_payload(me, good_conn, good_payload,
                                  mtdd::Runtime::Impl::Clock::now());
    EXPECT_EQ(me.ans_delivered, delivered_before + 1);
    EXPECT_TRUE(!good->s2c_batch.empty() || !good->out->empty())
        << "the valid answer was not staged";
    EXPECT_FALSE(me.failure_deferred);

    test.reactor->close_client(20202);
    test.reactor->remove_target(me.token);
    test.reactor->me_pool_.clear();
}

// ---------------------------------------------------------------------------
// Keepalive liveness is traffic-based, not PONG-based.
// ---------------------------------------------------------------------------

namespace {

struct MePair {
    MePair() {
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds) != 0) {
            throw std::runtime_error("socketpair");
        }
    }
    ~MePair() {
        if (fds[0] >= 0) ::close(fds[0]);
        if (fds[1] >= 0) ::close(fds[1]);
    }
    int fds[2]{-1, -1};
};

// Unknown RPC constructors are counted and ignored by the session, so they model
// "inbound progress that grants no liveness credit" (no PONG, no answer).
void push_inbound_noise(MePair& pair, crypto::AesCbc& cipher, std::int32_t& seq) {
    const Bytes frame =
        me_encrypted_frame(cipher, seq++, cat({le32(0x5eed5eedu), Bytes(8, 0x31)}));
    if (::send(pair.fds[1], frame.data(), frame.size(), MSG_NOSIGNAL) !=
        static_cast<ssize_t>(frame.size())) {
        throw std::runtime_error("send ME noise");
    }
}

} // namespace

TEST(MeAudit, PingWindowWithInboundTrafficKeepsConnectionAlive) {
    AuditReactor test("ping-live");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.dc = 2;
    me.generation = 1;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.out.emplace(test.config.connection_queue_bytes);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    me.ping_token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me_ping, &me});
    MePair pair;
    me.fd.reset(pair.fds[0]);
    pair.fds[0] = -1;
    test.reactor->update_me_interest(me);

    auto client = std::make_unique<mtdd::Runtime::Impl::Client>();
    client->token = 918273;
    me.link_client(*client);
    test.reactor->clients_.emplace(client->token, std::move(client));

    const auto now = mtdd::Runtime::Impl::Clock::now();
    const std::int32_t sent = me.session->write_seq();
    std::int32_t inbound_seq = 0;
    for (int round = 1; round <= 3; ++round) {
        push_inbound_noise(pair, *ready.read_enc, inbound_seq);
        const auto at = now + std::chrono::milliseconds(round);
        test.reactor->handle_me(me, EPOLLIN, at);
        ASSERT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::ready);
        test.reactor->on_me_ping_deadline(me, at);
    }
    ASSERT_GT(me.rx_bytes, 0U);
    ASSERT_EQ(me.session->write_seq(), sent + 3) << "three pings were encoded";
    ASSERT_EQ(me.unanswered_pings, 3U);

    // Fourth deadline: K=3 reached, but inbound bytes arrived since the window
    // started, so the peer is alive and the clients must survive.
    test.reactor->on_me_ping_deadline(me, now + std::chrono::milliseconds(4));
    EXPECT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::ready)
        << "a connection that keeps receiving traffic was declared dead";
    EXPECT_EQ(me.unanswered_pings, 0U) << "the liveness window was not reset";
    EXPECT_TRUE(me.pending_pings.empty());
    EXPECT_EQ(test.reactor->clients_.size(), 1U)
        << "the clients of a live connection were closed";
    const auto snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_timeouts_total, 0U);
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_stalls_total, 1U)
        << "a stalled but live keepalive window was not reported";

    // Tear the synthetic client down while `me` is still alive: the reactor owns
    // the client and would otherwise reach a dead stack MeConn in finalize().
    test.reactor->close_client(918273);
    test.reactor->remove_target(me.token);
    test.reactor->remove_target(me.ping_token);
    me.ping_token = 0;
}

TEST(MeAudit, PingWindowWithoutAnyInboundTrafficFailsTheConnection) {
    AuditReactor test("ping-dead");
    auto ready = make_ready();
    mtdd::Runtime::Impl::MeConn me;
    me.dc = 2;
    me.generation = 1;
    me.state = mtdd::Runtime::Impl::MeConn::State::ready;
    me.session = std::move(ready.session);
    me.out.emplace(test.config.connection_queue_bytes);
    me.token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, &me});
    me.ping_token = test.reactor->add_target({mtdd::Runtime::Impl::Kind::me_ping, &me});
    MePair pair;
    me.fd.reset(pair.fds[0]);
    pair.fds[0] = -1;
    test.reactor->update_me_interest(me);

    auto client = std::make_unique<mtdd::Runtime::Impl::Client>();
    client->token = 564738;
    me.link_client(*client);
    test.reactor->clients_.emplace(client->token, std::move(client));

    const auto now = mtdd::Runtime::Impl::Clock::now();
    for (int round = 1; round <= 3; ++round) {
        test.reactor->on_me_ping_deadline(me, now + std::chrono::milliseconds(round));
        ASSERT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::ready);
    }
    ASSERT_EQ(me.rx_bytes, 0U);
    test.reactor->on_me_ping_deadline(me, now + std::chrono::milliseconds(4));
    EXPECT_EQ(me.state, mtdd::Runtime::Impl::MeConn::State::backoff)
        << "a connection with no PONG and no inbound byte must be replaced";
    EXPECT_TRUE(test.reactor->clients_.empty());
    const auto snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_timeouts_total, 1U);
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_stalls_total, 0U);

    test.reactor->remove_target(me.token);
    test.reactor->remove_target(me.ping_token);
    me.ping_token = 0;
}

// ---------------------------------------------------------------------------
// Successor-first metadata replacement (generations).
// ---------------------------------------------------------------------------

namespace {

std::shared_ptr<mtdd::MeMetadata> me_metadata(std::uint16_t port) {
    auto snapshot = std::make_shared<mtdd::MeMetadata>();
    mtdd::MeEndpoint endpoint;
    endpoint.dc = 2;
    endpoint.host = "127.0.0.1";
    endpoint.port = port;
    snapshot->endpoints.push_back(endpoint);
    snapshot->secret.assign(128, 7);
    return snapshot;
}

bool pool_has_generation(const mtdd::Runtime::Impl::DcPool& pool, std::uint64_t generation) {
    return std::any_of(pool.conns.begin(), pool.conns.end(),
                       [generation](const std::unique_ptr<mtdd::Runtime::Impl::MeConn>& c) {
                           return c && c->generation == generation;
                       });
}

} // namespace

TEST(MeAudit, DynamicPoolScalesAndDrainsWithoutClosingClients) {
    AuditReactor test("elastic-pool");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 2;
    test.reactor->config_.me_clients_per_writer = 10;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto owned = std::make_unique<Impl::MeConn>();
    auto* first = owned.get();
    first->dc = 2;
    first->generation = 1;
    first->state = Impl::MeConn::State::ready;
    first->clients = 11;
    first->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(owned));
    test.reactor->scale_me_pool(2, now);
    ASSERT_EQ(pool.conns.size(), 2U);
    EXPECT_FALSE(first->draining);
    auto* second = pool.conns.back().get();
    second->clients = 1;
    second->state = Impl::MeConn::State::ready;
    first->clients = 5;
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(10));
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(311));
    ASSERT_TRUE(second->draining);
    test.reactor->reap_me_pool(now + std::chrono::hours(1));
    EXPECT_EQ(pool.conns.size(), 2U);
    first->clients = 11;
    test.reactor->budget_used_ = test.reactor->config_.global_buffer_bytes;
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(321));
    EXPECT_FALSE(second->draining);
    EXPECT_EQ(pool.conns.size(), 2U);
    test.reactor->budget_used_ = 0;
    first->clients = 0;
    second->clients = 0;
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(331));
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(641));
    ASSERT_TRUE(first->scale_draining);
    const std::array<std::uint8_t, 1> pending{1};
    ASSERT_EQ(first->out->append(pending), mtdd::io::AppendStatus::ok);
    test.reactor->reap_me_pool(now + std::chrono::seconds(642));
    EXPECT_EQ(pool.conns.size(), 2U);
    first->out->clear();
    test.reactor->reap_me_pool(now + std::chrono::seconds(643));
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").scale_down_total, 2U);
}

TEST(MeAudit, DynamicPoolRequiresSustainedQueuePressure) {
    AuditReactor test("elastic-pressure");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 2;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto owned = std::make_unique<Impl::MeConn>();
    owned->dc = 2;
    owned->generation = 1;
    owned->state = Impl::MeConn::State::ready;
    owned->out.emplace(test.config.connection_queue_bytes);
    owned->queued_clients = 1;
    owned->frame_bytes = test.config.connection_queue_bytes;
    pool.conns.push_back(std::move(owned));
    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.conns.size(), 1U);
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(9));
    EXPECT_EQ(pool.conns.size(), 1U);
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(10));
    EXPECT_EQ(pool.conns.size(), 2U);
    const auto dc = test.reactor->stats_.snapshot().me_dcs.at("2");
    EXPECT_EQ(dc.pool_target, 2U);
    EXPECT_EQ(dc.scale_up_total, 1U);
}

TEST(MeAudit, DemandRaisesPoolTargetInOneScalingDecision) {
    AuditReactor test("ramp-target");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 24;
    test.reactor->config_.me_clients_per_writer = 10;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto owned = std::make_unique<Impl::MeConn>();
    auto* first = owned.get();
    first->dc = 2;
    first->generation = 1;
    first->state = Impl::MeConn::State::ready;
    first->clients = 31;
    first->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(owned));

    // ceil(31 / 10) = 4 writers. The target must jump on the first decision (a
    // restart used to add one writer per 10 s decision, which starved the pool
    // for minutes at load), while the sockets still follow the batch bounds.
    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.scale_target, 4U);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").pool_target, 4U);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").scale_up_total, 3U);
    EXPECT_EQ(pool.conns.size(), 4U);
    EXPECT_FALSE(first->draining);
}

TEST(MeAudit, DemandRampCapsAtConfiguredWritersAndOpensInBatches) {
    AuditReactor test("ramp-batch");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 24;
    test.reactor->config_.me_clients_per_writer = 10;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto owned = std::make_unique<Impl::MeConn>();
    owned->dc = 2;
    owned->generation = 1;
    owned->state = Impl::MeConn::State::ready;
    owned->clients = 1000000;
    owned->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(owned));

    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.scale_target, 24U) << "demand must not raise the cap";
    ASSERT_EQ(pool.conns.size(), 1U + mtdd::detail::kMeDialBatch)
        << "one decision must not open every missing socket at once";
    // The new sockets are dialling, so the concurrent batch is full and another
    // tick must not add sockets on top of it.
    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.conns.size(), 1U + mtdd::detail::kMeDialBatch);
    // A batch that fails to connect releases its slots; the fill path runs
    // before the 10 s decision gate, so the same decision interval continues the
    // ramp instead of waiting one decision per writer.
    for (auto& member : pool.conns) member->state = Impl::MeConn::State::backoff;
    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.conns.size(), 1U + 2U * mtdd::detail::kMeDialBatch);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").pool_target, 24U);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").scale_up_total, 23U);
}

TEST(MeAudit, PendingHandshakeBatchBoundsNewDials) {
    AuditReactor test("pending-batch");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 24;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    pool.scale_target = 8;
    for (std::size_t i = 0; i < mtdd::detail::kMePendingBatch; ++i) {
        auto member = std::make_unique<Impl::MeConn>();
        member->dc = 2;
        member->generation = 1;
        member->state = i % 2 == 0 ? Impl::MeConn::State::connecting
                                   : Impl::MeConn::State::handshaking;
        member->out.emplace(test.config.connection_queue_bytes);
        pool.conns.push_back(std::move(member));
    }
    test.reactor->ensure_me(2, now);
    EXPECT_EQ(pool.conns.size(), mtdd::detail::kMePendingBatch)
        << "a full dial/handshake batch must not open another socket";
}

TEST(MeAudit, WriterCapReservesCapacityForMetadataReplacement) {
    AuditReactor test("elastic-cap");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& others = test.reactor->me_pool_[4];
    for (unsigned i = 0; i < 62; ++i) {
        others.conns.push_back(std::make_unique<Impl::MeConn>());
    }
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto old = std::make_unique<Impl::MeConn>();
    old->dc = 2;
    old->generation = 1;
    old->state = Impl::MeConn::State::ready;
    pool.conns.push_back(std::move(old));
    pool.scale_target = 2;
    test.reactor->ensure_me(2, now);
    EXPECT_EQ(pool.conns.size(), 1U);
    pool.desired_generation = 2;
    test.reactor->ensure_me(2, now);
    EXPECT_EQ(pool.conns.size(), 2U);
}

TEST(MeAudit, ReplacementKeepsReadinessUntilSuccessorIsReady) {
    AuditReactor test("generation-ready");
    test.reactor->config_.me_connections_per_dc = 1;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    test.reactor->enabled_users_ = 1;
    test.reactor->next_me_generation_ = 1;
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 1;
    pool.serving_generation = 1;

    // The working generation: ready and NOT draining.
    auto old_owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto* old_me = old_owned.get();
    old_me->dc = 2;
    old_me->generation = 1;
    old_me->state = mtdd::Runtime::Impl::MeConn::State::ready;
    old_me->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(old_owned));
    test.reactor->recompute_ready();
    ASSERT_TRUE(test.reactor->stats_.ready());

    // Between "successor created" and "successor ready" the old generation keeps
    // counting: a metadata replacement must not take the node out of rotation.
    test.reactor->advance_me_generation(2, mtdd::Runtime::Impl::Clock::now());
    ASSERT_EQ(pool.conns.size(), 2U) << "the successor socket was not created";
    EXPECT_FALSE(old_me->draining)
        << "the working generation started draining before the successor was ready";
    EXPECT_TRUE(test.reactor->stats_.ready());

    // The successor becomes ready -> the old generation starts draining, and the
    // node stays ready because the successor is.
    mtdd::Runtime::Impl::MeConn* successor = nullptr;
    for (auto& connection : pool.conns) {
        if (connection->generation == pool.desired_generation) successor = connection.get();
    }
    ASSERT_NE(successor, nullptr);
    auto ready = make_ready();
    successor->state = mtdd::Runtime::Impl::MeConn::State::handshaking;
    successor->session = std::move(ready.session);
    test.reactor->on_me_ready(*successor, mtdd::Runtime::Impl::Clock::now());

    EXPECT_TRUE(old_me->draining) << "the older generation did not start draining";
    EXPECT_GT(old_me->draining_deadline, mtdd::Runtime::Impl::Clock::now());
    EXPECT_TRUE(test.reactor->stats_.ready())
        << "readiness dropped when the successor took over";
    const auto snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").connections, 2U);
    EXPECT_EQ(snapshot.me_dcs.at("2").ready_connections, 1U)
        << "a draining connection must not count as ready";
}

TEST(MeAudit, RapidMetadataChangesKeepOnlyTheWorkingAndOneNewGeneration) {
    AuditReactor test("generation-bound");
    test.reactor->config_.me_connections_per_dc = 1;
    const auto now = mtdd::Runtime::Impl::Clock::now();
    test.reactor->metadata_snapshot_ = me_metadata(1);

    // Generation 1 is serving; generation 2 is an attempt to reach an endpoint
    // that never became ready (the DC address changed twice in quick succession).
    auto& pool = test.reactor->me_pool_[2];
    test.reactor->next_me_generation_ = 2;
    pool.desired_generation = 2;
    pool.serving_generation = 1;
    auto add = [&](std::uint64_t generation, mtdd::Runtime::Impl::MeConn::State state) {
        auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
        auto* connection = owned.get();
        connection->dc = 2;
        connection->generation = generation;
        connection->state = state;
        connection->attempt = 1000; // keep retry backoff out of this unit test
        connection->out.emplace(test.config.connection_queue_bytes);
        connection->token =
            test.reactor->add_target({mtdd::Runtime::Impl::Kind::me, connection});
        connection->ping_token =
            test.reactor->add_target({mtdd::Runtime::Impl::Kind::me_ping, connection});
        test.reactor->me_by_token_[connection->token] = connection;
        pool.conns.push_back(std::move(owned));
        return connection;
    };
    auto* working = add(1, mtdd::Runtime::Impl::MeConn::State::ready);
    const std::uint64_t intermediate_token = add(2, mtdd::Runtime::Impl::MeConn::State::connecting)->token;

    test.reactor->advance_me_generation(2, now);
    EXPECT_EQ(pool.conns.size(), 2U) << "an intermediate generation accumulated in the pool";
    EXPECT_EQ(test.reactor->me_by_token_.count(intermediate_token), 0U)
        << "the never-ready intermediate generation was not retired";
    EXPECT_EQ(working->generation, 1U);
    EXPECT_TRUE(pool_has_generation(pool, 1))
        << "the working generation was dropped while its successor was not ready";
    EXPECT_EQ(std::count_if(pool.conns.begin(), pool.conns.end(),
                            [&](const std::unique_ptr<mtdd::Runtime::Impl::MeConn>& c) {
                                return c->generation == pool.desired_generation;
                            }),
              1) << "the newest generation was not created exactly once";
    EXPECT_FALSE(working->draining);
    EXPECT_EQ(pool.desired_generation, 3U);
}

TEST(MeAudit, DisappearedDcDrainsWithoutSuccessorAndResetsGenerations) {
    AuditReactor test("dc-gone");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    auto snapshot = std::make_shared<mtdd::MeMetadata>();
    mtdd::MeEndpoint other;
    other.dc = 4;
    other.host = "127.0.0.1";
    other.port = 1;
    snapshot->endpoints.push_back(other);
    snapshot->secret.assign(128, 7);
    test.reactor->metadata_snapshot_ = snapshot;

    auto& pool = test.reactor->me_pool_[2];
    test.reactor->next_me_generation_ = 1;
    pool.desired_generation = 1;
    pool.serving_generation = 1;
    pool.scale_target = 2;
    auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto* me = owned.get();
    me->dc = 2;
    me->generation = 1;
    me->state = mtdd::Runtime::Impl::MeConn::State::ready;
    me->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(owned));

    test.reactor->advance_me_generation(2, now);
    EXPECT_TRUE(me->draining) << "a route that disappeared must drain";
    EXPECT_GT(me->draining_deadline, mtdd::Runtime::Impl::Clock::now());
    EXPECT_EQ(pool.conns.size(), 1U) << "no successor can exist for a dropped DC";
    EXPECT_EQ(pool.desired_generation, 0U);
    EXPECT_EQ(pool.scale_target, 1U);
}

TEST(MeAudit, PerDcMetricsAggregateAndStayMonotoneAcrossReplacements) {
    AuditReactor test("pool-metrics");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    auto& pool = test.reactor->me_pool_[2];
    auto add = [&](double rtt_us) {
        auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
        auto* connection = owned.get();
        connection->dc = 2;
        connection->generation = 1;
        connection->state = mtdd::Runtime::Impl::MeConn::State::ready;
        connection->out.emplace(test.config.connection_queue_bytes);
        if (rtt_us > 0.0) {
            connection->rtt_valid = true;
            connection->rtt_ema_us = rtt_us;
        }
        pool.conns.push_back(std::move(owned));
        return connection;
    };
    auto* fast = add(5'000.0);
    auto* slow = add(25'000.0);
    fast->control_close_conn = 2;
    fast->control_unknown = 1;
    slow->control_close_conn = 3;

    test.reactor->publish_me_pool(2);
    auto snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_rtt_us, 15'000U)
        << "the per-DC RTT gauge is not the aggregate of the ready members";
    EXPECT_EQ(snapshot.me_dcs.at("2").control_close_conn, 5U);
    EXPECT_EQ(snapshot.me_dcs.at("2").control_unknown, 1U);

    // Replacing the fast connection must not move the counters backwards: its
    // counters are folded into the DC base by retire_me().
    fast->draining = true;
    fast->draining_deadline = now;
    test.reactor->reap_me_pool(now + std::chrono::seconds(1));
    EXPECT_EQ(pool.conns.size(), 1U);
    snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").control_close_conn, 5U)
        << "inbound control counters fell back after a pool member was replaced";
    EXPECT_EQ(snapshot.me_dcs.at("2").control_unknown, 1U);
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_rtt_us, 25'000U)
        << "the RTT gauge did not fall back to the remaining member";

    // A DC without any connection keeps its accumulated counters (the
    // connected=false transition must not clear them).
    slow->draining = true;
    slow->draining_deadline = now;
    test.reactor->reap_me_pool(now + std::chrono::seconds(1));
    EXPECT_TRUE(pool.conns.empty());
    snapshot = test.reactor->stats_.snapshot();
    EXPECT_FALSE(snapshot.me_dcs.at("2").connected);
    EXPECT_EQ(snapshot.me_dcs.at("2").control_close_conn, 5U);
    EXPECT_EQ(snapshot.me_dcs.at("2").control_unknown, 1U);
}

TEST(MeAudit, PerDcSocketBytesStayMonotoneAcrossTwoPoolReplacements) {
    AuditReactor test("pool-bytes");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    auto& pool = test.reactor->me_pool_[2];
    auto add = [&](std::uint64_t rx, std::uint64_t tx) {
        auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
        auto* connection = owned.get();
        connection->dc = 2;
        connection->generation = 1;
        connection->state = mtdd::Runtime::Impl::MeConn::State::ready;
        connection->out.emplace(test.config.connection_queue_bytes);
        connection->rx_bytes = rx;
        connection->tx_bytes = tx;
        pool.conns.push_back(std::move(owned));
        return connection;
    };

    std::uint64_t rx_high_water = 0;
    std::uint64_t tx_high_water = 0;
    auto publish = [&](const char* what) {
        test.reactor->publish_me_io(2);
        const auto snapshot = test.reactor->stats_.snapshot();
        const auto& dc = snapshot.me_dcs.at("2");
        EXPECT_GE(dc.rx_bytes_total, rx_high_water)
            << "mtdd_me_rx_bytes_total moved backwards at " << what;
        EXPECT_GE(dc.tx_bytes_total, tx_high_water)
            << "mtdd_me_tx_bytes_total moved backwards at " << what;
        rx_high_water = dc.rx_bytes_total;
        tx_high_water = dc.tx_bytes_total;
        return std::pair{rx_high_water, tx_high_water};
    };

    auto* first = add(1'000, 2'000);
    (void)add(500, 700);
    EXPECT_EQ(publish("the initial pool"),
              (std::pair<std::uint64_t, std::uint64_t>{1'500, 2'700}));
    const auto before_replacements = std::pair{rx_high_water, tx_high_water};

    // First replacement: the retired member's bytes are folded into the DC
    // base, so the aggregate is unchanged instead of dropping to the survivor.
    first->draining = true;
    first->draining_deadline = now;
    test.reactor->reap_me_pool(now + std::chrono::seconds(1));
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(publish("the first replacement"), before_replacements);

    // A successor joins with fresh traffic; totals only grow.
    (void)add(300, 400);
    EXPECT_EQ(publish("a successor joining"),
              (std::pair<std::uint64_t, std::uint64_t>{1'800, 3'100}));

    // Second replacement, then the whole pool empties: the folded base keeps the
    // series monotone and non-zero even with no live connection left.
    for (auto& connection : pool.conns) {
        if (!connection || connection->draining) continue;
        connection->draining = true;
        connection->draining_deadline = now;
    }
    test.reactor->reap_me_pool(now + std::chrono::seconds(1));
    EXPECT_TRUE(pool.conns.empty());
    const auto after_two_replacements = publish("the emptied pool");
    EXPECT_GE(after_two_replacements.first, before_replacements.first);
    EXPECT_GE(after_two_replacements.second, before_replacements.second);
    EXPECT_EQ(after_two_replacements,
              (std::pair<std::uint64_t, std::uint64_t>{1'800, 3'100}));

    // A brand-new generation of the same DC starts from the accumulated base.
    (void)add(50, 60);
    EXPECT_EQ(publish("a rebuilt generation"),
              (std::pair<std::uint64_t, std::uint64_t>{1'850, 3'160}));
}

TEST(MeAudit, FailedSuccessorRollsBackToTheDrainingGeneration) {
    AuditReactor test("generation-rollback");
    test.reactor->enabled_users_ = 1;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    test.reactor->next_me_generation_ = 2;
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = 2;
    pool.serving_generation = 2;

    // Generation 1 is draining but still ready with a live client; generation 2
    // took over and then failed, so no non-draining ready connection is left.
    auto old_owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto* old_me = old_owned.get();
    old_me->dc = 2;
    old_me->generation = 1;
    old_me->state = mtdd::Runtime::Impl::MeConn::State::ready;
    old_me->clients = 1;
    old_me->draining = true;
    old_me->draining_deadline = mtdd::Runtime::Impl::Clock::now() + std::chrono::seconds(5);
    old_me->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(old_owned));

    auto successor_owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    successor_owned->dc = 2;
    successor_owned->generation = 2;
    successor_owned->state = mtdd::Runtime::Impl::MeConn::State::backoff;
    successor_owned->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(successor_owned));

    // A second, idle member of the working generation must be promoted as well:
    // the rollback restores the whole generation, not just the connections that
    // happen to have clients.
    auto idle_owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
    auto* idle_me = idle_owned.get();
    idle_me->dc = 2;
    idle_me->generation = 1;
    idle_me->state = mtdd::Runtime::Impl::MeConn::State::ready;
    idle_me->draining = true;
    idle_me->draining_deadline = mtdd::Runtime::Impl::Clock::now() + std::chrono::seconds(5);
    idle_me->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(idle_owned));

    test.reactor->recompute_ready();
    EXPECT_TRUE(test.reactor->stats_.ready())
        << "the node reported not-ready while the previous generation still relayed";
    EXPECT_FALSE(old_me->draining) << "the working generation was not promoted back";
    EXPECT_FALSE(idle_me->draining) << "the idle member of the working generation stayed draining";
    EXPECT_EQ(pool.serving_generation, 1U);
    EXPECT_TRUE(test.reactor->stats_.snapshot().me_dcs.at("2").connected);

    // A DC that disappeared from the metadata must NOT be resurrected: its
    // draining connections expire on the hard deadline instead.
    auto snapshot = std::make_shared<mtdd::MeMetadata>();
    mtdd::MeEndpoint other;
    other.dc = 4;
    other.host = "127.0.0.1";
    other.port = 1;
    snapshot->endpoints.push_back(other);
    snapshot->secret.assign(128, 7);
    test.reactor->metadata_snapshot_ = snapshot;
    pool.serving_generation = 2;
    // What drain_me_pool() does when the route disappears: every non-draining
    // member starts draining, and none of them may be promoted back.
    old_me->draining = true;
    old_me->draining_deadline = mtdd::Runtime::Impl::Clock::now() + std::chrono::seconds(5);
    idle_me->draining = true;
    idle_me->draining_deadline = mtdd::Runtime::Impl::Clock::now() + std::chrono::seconds(5);
    test.reactor->recompute_ready();
    EXPECT_TRUE(old_me->draining) << "a dropped DC was resurrected from its draining pool";
    EXPECT_TRUE(idle_me->draining);
    EXPECT_FALSE(test.reactor->stats_.ready());
}

}  // namespace

TEST(MeAudit, ReloadedPoolTunablesReachTheReactorAndClampTargets) {
    AuditReactor test("live-tunables");
    auto& reactor = *test.reactor;
    reactor.config_.me_clients_per_writer = 400;
    reactor.config_.me_connections_per_dc = 16;
    auto& pool = reactor.me_pool_[2];
    pool.scale_target = 12;
    pool.desired_generation = pool.serving_generation = 1;
    std::vector<mtdd::Runtime::Impl::MeConn*> writers;
    for (std::size_t clients : {5U, 1U, 9U, 3U}) {
        auto owned = std::make_unique<mtdd::Runtime::Impl::MeConn>();
        owned->dc = 2;
        owned->generation = 1;
        owned->state = mtdd::Runtime::Impl::MeConn::State::ready;
        owned->clients = clients;
        writers.push_back(owned.get());
        pool.conns.push_back(std::move(owned));
    }
    // No new generation: nothing changes (direct config edits stay intact).
    reactor.apply_shared_tunables();
    EXPECT_EQ(reactor.config_.me_clients_per_writer, 400U);
    // A reload publishes new values and bumps the generation.
    reactor.shared_->me_clients_per_writer.store(1500);
    reactor.shared_->me_connections_per_dc.store(2);
    reactor.shared_->tunables_generation.fetch_add(1);
    reactor.apply_shared_tunables();
    EXPECT_EQ(reactor.config_.me_clients_per_writer, 1500U);
    EXPECT_EQ(reactor.config_.me_connections_per_dc, 2U);
    EXPECT_EQ(pool.scale_target, 2U) << "target above the new cap is clamped";
    // The two least-loaded writers are scale-drained; none is closed.
    EXPECT_TRUE(writers[1]->draining && writers[1]->scale_draining);
    EXPECT_TRUE(writers[3]->draining && writers[3]->scale_draining);
    EXPECT_FALSE(writers[0]->draining);
    EXPECT_FALSE(writers[2]->draining);
    EXPECT_EQ(pool.conns.size(), 4U);
    // Applied once per generation.
    reactor.config_.me_clients_per_writer = 7;
    reactor.apply_shared_tunables();
    EXPECT_EQ(reactor.config_.me_clients_per_writer, 7U);
}

namespace {

// A handshaking client on a live socket, registered like accept_clients() does.
mtdd::Runtime::Impl::Client& add_handshaking_client(AuditReactor& test, mtdd::io::UniqueFd& peer) {
    using Impl = mtdd::Runtime::Impl;
    int sockets[2];
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) != 0) {
        throw std::runtime_error("socketpair");
    }
    peer.reset(sockets[1]);
    auto owned = std::make_unique<Impl::Client>();
    auto& client = *owned;
    client.fd.reset(sockets[0]);
    client.token = test.reactor->add_target(Impl::Target{Impl::Kind::client, &client});
    client.deadline_kind = Impl::Client::DeadlineKind::handshake;
    test.reactor->clients_.emplace(client.token, std::move(owned));
    return client;
}

std::uint64_t rejected(const mtdd::control::StatisticsSnapshot& snapshot, const char* reason) {
    const auto found = snapshot.rejected_by_reason.find(reason);
    return found == snapshot.rejected_by_reason.end() ? 0 : found->second;
}

} // namespace

TEST(MeAudit, HandshakeTimeoutAfterBudgetPauseIsReportedAsBudgetStall) {
    AuditReactor test("handshake-budget-stall");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    mtdd::io::UniqueFd peer;
    auto& client = add_handshaking_client(test, peer);
    // The client is waiting for the proxy, not silent: its reads are paused.
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->read_client(client, now);
    ASSERT_TRUE(client.budget_paused);
    EXPECT_TRUE(client.handshake_budget_stalled);
    test.reactor->on_client_deadline(client, now + test.config.handshake_timeout);

    const auto snapshot = test.stats.snapshot();
    EXPECT_EQ(rejected(snapshot, "handshake_budget_stall"), 1U);
    EXPECT_EQ(rejected(snapshot, "handshake_timeout"), 0U);
    EXPECT_EQ(snapshot.budget_refusals.at("client_read"), 1U);
    EXPECT_EQ(test.reactor->budget_handshake_stalls_, 1U);
    test.reactor->budget_used_ = 0;
}

TEST(MeAudit, SilentHandshakeTimeoutStaysAClientTimeout) {
    AuditReactor test("handshake-silent");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    mtdd::io::UniqueFd peer;
    auto& client = add_handshaking_client(test, peer);
    test.reactor->read_client(client, now);  // nothing to read, budget free
    EXPECT_FALSE(client.handshake_budget_stalled);
    test.reactor->on_client_deadline(client, now + test.config.handshake_timeout);

    const auto snapshot = test.stats.snapshot();
    EXPECT_EQ(rejected(snapshot, "handshake_timeout"), 1U);
    EXPECT_EQ(rejected(snapshot, "handshake_budget_stall"), 0U);
    EXPECT_EQ(snapshot.budget_refusals.at("client_read"), 0U);
}

TEST(MeAudit, WaitForMeTimeoutIsReportedAsMeUnavailable) {
    AuditReactor test("wait-me");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    mtdd::io::UniqueFd peer;
    auto& client = add_handshaking_client(test, peer);
    client.phase = Impl::Client::Phase::relay;
    client.deadline_kind = Impl::Client::DeadlineKind::wait_me;
    test.reactor->on_client_deadline(client, now + test.config.handshake_timeout);
    EXPECT_EQ(rejected(test.stats.snapshot(), "me_unavailable"), 1U);
    EXPECT_EQ(rejected(test.stats.snapshot(), "other"), 0U);
}

TEST(MeAudit, MeScaleUpBlockedByBudgetIsCountedAndLogged) {
    AuditReactor test("me-dial-budget");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->config_.me_connections_per_dc = 4;
    test.reactor->config_.me_clients_per_writer = 10;
    test.reactor->metadata_snapshot_ = me_metadata(1);
    auto& pool = test.reactor->me_pool_[2];
    pool.desired_generation = pool.serving_generation = 1;
    auto owned = std::make_unique<Impl::MeConn>();
    owned->dc = 2;
    owned->generation = 1;
    owned->state = Impl::MeConn::State::ready;
    owned->clients = 35;  // demand for four writers
    owned->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(owned));

    test.reactor->budget_used_ = test.reactor->config_.global_buffer_bytes;
    test.reactor->scale_me_pool(2, now);
    EXPECT_EQ(pool.conns.size(), 1U) << "no ME socket may be opened past the budget";
    EXPECT_GE(test.stats.snapshot().budget_refusals.at("me_dial"), 1U);

    testing::internal::CaptureStderr();
    test.reactor->log_budget_pressure(now);
    const std::string first = testing::internal::GetCapturedStderr();
    EXPECT_NE(first.find("relay buffer budget exhausted"), std::string::npos) << first;
    EXPECT_NE(first.find("me_connections_not_opened="), std::string::npos) << first;
    EXPECT_NE(first.find("global_buffer_bytes"), std::string::npos) << first;

    // Rate limited: new refusals inside the interval do not print again...
    test.reactor->scale_me_pool(2, now + std::chrono::seconds(1));
    testing::internal::CaptureStderr();
    test.reactor->log_budget_pressure(now + std::chrono::seconds(1));
    EXPECT_TRUE(testing::internal::GetCapturedStderr().empty());
    // ...but are reported once the interval has passed.
    testing::internal::CaptureStderr();
    test.reactor->log_budget_pressure(now + mtdd::detail::kBudgetLogInterval);
    EXPECT_FALSE(testing::internal::GetCapturedStderr().empty());
    // Nothing new: silence.
    testing::internal::CaptureStderr();
    test.reactor->log_budget_pressure(now + 3 * mtdd::detail::kBudgetLogInterval);
    EXPECT_TRUE(testing::internal::GetCapturedStderr().empty());
    test.reactor->budget_used_ = 0;
}

TEST(MeAudit, AcceptBudgetPauseCountsTransitionsNotReevaluations) {
    AuditReactor test("accept-budget");
    auto refusals = [&] { return test.stats.snapshot().budget_refusals.at("accept"); };
    ASSERT_TRUE(test.reactor->listener_.valid());
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->update_listener_interest();
    test.reactor->update_listener_interest();
    EXPECT_EQ(refusals(), 1U);
    test.reactor->budget_used_ = 0;
    test.reactor->update_listener_interest();
    test.reactor->budget_used_ = test.config.global_buffer_bytes;
    test.reactor->update_listener_interest();
    EXPECT_EQ(refusals(), 2U);
    test.reactor->budget_used_ = 0;
}

// server_hello_delay_*: a held ServerHello blocks reading, is released by its
// own deadline kind, and a client closed while it is held leaves no deadline,
// no budget and no object behind.
namespace {

mtdd::Runtime::Impl::Client& add_held_hello_client(AuditReactor& test, mtdd::io::UniqueFd& peer,
                                                   const Bytes& hello,
                                                   mtdd::Runtime::Impl::Clock::time_point due) {
    using Impl = mtdd::Runtime::Impl;
    auto& client = add_handshaking_client(test, peer);
    client.out.emplace(test.config.connection_queue_bytes);
    client.phase = Impl::Client::Phase::tls_handshake;
    client.held_server_hello = hello;
    client.deadline_kind = Impl::Client::DeadlineKind::server_hello_delay;
    test.reactor->deadlines_.set(client.token, due);
    test.reactor->reaccount(client);
    test.reactor->update_client_interest(client);
    return client;
}

int readable_bytes(int fd) {
    int pending = 0;
    if (::ioctl(fd, FIONREAD, &pending) != 0) return -1;
    return pending;
}

}  // namespace

TEST(MeAudit, HeldServerHelloStopsReadingUntilItsDeadlineReleasesIt) {
    AuditReactor test("held-hello");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    const std::size_t budget_before = test.reactor->budget_used_;
    mtdd::io::UniqueFd peer;
    Bytes hello(3000, 0x5a);
    hello[0] = 0x16;
    const auto due = now + std::chrono::milliseconds(200);
    auto& client = add_held_hello_client(test, peer, hello, due);
    const std::uint64_t token = client.token;
    EXPECT_EQ(client.armed & EPOLLIN, 0U) << "a held hello stops reading";
    EXPECT_EQ(client.armed & EPOLLOUT, 0U) << "and has nothing to write yet";
    EXPECT_GE(test.reactor->budget_used_, budget_before + hello.size());

    // Bytes the client pipelines behind its hello stay in the kernel.
    const std::array<std::uint8_t, 6> ccs{0x14, 0x03, 0x03, 0x00, 0x01, 0x01};
    ASSERT_EQ(::send(peer.get(), ccs.data(), ccs.size(), MSG_NOSIGNAL),
              static_cast<ssize_t>(ccs.size()));
    test.reactor->read_client(client, now);
    EXPECT_EQ(readable_bytes(client.fd.get()), static_cast<int>(ccs.size()));
    EXPECT_EQ(readable_bytes(peer.get()), 0);

    test.reactor->on_client_deadline(client, due);
    ASSERT_NE(test.reactor->clients_.find(token), test.reactor->clients_.end());
    EXPECT_TRUE(client.held_server_hello.empty());
    EXPECT_EQ(client.held_server_hello.capacity(), 0U);
    EXPECT_EQ(client.deadline_kind, Impl::Client::DeadlineKind::handshake);
    EXPECT_EQ(test.reactor->deadlines_.next(), due + test.config.handshake_timeout);
    EXPECT_NE(client.armed & EPOLLIN, 0U) << "reading resumes";
    Bytes received(hello.size());
    ASSERT_EQ(::recv(peer.get(), received.data(), received.size(), MSG_DONTWAIT),
              static_cast<ssize_t>(hello.size()));
    EXPECT_EQ(received, hello);
    test.reactor->close_client(token);
    EXPECT_EQ(test.reactor->budget_used_, budget_before);
}

TEST(MeAudit, ClientClosedWhileItsHelloIsHeldLeavesNothingBehind) {
    AuditReactor test("held-hello-close");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    const std::size_t budget_before = test.reactor->budget_used_;
    const std::size_t deadlines_before = test.reactor->deadlines_.size();
    mtdd::io::UniqueFd peer;
    auto& client = add_held_hello_client(test, peer, Bytes(2000, 0x16),
                                         now + std::chrono::milliseconds(500));
    const std::uint64_t token = client.token;
    EXPECT_EQ(test.reactor->deadlines_.size(), deadlines_before + 1);

    peer.reset();  // the client is gone during the delay
    test.reactor->handle_client(client, EPOLLHUP | EPOLLRDHUP, now);
    EXPECT_EQ(test.reactor->clients_.find(token), test.reactor->clients_.end());
    EXPECT_EQ(test.reactor->deadlines_.size(), deadlines_before);
    const auto due = test.reactor->deadlines_.due(now + std::chrono::hours(1));
    EXPECT_EQ(std::find(due.begin(), due.end(), token), due.end());
    EXPECT_EQ(test.reactor->budget_used_, budget_before);
}

// ---------------------------------------------------------------------------
// Process-wide ME writer cap (me_connections_per_dc_total)
// ---------------------------------------------------------------------------

namespace {

// N reactors sharing one SharedState and one Statistics, as RuntimeState
// builds them. Dials go to 127.0.0.1:1 (refused): the members stay in their
// pools in retry backoff, which is exactly the slot-holding state under test.
class CapReactors {
public:
    CapReactors(std::size_t count, std::uint32_t cap) {
        static std::uint64_t sequence = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("mtdd-me-cap-" + std::to_string(::getpid()) + "-" +
                 std::to_string(sequence++));
        std::filesystem::create_directories(path_);
        config.proxy_host = "127.0.0.1";
        config.proxy_port = 0;
        config.ad_tag.fill(1);
        config.max_frame_bytes = 4096;
        config.connection_queue_bytes = 4096;
        config.global_buffer_bytes = 1U << 20;
        config.me_connections_per_dc = 8;
        config.me_connections_per_dc_total = cap;
        config.me_config_path = path_ / "absent-me-config";
        config.me_secret_path = path_ / "absent-me-secret";
        auto opened = mtdd::control::UserStore::open((path_ / "users.json").string());
        if (!opened) throw std::runtime_error("open test store");
        store = std::make_unique<mtdd::control::UserStore>(std::move(opened).value());
        metadata = std::make_unique<mtdd::MetadataProvider>(config);
        shared = std::make_shared<mtdd::detail::SharedState>(count, config.global_buffer_bytes);
        shared->me_connections_per_dc_total.store(cap);
        for (std::size_t index = 0; index < count; ++index) {
            reactors.push_back(std::make_unique<mtdd::Runtime::Impl>(
                config, *store, stats, *metadata, barrier, shared, index, false, index == 0));
            reactors.back()->metadata_snapshot_ = me_metadata(1);
        }
    }
    ~CapReactors() {
        reactors.clear();
        metadata.reset();
        store.reset();
        std::error_code ec;
        std::filesystem::remove(path_ / "users.json", ec);
        std::filesystem::remove(path_, ec);
    }
    CapReactors(const CapReactors&) = delete;
    CapReactors& operator=(const CapReactors&) = delete;

    mtdd::Runtime::Impl& at(std::size_t index) { return *reactors.at(index); }
    std::size_t pool_size(std::size_t index) {
        auto& pools = at(index).me_pool_;
        const auto found = pools.find(2);
        return found == pools.end() ? 0 : found->second.conns.size();
    }
    // The shared counter, its statistics mirror and the per-reactor pools
    // must agree at every step: a mismatch is a leaked or double-freed slot.
    std::uint64_t slots() {
        const std::uint64_t counted = shared->me_writers_of(2);
        std::uint64_t pooled = 0;
        for (std::size_t index = 0; index < reactors.size(); ++index) {
            if (reactors[index]) pooled += pool_size(index);
        }
        EXPECT_EQ(counted, pooled) << "slot count diverged from the pools";
        EXPECT_EQ(stats.snapshot().me_dcs.at("2").writer_slots, counted)
            << "the exported gauge diverged from the cap counter";
        return counted;
    }
    std::uint64_t refusals() {
        return stats.snapshot().me_dcs.at("2").writer_cap_refusals_total;
    }

    std::filesystem::path path_;
    mtdd::Config config;
    mtdd::control::Statistics stats{100};
    mtdd::RevisionBarrier barrier;
    std::unique_ptr<mtdd::control::UserStore> store;
    std::unique_ptr<mtdd::MetadataProvider> metadata;
    std::shared_ptr<mtdd::detail::SharedState> shared;
    std::vector<std::unique_ptr<mtdd::Runtime::Impl>> reactors;
};

void want_writers(mtdd::Runtime::Impl& reactor, std::size_t target,
                  mtdd::Runtime::Impl::Time now) {
    auto& pool = reactor.me_pool_[2];
    pool.scale_target = target;
    (void)reactor.ensure_me(2, now);
}

} // namespace

TEST(MeWriterCap, CapIsSharedAcrossReactorsAndEachKeepsItsFloor) {
    CapReactors test(2, 3);
    const auto now = mtdd::Runtime::Impl::Clock::now();
    // Reactor 0: floor (exempt) plus two capped writers; the fourth is refused.
    want_writers(test.at(0), 4, now);
    EXPECT_EQ(test.pool_size(0), 3U);
    EXPECT_EQ(test.slots(), 3U);
    EXPECT_EQ(test.refusals(), 1U);
    // Reactor 1 finds the cap exhausted but still gets its floor writer.
    want_writers(test.at(1), 4, now);
    EXPECT_EQ(test.pool_size(1), 1U) << "a reactor was starved by the shared cap";
    EXPECT_EQ(test.slots(), 4U);
    EXPECT_EQ(test.refusals(), 2U);
    // Client attaches and housekeeping ticks within the retry interval neither
    // dial nor count another refusal.
    (void)test.at(1).ensure_me(2, now);
    (void)test.at(1).ensure_me(2, now + std::chrono::milliseconds(500));
    EXPECT_EQ(test.refusals(), 2U);
    EXPECT_EQ(test.pool_size(1), 1U);
    (void)test.at(1).ensure_me(2, now + mtdd::detail::kMeCapRetry);
    EXPECT_EQ(test.refusals(), 3U);

    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_writer_slots{dc=\"2\"} 4\n"), std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_writer_cap_refusals_total{dc=\"2\"} 3\n"), std::string::npos);
}

TEST(MeWriterCap, FloorsAreExemptEvenWhenTheyExceedTheCap) {
    CapReactors test(3, 1);
    const auto now = mtdd::Runtime::Impl::Clock::now();
    for (std::size_t index = 0; index < 3; ++index) want_writers(test.at(index), 2, now);
    for (std::size_t index = 0; index < 3; ++index) EXPECT_EQ(test.pool_size(index), 1U);
    EXPECT_EQ(test.slots(), 3U);
}

TEST(MeWriterCap, ZeroCapKeepsThePerReactorLimitOnly) {
    CapReactors test(2, 0);
    const auto now = mtdd::Runtime::Impl::Clock::now();
    want_writers(test.at(0), 3, now);
    want_writers(test.at(1), 3, now);
    EXPECT_EQ(test.pool_size(0), 3U);
    EXPECT_EQ(test.pool_size(1), 3U);
    EXPECT_EQ(test.slots(), 6U) << "slots are still counted without a cap";
    EXPECT_EQ(test.refusals(), 0U);
}

TEST(MeWriterCap, RetiredDrainedAndFailedWritersReturnTheirSlots) {
    CapReactors test(2, 3);
    using Impl = mtdd::Runtime::Impl;
    auto now = Impl::Clock::now();
    want_writers(test.at(0), 3, now);
    want_writers(test.at(1), 3, now);
    ASSERT_EQ(test.pool_size(0), 3U);
    ASSERT_EQ(test.pool_size(1), 1U);
    ASSERT_EQ(test.slots(), 4U);
    auto& pool = test.at(0).me_pool_[2];

    // Metadata-style drain: retired at zero clients by the reaper.
    Impl::MeConn* drained = pool.conns.back().get();
    drained->draining = true;
    drained->draining_deadline = now + std::chrono::hours(1);
    test.at(0).reap_me_pool(now);
    EXPECT_EQ(test.slots(), 3U);

    // Failure of a draining writer: it never reconnects and the reaper frees it.
    Impl::MeConn* failing = pool.conns.back().get();
    failing->draining = true;
    failing->draining_deadline = now + std::chrono::hours(1);
    failing->state = Impl::MeConn::State::connecting;
    test.at(0).fail_me(*failing, now);
    test.at(0).reap_me_pool(now);
    EXPECT_EQ(test.slots(), 2U);

    // The freed capacity is usable by the other reactor (after its retry gate).
    now += mtdd::detail::kMeCapRetry;
    (void)test.at(1).ensure_me(2, now);
    EXPECT_EQ(test.pool_size(1), 2U);
    EXPECT_EQ(test.slots(), 3U);

    // Scale-down drain: the victim leaves once its queues are empty.
    auto& other = test.at(1).me_pool_[2];
    for (auto& member : other.conns) member->state = Impl::MeConn::State::ready;
    other.scale_target = 2;
    test.at(1).config_.me_clients_per_writer = 10;
    test.at(1).scale_me_pool(2, now + std::chrono::seconds(20));
    test.at(1).scale_me_pool(2, now + std::chrono::seconds(30));
    test.at(1).scale_me_pool(2, now + std::chrono::seconds(400));
    test.at(1).reap_me_pool(now + std::chrono::seconds(401));
    EXPECT_EQ(test.pool_size(1), 1U) << "the scale-down victim was not retired";
    EXPECT_EQ(test.slots(), 2U);

    // Reactor teardown (finalize) returns every slot it held.
    test.reactors[0].reset();
    EXPECT_EQ(test.shared->me_writers_of(2), 1U);
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").writer_slots, 1U);
    test.reactors[1].reset();
    EXPECT_EQ(test.shared->me_writers_of(2), 0U);
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").writer_slots, 0U);
}

TEST(MeWriterCap, SuccessorReplacesOneForOneUnderAFullCap) {
    CapReactors test(1, 3);
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    auto& reactor = test.at(0);
    want_writers(reactor, 3, now);
    auto& pool = reactor.me_pool_[2];
    ASSERT_EQ(pool.conns.size(), 3U);
    ASSERT_EQ(test.slots(), 3U);
    // The working generation is serving; a metadata change asks for a successor.
    pool.serving_generation = pool.desired_generation;
    for (auto& member : pool.conns) {
        member->state = Impl::MeConn::State::ready;
        member->clients = 1;
    }
    reactor.advance_me_generation(2, now);
    const auto successors = static_cast<std::size_t>(std::count_if(
        pool.conns.begin(), pool.conns.end(),
        [&](const std::unique_ptr<Impl::MeConn>& member) {
            return member->generation == pool.desired_generation;
        }));
    EXPECT_EQ(successors, 3U) << "replacement stalled at the cap";
    EXPECT_EQ(test.slots(), 6U);
    EXPECT_EQ(test.refusals(), 0U);
    // Growth beyond the replaced size is capped again.
    pool.scale_target = 4;
    (void)reactor.ensure_me(2, now);
    EXPECT_EQ(test.slots(), 6U);
    EXPECT_EQ(test.refusals(), 1U);
    for (auto& member : pool.conns) member->clients = 0;
}

TEST(MeWriterCap, ReloadedCapAppliesToTheNextDial) {
    CapReactors test(1, 0);
    using Impl = mtdd::Runtime::Impl;
    auto now = Impl::Clock::now();
    auto& reactor = test.at(0);
    want_writers(reactor, 2, now);
    ASSERT_EQ(test.slots(), 2U);
    // Lowering the cap closes nothing, but blocks growth.
    test.shared->me_connections_per_dc_total.store(1);
    want_writers(reactor, 4, now);
    EXPECT_EQ(test.slots(), 2U);
    EXPECT_EQ(test.refusals(), 1U);
    // Raising it lets the pool grow at the next allowed dial.
    test.shared->me_connections_per_dc_total.store(3);
    now += mtdd::detail::kMeCapRetry;
    (void)reactor.ensure_me(2, now);
    EXPECT_EQ(test.slots(), 3U);
    // Removing it (0) lifts the gate at once.
    test.shared->me_connections_per_dc_total.store(0);
    (void)reactor.ensure_me(2, now);
    EXPECT_EQ(test.slots(), 4U);
}

// ---------------------------------------------------------------------------
// IPv6 Middle-End endpoints (me_ipv6)
// ---------------------------------------------------------------------------

namespace {

std::shared_ptr<mtdd::MeMetadata> dual_metadata() {
    auto snapshot = std::make_shared<mtdd::MeMetadata>();
    snapshot->endpoints.push_back({2, "127.0.0.1", 1});
    snapshot->endpoints.push_back({4, "127.0.0.1", 1});
    snapshot->endpoints_v6.push_back({2, "::1", 1});
    snapshot->endpoints_v6.push_back({5, "::1", 1});
    snapshot->secret.assign(128, 7);
    return snapshot;
}

using Hosts = std::vector<std::string>;

Hosts dial_hosts(mtdd::Runtime::Impl& reactor, std::int16_t dc, mtdd::Runtime::Impl::Time now) {
    std::vector<mtdd::MeEndpoint> out;
    Hosts hosts;
    if (!reactor.me_dial_candidates(dc, now, out)) return hosts;
    for (const auto& endpoint : out) hosts.push_back(endpoint.host);
    return hosts;
}

} // namespace

TEST(MeIpv6, OffIgnoresTheIpv6List) {
    AuditReactor test("v6-off");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    test.reactor->config_.me_ipv6 = mtdd::Config::MeIpv6::off;
    test.reactor->metadata_snapshot_ = dual_metadata();
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"127.0.0.1"});
    EXPECT_TRUE(dial_hosts(*test.reactor, 5, now).empty()) << "an IPv6-only DC appeared";
}

TEST(MeIpv6, AutoPrefersIpv4AndUsesIpv6OnlyWithoutIt) {
    AuditReactor test("v6-auto");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    ASSERT_EQ(test.reactor->config_.me_ipv6, mtdd::Config::MeIpv6::automatic);
    test.reactor->metadata_snapshot_ = dual_metadata();
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"127.0.0.1"});
    EXPECT_EQ(dial_hosts(*test.reactor, 4, now), Hosts{"127.0.0.1"});
    EXPECT_EQ(dial_hosts(*test.reactor, 5, now), Hosts{"::1"});
}

TEST(MeIpv6, OnPrefersIpv6AndFallsBackToIpv4WithoutIt) {
    AuditReactor test("v6-on");
    const auto now = mtdd::Runtime::Impl::Clock::now();
    test.reactor->config_.me_ipv6 = mtdd::Config::MeIpv6::on;
    test.reactor->metadata_snapshot_ = dual_metadata();
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"::1"});
    EXPECT_EQ(dial_hosts(*test.reactor, 4, now), Hosts{"127.0.0.1"});
}

TEST(MeIpv6, RepeatedIpv4FailuresMoveDialsToIpv6ForABoundedWindow) {
    AuditReactor test("v6-failover");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->metadata_snapshot_ = dual_metadata();
    auto& pool = test.reactor->me_pool_[2];
    Impl::MeConn me;
    me.dc = 2;
    me.dialed_v6 = false;
    // A success in between resets the streak.
    test.reactor->note_me_dial_result(me, false, now);
    test.reactor->note_me_dial_result(me, false, now);
    test.reactor->note_me_dial_result(me, true, now);
    test.reactor->note_me_dial_result(me, false, now);
    test.reactor->note_me_dial_result(me, false, now);
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"127.0.0.1"});
    // IPv6 outcomes never steer the IPv4 preference.
    me.dialed_v6 = true;
    test.reactor->note_me_dial_result(me, false, now);
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"127.0.0.1"});
    me.dialed_v6 = false;
    test.reactor->note_me_dial_result(me, false, now);
    EXPECT_EQ(dial_hosts(*test.reactor, 2, now), Hosts{"::1"});
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").family_fallbacks_total, 1U);
    EXPECT_EQ(pool.family_failures, 0U);
    // Late IPv4 failures inside the window do not extend it.
    test.reactor->note_me_dial_result(me, false, now + std::chrono::seconds(1));
    EXPECT_EQ(pool.family_fallback_until, now + mtdd::detail::kMeFamilyFallbackWindow);
    // The preferred family is tried again once the window ends.
    const auto later = now + mtdd::detail::kMeFamilyFallbackWindow;
    EXPECT_EQ(dial_hosts(*test.reactor, 2, later), Hosts{"127.0.0.1"});
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").family_fallbacks_total, 1U);
}

TEST(MeIpv6, FailuresWithoutTheOtherFamilyDoNotOpenAWindow) {
    AuditReactor test("v6-no-other");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->metadata_snapshot_ = dual_metadata();
    auto& pool = test.reactor->me_pool_[4];
    Impl::MeConn me;
    me.dc = 4;
    for (unsigned i = 0; i < mtdd::detail::kMeFamilyFailover * 2; ++i) {
        test.reactor->note_me_dial_result(me, false, now);
    }
    EXPECT_EQ(pool.family_fallback_until, Impl::Time{});
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("4").family_fallbacks_total, 0U);
}

TEST(MeIpv6, FailedIpv4DialsOfAPoolSwitchItsWritersToIpv6) {
    AuditReactor test("v6-dial");
    using Impl = mtdd::Runtime::Impl;
    const auto now = Impl::Clock::now();
    test.reactor->metadata_snapshot_ = dual_metadata();
    auto& pool = test.reactor->me_pool_[2];
    pool.scale_target = 1;
    Impl::MeConn* me = test.reactor->ensure_me(2, now);
    ASSERT_NE(me, nullptr);
    EXPECT_FALSE(me->dialed_v6);
    // Every failed attempt at the refused IPv4 endpoint counts, synchronous
    // (connect error) or not (fail_me while connecting/handshaking).
    for (unsigned guard = 0; pool.family_fallback_until == Impl::Time{}; ++guard) {
        ASSERT_LT(guard, 4U * mtdd::detail::kMeFamilyFailover) << "failures were not counted";
        ASSERT_FALSE(me->dialed_v6);
        if (me->state == Impl::MeConn::State::backoff) {
            test.reactor->connect_me(*me, now);
        } else {
            test.reactor->fail_me(*me, now);
        }
    }
    if (me->state != Impl::MeConn::State::backoff) test.reactor->fail_me(*me, now);
    test.reactor->connect_me(*me, now);
    EXPECT_TRUE(me->dialed_v6) << "the retry did not move to the IPv6 endpoint";
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").family_fallbacks_total, 1U);
}

namespace {

class CountingPort final : public mtdd::WebStreamPort {
public:
    std::size_t room() override { return 0; }
    void push(std::span<const std::uint8_t>) override {}
    void want_input() override { ++wakeups; }
    void closed() override { ++closes; }
    int wakeups{0};
    int closes{0};
};

}  // namespace

// The core ends a socketless WEB stream (the pipe waits in dead_pipes_ to tell
// the port), and in the same reactor iteration the gateway drops the stream
// and frees its port. The pipe must remember that, or deliver_web_events()
// calls the freed port (the SIGSEGV seen in production).
TEST(MeAudit, GatewayCloseOfAStreamTheCoreAlreadyEndedForgetsThePort) {
    AuditReactor test("pipe-close");
    CountingPort port;
    mtdd::Runtime::Impl::PipeStream pipe(*test.reactor, 4242, port);
    pipe.dead = true;  // what close_client() does when the core ends it
    pipe.close();      // drop_stream(): the gateway frees the port next
    EXPECT_TRUE(pipe.closed_by_gateway);
    EXPECT_EQ(port.closes, 0);
}

TEST(MeAudit, GatewayCloseOfALiveStreamAlsoForgetsThePort) {
    AuditReactor test("pipe-close-live");
    CountingPort port;
    // No client behind token 4243: pipe_close() finds nothing to close.
    mtdd::Runtime::Impl::PipeStream pipe(*test.reactor, 4243, port);
    pipe.close();
    EXPECT_TRUE(pipe.closed_by_gateway);
    EXPECT_EQ(port.closes, 0);
}
