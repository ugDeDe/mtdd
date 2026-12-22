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
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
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

ReadyMe make_ready_config(MiddleEndConfig cfg,
                          std::unique_ptr<MiddleEndSession::Sink> sink = std::make_unique<TestSink>(),
                          bool finish_handshake = true) {
    const auto k = keys_for(cfg);
    ReadyMe out;
    out.session = std::make_unique<MiddleEndSession>(std::move(cfg), std::move(sink));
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
    if (finish_handshake && (out.session->feed(out.handshake_answer_enc, to_me) != Status::Ok ||
                             !out.session->ready())) {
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
    explicit AuditReactor(const char* tag, std::size_t max_frame = 4096,
                          std::size_t queue_bytes = 4096, std::size_t buffer_bytes = 1U << 20) {
        static std::uint64_t sequence = 0;
        path_ = std::filesystem::temp_directory_path() /
                ("mtdd-me-audit-" + std::to_string(::getpid()) + "-" + tag + "-" +
                 std::to_string(sequence++));
        std::filesystem::create_directories(path_);
        config.proxy_host = "127.0.0.1";
        config.proxy_port = 0;
        config.ad_tag.fill(1);
        config.max_frame_bytes = max_frame;
        config.connection_queue_bytes = queue_bytes;
        config.global_buffer_bytes = buffer_bytes;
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

TEST(MeAudit, FailedMetadataRefreshIsPublishedEvenWithoutSnapshotChange) {
    AuditReactor test("metadata-error");
    for (int i = 0; i < 200 && test.metadata->failures() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_GT(test.metadata->failures(), 0U);
    test.reactor->poll_metadata(mtdd::Runtime::Impl::Clock::now());
    EXPECT_EQ(test.stats.status_snapshot().metadata_refresh_failures, 1U);
    EXPECT_NE(test.stats.prometheus_text().find("mtdd_metadata_refresh_failures_total 1\n"),
              std::string::npos);
}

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

// Requests of one reactor iteration wait in the clear at the end of fast_out;
// the flush encrypts those of all ME connections together. Each ME has to get
// one continuous stream in encode order, whatever is sent in between.
class MeSealAudit : public ::testing::Test {
protected:
    using Impl = mtdd::Runtime::Impl;
    static constexpr std::uint32_t kRequest = 0x36cef1ee;
    static constexpr std::uint32_t kClose = 0x1fcf425d;
    static constexpr std::uint32_t kPing = 0x5730a2df;
    static constexpr std::uint32_t kPong = 0x8430eaa7;

    struct Line {
        Impl::MeConn* me{nullptr};
        ReadyMe peer;
        mtdd::io::UniqueFd socket;
        std::int32_t seq{0};       // of the next frame the peer expects
        std::int32_t ping_seq{0};  // of the next frame the peer sends
        Bytes cipher;              // received, less than one block
        Bytes plain;               // decrypted, less than one frame
    };

    Line& add_line() {
        auto& line = *lines_.emplace_back(std::make_unique<Line>());
        line.me = reactor_.me_pool_[2].conns.emplace_back(std::make_unique<Impl::MeConn>()).get();
        auto& me = *line.me;
        me.dc = 2;
        me.state = Impl::MeConn::State::ready;
        line.peer = make_ready_config(me_config(), std::make_unique<Impl::MeSink>(&reactor_, &me));
        me.session = std::move(line.peer.session);
        me.out.emplace(test_.config.connection_queue_bytes);
        me.token = reactor_.add_target({Impl::Kind::me, &me});
        reactor_.me_by_token_[me.token] = &me;
        int sockets[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) != 0) {
            throw std::runtime_error("socketpair");
        }
        me.fd.reset(sockets[0]);
        line.socket.reset(sockets[1]);
        return line;
    }

    std::uint64_t add_client(Line& line) {
        const std::uint64_t token = next_token_++;
        auto client = std::make_unique<Impl::Client>();
        client->token = token;
        client->phase = Impl::Client::Phase::relay;
        client->tls.emplace(mtdd::test::ready_fake_tls());
        client->out.emplace(test_.config.connection_queue_bytes);
        reactor_.attach_to_me(*client, *line.me);
        reactor_.clients_.emplace(token, std::move(client));
        return token;
    }

    void request(std::uint64_t token, std::size_t size, std::uint8_t value) {
        auto& client = *reactor_.find_client(token);
        Bytes data(size, value);
        client.c2s_capacity += data.capacity();
        client.c2s.push_back({std::move(data), false});
        reactor_.pump_c2s(client, Impl::Clock::now());
        reactor_.enqueue_ready(client);  // as after a client read
    }

    void ping_from_peer(Line& line) {
        const Bytes frame = me_encrypted_frame(*line.peer.read_enc, line.ping_seq++,
                                               cat({le32(kPing), Bytes(8, 0x71)}));
        ASSERT_EQ(::send(line.socket.get(), frame.data(), frame.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(frame.size()));
        reactor_.handle_me(*line.me, EPOLLIN, Impl::Clock::now());
    }

    // What the peer decodes: "type:size:first payload byte" of every frame, the
    // size being the payload of a request and zero for the control frames.
    std::vector<std::string> received(Line& line) {
        std::array<std::uint8_t, 65536> chunk;
        while (true) {
            const auto got = ::recv(line.socket.get(), chunk.data(), chunk.size(), MSG_DONTWAIT);
            if (got <= 0) break;
            line.cipher.insert(line.cipher.end(), chunk.begin(), chunk.begin() + got);
        }
        const auto whole = static_cast<std::ptrdiff_t>(line.cipher.size() / 16 * 16);
        Bytes blocks(line.cipher.begin(), line.cipher.begin() + whole);
        line.cipher.erase(line.cipher.begin(), line.cipher.begin() + whole);
        line.peer.write_dec->decrypt(blocks);
        Bytes& wire = line.plain;
        wire.insert(wire.end(), blocks.begin(), blocks.end());
        const auto rd32 = [&](std::size_t at) {
            std::uint32_t value = 0;
            std::memcpy(&value, wire.data() + at, 4);
            return value;
        };
        std::vector<std::string> frames;
        std::size_t at = 0;
        while (at + 4 <= wire.size()) {
            const std::size_t length = rd32(at);
            if (length == 4) {
                at += 4;
                continue;
            }
            if (length < 16 || length > (1U << 20)) {
                frames.push_back("garbage");
                at = wire.size();
                break;
            }
            if (length > wire.size() - at) break;
            EXPECT_EQ(static_cast<std::int32_t>(rd32(at + 4)), line.seq++);
            EXPECT_EQ(rd32(at + length - 4),
                      crypto::crc32(std::span<const std::uint8_t>(wire).subspan(at, length - 4)));
            const auto type = rd32(at + 8);
            if (type == kRequest) {
                frames.push_back("request:" + std::to_string(length - 96) + ":" +
                                 std::to_string(wire[at + 92]));
            } else {
                frames.push_back(type == kClose ? "close" : type == kPing ? "ping"
                                 : type == kPong ? "pong" : "unknown");
            }
            at += length;
        }
        wire.erase(wire.begin(), wire.begin() + static_cast<std::ptrdiff_t>(at));
        return frames;
    }

    // Reads until everything the client asked for has arrived.
    std::vector<std::string> drain(Line& line, std::uint64_t token) {
        std::vector<std::string> frames;
        auto& client = *reactor_.find_client(token);
        for (int i = 0; i < 1000; ++i) {
            for (auto& frame : received(line)) frames.push_back(std::move(frame));
            if (!line.me->has_pending_out() && client.c2s.empty()) break;
            reactor_.handle_me(*line.me, EPOLLOUT, Impl::Clock::now());
            reactor_.flush_pending_me(Impl::Clock::now());
        }
        return frames;
    }

    // Flushes for as long as the reactor would go on without waiting.
    std::vector<std::string> flush_all(Line& line) {
        std::vector<std::string> frames;
        for (int i = 0; i < 20 && !reactor_.me_flush_tokens_.empty(); ++i) {
            reactor_.flush_pending_me(Impl::Clock::now());
            for (auto& frame : received(line)) frames.push_back(std::move(frame));
        }
        return frames;
    }

    void TearDown() override {
        for (auto& line : lines_) {
            reactor_.me_by_token_.erase(line->me->token);
            reactor_.remove_target(line->me->token);
        }
        reactor_.clients_by_conn_.clear();
        reactor_.clients_.clear();
        reactor_.me_pool_.clear();
    }

    AuditReactor test_{"me-seal", 1U << 20, 16384, 64U << 20};
    Impl& reactor_{*test_.reactor};
    std::vector<std::unique_ptr<Line>> lines_;
    std::uint64_t next_token_{7000};
};

TEST_F(MeSealAudit, OneFlushEncryptsTheRequestsOfAllConnections) {
    // More connections than one sealing batch.
    constexpr std::size_t kLines = mtdd::detail::kMeSealBatch + 5;
    std::vector<std::uint64_t> clients;
    for (std::size_t i = 0; i < kLines; ++i) clients.push_back(add_client(add_line()));
    for (int round = 0; round < 3; ++round) {
        std::vector<std::vector<std::string>> expected(kLines);
        for (std::size_t i = 0; i < kLines; ++i) {
            for (std::size_t n = 0; n < (i + static_cast<std::size_t>(round)) % 4; ++n) {
                const std::size_t size = 4 * (1 + (i * 131 + n * 577) % 700);
                const auto value = static_cast<std::uint8_t>(1 + i + n);
                request(clients[i], size, value);
                expected[i].push_back("request:" + std::to_string(size) + ":" + std::to_string(value));
            }
            auto& me = *lines_[i]->me;
            EXPECT_EQ(me.fast_plain, me.fast_out.size());
            EXPECT_EQ(me.fast_plain != 0, !expected[i].empty());
            EXPECT_TRUE(received(*lines_[i]).empty()) << "sent ahead of the flush";
        }
        reactor_.flush_pending_me(Impl::Clock::now());
        for (std::size_t i = 0; i < kLines; ++i) {
            EXPECT_EQ(received(*lines_[i]), expected[i]) << "connection " << i << " round " << round;
            EXPECT_EQ(lines_[i]->me->fast_plain, 0U);
            EXPECT_FALSE(lines_[i]->me->failure_deferred);
        }
    }
}

TEST_F(MeSealAudit, ControlFramesKeepTheirPlaceBehindUnsealedRequests) {
    auto& line = add_line();
    auto& me = *line.me;
    const auto a = add_client(line);
    const auto b = add_client(line);
    std::vector<std::string> expected;

    request(a, 400, 1);
    ASSERT_NE(me.fast_plain, 0U);
    ping_from_peer(line);  // answered at once, together with the request before it
    expected = {"request:400:1", "pong"};
    EXPECT_EQ(received(line), expected);
    EXPECT_EQ(me.fast_plain, 0U);

    request(a, 80, 2);
    reactor_.send_me_ping(me, Impl::Clock::now());
    expected = {"request:80:2", "ping"};
    EXPECT_EQ(received(line), expected);

    request(a, 200, 7);
    reactor_.handle_me(me, EPOLLOUT, Impl::Clock::now());  // written ahead of the flush
    expected = {"request:200:7"};
    EXPECT_EQ(received(line), expected);

    request(a, 12, 3);
    request(b, 160, 4);
    reactor_.close_client(b);
    request(a, 4, 5);
    EXPECT_EQ(me.fast_plain, me.fast_out.size()) << "a close does not force encryption";
    EXPECT_TRUE(received(line).empty());
    reactor_.flush_pending_me(Impl::Clock::now());
    expected = {"request:12:3", "request:160:4", "close", "request:4:5"};
    EXPECT_EQ(received(line), expected);
    EXPECT_FALSE(me.failure_deferred);
}

TEST_F(MeSealAudit, RequestsThatDoNotFitWaitForTheFlushAndKeepTheirOrder) {
    auto& line = add_line();
    auto& me = *line.me;
    const auto client = add_client(line);
    std::vector<std::string> expected;
    for (std::uint8_t i = 1; i <= 8; ++i) {
        request(client, 3000, i);
        expected.push_back("request:3000:" + std::to_string(i));
    }
    // fast_out holds 16 KiB. The rest is not encrypted on its own.
    EXPECT_EQ(me.fast_plain, me.fast_out.size());
    EXPECT_GT(me.fast_plain, 4U * 3000U);
    EXPECT_LE(me.fast_plain, me.out->max_bytes());
    EXPECT_TRUE(me.frames.empty());
    EXPECT_FALSE(reactor_.find_client(client)->c2s.empty());
    ping_from_peer(line);  // its answer takes the place behind the first five
    expected.insert(expected.begin() + 5, "pong");
    EXPECT_EQ(drain(line, client), expected);
    EXPECT_FALSE(me.failure_deferred);
}

TEST_F(MeSealAudit, ALargeRequestKeepsItsTurnWhenTheConnectionIsFull) {
    auto& line = add_line();
    std::vector<std::uint64_t> clients;
    for (int i = 0; i < 6; ++i) clients.push_back(add_client(line));
    request(clients[0], 12000, 1);  // fills fast_out: everything below waits
    request(clients[1], 8000, 2);
    request(clients[2], 12000, 3);
    request(clients[3], 5000, 4);
    request(clients[4], 12000, 5);
    request(clients[5], 5000, 6);
    ASSERT_EQ(line.me->ready_clients.size(), 5U);
    const std::vector<std::string> expected{"request:12000:1", "request:8000:2", "request:12000:3",
                                            "request:5000:4",  "request:12000:5", "request:5000:6"};
    EXPECT_EQ(flush_all(line), expected);
}

TEST_F(MeSealAudit, ClientsOfAFullConnectionTakeTurns) {
    auto& line = add_line();
    const auto a = add_client(line);
    const auto b = add_client(line);
    for (std::uint8_t i = 1; i <= 6; ++i) request(a, 6000, i);  // fast_out holds two
    for (std::uint8_t i = 11; i <= 16; ++i) request(b, 6000, i);
    std::vector<std::string> expected;
    for (const int i : {1, 2, 3, 4, 11, 12, 5, 6, 13, 14, 15, 16}) {
        expected.push_back("request:6000:" + std::to_string(i));
    }
    EXPECT_EQ(flush_all(line), expected);
}

TEST_F(MeSealAudit, FlushGoesOnWithoutSleepingWhileTheSocketTakesMore) {
    auto& line = add_line();
    const auto client = add_client(line);
    std::vector<std::string> expected;
    for (std::uint8_t i = 1; i <= 20; ++i) {
        request(client, 12000, i);  // one per round
        expected.push_back("request:12000:" + std::to_string(i));
    }
    std::vector<std::string> got;
    int flushes = 0;
    for (; flushes < 20 && !reactor_.me_flush_tokens_.empty(); ++flushes) {
        EXPECT_EQ(reactor_.wait_timeout_ms(Impl::Clock::now()), 0);
        reactor_.flush_pending_me(Impl::Clock::now());
        for (auto& frame : received(line)) got.push_back(std::move(frame));
    }
    EXPECT_EQ(got, expected);
    // The first flush writes five requests, every later one four.
    EXPECT_EQ(flushes, 5) << "a flush must not hold the reactor until a client is drained";
    EXPECT_TRUE(line.me->ready_clients.empty());
}

TEST_F(MeSealAudit, BlockedSocketTakesNewRequestsBehindTheUnsentTail) {
    auto& line = add_line();
    const int small = 4096;
    ASSERT_EQ(::setsockopt(line.me->fd.get(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);
    const auto client = add_client(line);
    std::vector<std::string> expected, got;
    for (std::uint8_t i = 1; i <= 60; ++i) {
        const std::size_t size = 4U * (100U + 37U * i);
        request(client, size, i);
        expected.push_back("request:" + std::to_string(size) + ":" + std::to_string(i));
        if (i % 2 == 0) reactor_.flush_pending_me(Impl::Clock::now());
        // The peer reads less often than the proxy writes.
        if (i % 7 != 0) continue;
        EXPECT_TRUE(line.me->has_pending_out());
        for (auto& frame : drain(line, client)) got.push_back(std::move(frame));
    }
    for (auto& frame : drain(line, client)) got.push_back(std::move(frame));
    EXPECT_EQ(got, expected);
    EXPECT_FALSE(line.me->failure_deferred);
}

TEST_F(MeSealAudit, RequestsThatCannotBeSealedAreNeverSent) {
    auto& good = add_line();
    auto& bad = add_line();
    const auto a = add_client(good);
    const auto b = add_client(bad);
    request(a, 64, 1);
    request(b, 64, 2);
    bad.me->fast_plain -= 16;
    reactor_.flush_pending_me(Impl::Clock::now());
    EXPECT_EQ(received(good), std::vector<std::string>{"request:64:1"});
    EXPECT_FALSE(good.me->failure_deferred);
    EXPECT_TRUE(bad.me->failure_deferred);
    EXPECT_TRUE(received(bad).empty());
    reactor_.process_deferred();
    EXPECT_NE(bad.me->state, Impl::MeConn::State::ready);
    EXPECT_EQ(bad.me->fast_plain, 0U);
    EXPECT_TRUE(bad.me->fast_out.empty());
    EXPECT_TRUE(received(bad).empty());
    EXPECT_EQ(reactor_.find_client(b), nullptr);
    EXPECT_NE(reactor_.find_client(a), nullptr);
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

enum class ClosingSocket {
    writable, queued, large_queued, large_staged, fragmented_large, separate_close,
    blocked, partial, hard_error
};

class MeLogicalCloseAudit : public ::testing::TestWithParam<ClosingSocket> {};

TEST_P(MeLogicalCloseAudit, FlushesAcceptedAnswerIfWritableAndClosesOnlyItsClient) {
    using Impl = mtdd::Runtime::Impl;
    const auto kind = GetParam();
    const bool large = kind != ClosingSocket::writable && kind != ClosingSocket::queued;
    const bool fragmented = kind == ClosingSocket::fragmented_large;
    const bool separate = kind == ClosingSocket::separate_close;
    constexpr std::size_t kLargeAnswer = mtdd::detail::kS2cBatchFlushBytes;
    const auto queue_bytes = kind == ClosingSocket::large_staged ? 32U * 1024U
                             : separate ? 96U * 1024U : 256U * 1024U;
    AuditReactor test("me-answer-close", 1U << 20, queue_bytes, 16U << 20);
    auto& reactor = *test.reactor;
    reactor.s2c_pad_random_ = [](std::span<std::uint8_t> bytes) { std::fill(bytes.begin(), bytes.end(), 0); };
    auto& pool = reactor.me_pool_[-2];
    auto& me = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    auto handshake = make_ready_config(me_config(), std::make_unique<Impl::MeSink>(&reactor, &me));
    me.session = std::move(handshake.session);
    int upstream[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, upstream), 0);
    me.fd.reset(upstream[0]);
    mtdd::io::UniqueFd upstream_peer(upstream[1]);
    const int roomy_buffer = 512 * 1024;
    ASSERT_EQ(::setsockopt(upstream_peer.get(), SOL_SOCKET, SO_SNDBUF, &roomy_buffer,
                           sizeof(roomy_buffer)), 0);

    const auto add_client = [&](std::uint64_t token, int fd) {
        auto client = std::make_unique<Impl::Client>();
        client->token = token;
        client->fd.reset(fd);
        client->phase = Impl::Client::Phase::relay;
        client->tls.emplace(mtdd::test::ready_fake_tls());
        client->out.emplace(test.config.connection_queue_bytes);
        reactor.attach_to_me(*client, me);
        return reactor.clients_.emplace(token, std::move(client)).first->second.get();
    };
    int closing_pair[2];
    if (fragmented) {
        // The default TCP send buffer can hold the full answer on loopback.
        // SO_SNDBUF is capped too low for this on AF_UNIX on a stock Linux host.
        mtdd::io::UniqueFd listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(listener.valid());
        sockaddr_in bound{};
        bound.sin_family = AF_INET;
        bound.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ASSERT_EQ(::bind(listener.get(), reinterpret_cast<const sockaddr*>(&bound), sizeof(bound)), 0);
        ASSERT_EQ(::listen(listener.get(), 1), 0);
        socklen_t address_size = sizeof(bound);
        ASSERT_EQ(::getsockname(listener.get(), reinterpret_cast<sockaddr*>(&bound), &address_size), 0);
        mtdd::io::UniqueFd peer(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
        ASSERT_TRUE(peer.valid());
        ASSERT_EQ(::connect(peer.get(), reinterpret_cast<const sockaddr*>(&bound), sizeof(bound)), 0);
        const timeval read_timeout{1, 0};
        ASSERT_EQ(::setsockopt(peer.get(), SOL_SOCKET, SO_RCVTIMEO, &read_timeout, sizeof(read_timeout)), 0);
        closing_pair[0] = ::accept4(listener.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        ASSERT_GE(closing_pair[0], 0);
        closing_pair[1] = peer.release();
    } else {
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, closing_pair), 0);
    }
    mtdd::io::UniqueFd closing_peer(closing_pair[1]);
    constexpr std::uint64_t closing_token = 101;
    auto& closing_client = *add_client(closing_token, closing_pair[0]);
    const auto closing_id = closing_client.conn_id;
    const bool blocked = kind == ClosingSocket::blocked;
    const bool partial = kind == ClosingSocket::partial;
    const bool hard_error = kind == ClosingSocket::hard_error;
    const bool queued = kind == ClosingSocket::queued;
    const Bytes earlier_answer{0x51, 0x52, 0x53, 0x54};
    const auto now = Impl::Clock::now();
    if (queued) {
        reactor.deliver_payload(me, closing_id, earlier_answer, now);
        ASSERT_TRUE(reactor.finish_s2c_batch(closing_client, false, now));
        ASSERT_FALSE(closing_client.out->empty());
    }
    std::size_t prefilled = 0;
    if (!fragmented) {
        const int send_buffer = blocked || partial ? 4096 : roomy_buffer;
        ASSERT_EQ(::setsockopt(closing_pair[0], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)), 0);
    }
    if (blocked) {
        std::array<std::uint8_t, 1024> filler{};
        for (std::size_t i = 0; i < 32; ++i) {
            const auto sent = ::send(closing_pair[0], filler.data(), filler.size(), MSG_NOSIGNAL);
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            ASSERT_GT(sent, 0);
            prefilled += static_cast<std::size_t>(sent);
        }
        ASSERT_GT(prefilled, 0U);
        ASSERT_LT(prefilled, 32 * filler.size()) << "the test socket did not fill";
    }
    if (hard_error) closing_peer.reset();
    int sibling_pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sibling_pair), 0);
    mtdd::io::UniqueFd sibling_peer(sibling_pair[1]);
    constexpr std::uint64_t sibling_token = 102;
    const auto sibling_id = add_client(sibling_token, sibling_pair[0])->conn_id;

    auto& cipher = *handshake.read_enc;
    const Bytes answer{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
    const auto proxy_answer = [&](std::int32_t seq, const auto& id, const Bytes& payload) {
        return me_encrypted_frame(cipher, seq,
                                  cat({le32(0x4403da0dU), le32(0),
                                       Bytes(id.begin(), id.end()), payload}));
    };
    // The full-size, valid ME answer crosses the staging threshold, so it
    // enters out (and possibly s2c_wire) before CLOSE is dispatched in this read.
    const Bytes large_answer(fragmented ? 512U * 1024U : kLargeAnswer, 0x6a);
    std::int32_t seq = 0;
    const auto preceding = large ? proxy_answer(seq++, closing_id, large_answer) : Bytes{};
    const auto first = separate ? Bytes{} : proxy_answer(seq++, closing_id, answer);
    const auto close = me_encrypted_frame(cipher, seq++, cat({le32(0x5eb634a2U),
                                                         Bytes(closing_id.begin(), closing_id.end())}));
    const Bytes sibling_answer{0x10, 0x20, 0x30, 0x40};
    const auto late = proxy_answer(seq++, closing_id, sibling_answer);
    const auto next = proxy_answer(seq, sibling_id, sibling_answer);
    const auto send_me = [&](std::span<const std::uint8_t> bytes) {
        ASSERT_EQ(::send(upstream_peer.get(), bytes.data(), bytes.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(bytes.size()));
        reactor.handle_me(me, EPOLLIN, now);
    };
    const auto wire = cat({preceding, first, close, late, next});
    if (fragmented) {
        const auto bytes = std::span<const std::uint8_t>(wire);
        constexpr auto kRead = mtdd::detail::kMeReadBatch;
        ASSERT_GT(preceding.size(), 2 * kRead);
        send_me(bytes.first(kRead));
        send_me(bytes.subspan(kRead, kRead));
        ASSERT_EQ(me.ans_delivered, 0U) << "the answer must still be in ME reassembly";
        send_me(bytes.subspan(2 * kRead));
    } else if (separate) {
        const auto bytes = std::span<const std::uint8_t>(wire);
        send_me(bytes.first(preceding.size()));
        ASSERT_EQ(me.ans_delivered, 1U);
        ASSERT_FALSE(closing_client.out->empty());
        ASSERT_LT(closing_client.ensure_burst().s2c_offset, closing_client.ensure_burst().s2c_wire.size());
        ASSERT_FALSE(closing_client.in_s2c_batch);
        ASSERT_TRUE(reactor.s2c_batch_tokens_.empty());
        send_me(bytes.subspan(preceding.size()));
    } else {
        ASSERT_LT(wire.size(), mtdd::detail::kMeReadBatch);
        send_me(wire);
    }
    reactor.process_deferred();
    ASSERT_EQ(me.rx_bytes, wire.size());

    const auto expect_answers = [](int fd, std::initializer_list<Bytes> expected, bool tcp = false) {
        Bytes wire_bytes(1U << 20);
        std::size_t size = 0;
        while (size < wire_bytes.size()) {
            const auto received = ::recv(fd, wire_bytes.data() + size, wire_bytes.size() - size,
                                         tcp ? 0 : MSG_DONTWAIT);
            if (received == 0 || (received < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
                break;
            }
            ASSERT_GT(received, 0);
            size += static_cast<std::size_t>(received);
        }
        ASSERT_GT(size, 5U) << "expected the complete answer before EOF";
        auto records = std::span<std::uint8_t>(wire_bytes).first(size);
        auto decryptor = mtdd::test::fake_tls_client_decryptor();
        TransportDecoder decoder({ProtoTag::Secure, wire_bytes.size()});
        std::vector<TransportDecoder::Message> messages;
        while (!records.empty()) {
            ASSERT_GE(records.size(), 5U);
            EXPECT_EQ(records[0], 0x17);
            const auto body_size = (static_cast<std::size_t>(records[3]) << 8) | records[4];
            ASSERT_LE(body_size, records.size() - 5) << "truncated TLS record";
            auto body = records.subspan(5, body_size);
            decryptor.apply(body);
            ASSERT_NE(decoder.feed(body, messages), Status::ProtocolError);
            records = records.subspan(5 + body_size);
        }
        ASSERT_EQ(decoder.buffered(), 0U) << "truncated transport frame";
        ASSERT_EQ(messages.size(), expected.size());
        std::size_t index = 0;
        for (const auto& payload : expected) EXPECT_EQ(messages[index++].data, payload);
    };
    if (blocked) {
        Bytes pending(prefilled + 64);
        ASSERT_EQ(::recv(closing_peer.get(), pending.data(), pending.size(), MSG_DONTWAIT),
                  static_cast<ssize_t>(prefilled));
    } else if (partial) {
        Bytes pending(kLargeAnswer);
        const auto written = ::recv(closing_peer.get(), pending.data(), pending.size(), MSG_DONTWAIT);
        ASSERT_GT(written, 0);
        EXPECT_LT(written, static_cast<ssize_t>(kLargeAnswer));
    } else if (separate) {
        expect_answers(closing_peer.get(), {large_answer});
    } else if (large && !hard_error) {
        expect_answers(closing_peer.get(), {large_answer, answer}, fragmented);
    } else if (queued) {
        expect_answers(closing_peer.get(), {earlier_answer, answer});
    } else if (!hard_error) {
        expect_answers(closing_peer.get(), {answer});
    }
    std::uint8_t byte{};
    if (!hard_error) {
        EXPECT_EQ(::recv(closing_peer.get(), &byte, 1, MSG_DONTWAIT), 0);
    }
    expect_answers(sibling_peer.get(), {sibling_answer});
    EXPECT_EQ(reactor.clients_.count(closing_token), 0U);
    EXPECT_EQ(reactor.clients_.count(sibling_token), 1U);
    EXPECT_EQ(me.clients, 1U);
    EXPECT_EQ(me.state, Impl::MeConn::State::ready);
    EXPECT_EQ(me.ans_delivered, (large && !separate) || queued ? 3U : 2U);
    EXPECT_EQ(me.ans_dropped_other, 1U);
}

INSTANTIATE_TEST_SUITE_P(Downstream, MeLogicalCloseAudit,
                         ::testing::Values(ClosingSocket::writable, ClosingSocket::queued,
                                           ClosingSocket::large_queued, ClosingSocket::large_staged,
                                           ClosingSocket::fragmented_large, ClosingSocket::separate_close,
                                           ClosingSocket::blocked, ClosingSocket::partial,
                                           ClosingSocket::hard_error),
                         [](const auto& test) {
                             switch (test.param) {
                                 case ClosingSocket::writable: return "Writable";
                                 case ClosingSocket::queued: return "Queued";
                                 case ClosingSocket::large_queued: return "LargeQueued";
                                 case ClosingSocket::large_staged: return "LargeStaged";
                                 case ClosingSocket::fragmented_large: return "FragmentedLarge";
                                 case ClosingSocket::separate_close: return "SeparateClose";
                                 case ClosingSocket::blocked: return "Blocked";
                                 case ClosingSocket::partial: return "Partial";
                                 case ClosingSocket::hard_error: return "HardError";
                             }
                             return "Unknown";
                         });

TEST(MeAudit, MeLogicalCloseCannotCloseAClientOwnedByAnotherWriter) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("me-foreign-close");
    auto& reactor = *test.reactor;
    auto& pool = reactor.me_pool_[-2];
    auto& owner = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    auto& foreign = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    constexpr std::uint64_t token = 101;
    auto client = std::make_unique<Impl::Client>();
    client->token = token;
    client->phase = Impl::Client::Phase::relay;
    reactor.attach_to_me(*client, owner);
    const auto id = client->conn_id;
    reactor.clients_.emplace(token, std::move(client));

    Impl::MeSink sink(&reactor, &foreign);
    sink.on_remote_close(id);
    reactor.process_deferred();

    EXPECT_EQ(reactor.clients_.count(token), 1U);
    EXPECT_EQ(reactor.clients_by_conn_.count(id), 1U);
    EXPECT_EQ(owner.clients, 1U);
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

TEST(MeAudit, DownstreamBurstPreservesWireAcrossShortReaderPause) {
    using Impl = mtdd::Runtime::Impl;
    constexpr std::size_t queue = 256U << 10;
    constexpr std::size_t maximum = 2U << 20;
    AuditReactor test("short-pause", maximum, queue, 64U << 20);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client client;
    client.token = 8601;
    client.phase = Impl::Client::Phase::relay;
    client.out.emplace(queue);
    client.me = &me;
    ASSERT_EQ(client.out->append(Bytes(queue, 0xab)), mtdd::io::AppendStatus::ok);
    // Keep an already consumed prefix, as after a short socket write.
    client.ensure_burst().s2c_wire.assign(maximum + 80, 0x11);
    client.ensure_burst().s2c_offset = 80;
    test.reactor->reaccount(client);
    const auto now = Impl::Clock::now();
    for (unsigned index = 0; index < 8; ++index) {
        client.ensure_burst().s2c_batch.assign(64U << 10, static_cast<std::uint8_t>(index + 2));
        ASSERT_TRUE(test.reactor->finish_s2c_batch(client, false, now)) << index;
    }
    ASSERT_FALSE(client.close_requested);
    ASSERT_EQ(client.ensure_burst().s2c_offset, 0U);
    ASSERT_EQ(client.ensure_burst().s2c_wire.size(), maximum + (512U << 10));
    EXPECT_EQ(client.out->bytes(), queue);
    EXPECT_TRUE(std::all_of(client.ensure_burst().s2c_wire.begin(), client.ensure_burst().s2c_wire.begin() + maximum,
                            [](auto x) { return x == 0x11; }));
    for (unsigned index = 0; index < 8; ++index) {
        auto first = client.ensure_burst().s2c_wire.begin() + maximum + (index << 16);
        EXPECT_TRUE(std::all_of(first, first + (64U << 10),
                                [index](auto x) { return x == index + 2; }));
    }
    EXPECT_GE(test.reactor->budget_used_, client.ensure_burst().s2c_wire.capacity() + queue);
    EXPECT_LT(test.reactor->budget_used_, test.config.global_buffer_bytes / 2);
    client.me = nullptr;
}

TEST(MeAudit, DownstreamBurstIsBoundedAndDisallowsPausedOrUnboundClients) {
    using Impl = mtdd::Runtime::Impl;
    constexpr std::size_t queue = 256U << 10;
    constexpr std::size_t normal = (2U << 20) + 4096;
    AuditReactor test("burst-bound", normal - 4096, queue, 48U << 20);
    auto& reactor = *test.reactor;
    Impl::MeConn me;
    me.dc = 2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client client;
    client.out.emplace(queue);
    client.ensure_burst().s2c_wire.assign(normal, 0x11);
    const Bytes spill(1, 0xab);
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.me = &me;
    client.metrics = test.stats.user("paused");
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.phase = Impl::Client::Phase::relay;
    client.rate_pause_s2c = true;
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.rate_pause_s2c = false;
    client.budget_paused = true;
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.budget_paused = false;
    client.close_requested = true;
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.close_requested = false;
    client.chop_left = 1;
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    client.chop_left = 0;
    EXPECT_FALSE(client.me_output_burst);
    ASSERT_EQ(client.ensure_burst().s2c_wire.size(), normal);
    ASSERT_TRUE(reactor.queue_me_tail(client, Bytes(3 * queue, 0x23)));
    EXPECT_TRUE(client.me_output_burst);
    client.metrics = test.stats.user("overflow");
    EXPECT_FALSE(reactor.queue_me_tail(client, spill));
    EXPECT_EQ(client.ensure_burst().s2c_wire.size(), normal + 3 * queue);
    client.ensure_burst().s2c_offset = 100;
    ASSERT_TRUE(reactor.queue_me_tail(client, Bytes(100, 0x56)));
    EXPECT_EQ(client.ensure_burst().s2c_wire.size(), normal + 3 * queue);
    EXPECT_EQ(client.ensure_burst().s2c_offset, 0U);
    EXPECT_EQ(client.ensure_burst().s2c_wire.back(), 0x56);
    EXPECT_FALSE(reactor.push_client_wire(client, spill, false));
    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"2\",event=\"burst_entered\"} 1\n"), std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"2\",event=\"limit_rejected\"} 6\n"), std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"2\",reason=\"admission_ineligible\"} 4\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"2\",reason=\"rate_paused\"} 1\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"2\",reason=\"no_progress\"} 1\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_user_me_output_total{user=\"paused\",event=\"limit_rejected\"} 5\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_user_me_output_total{user=\"paused\",event=\"rate_paused_rejected\"} 1\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_user_me_output_total{user=\"overflow\",event=\"limit_rejected\"} 1\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_user_me_output_total{user=\"overflow\",event=\"rate_paused_rejected\"} 0\n"),
              std::string::npos);
    client.me = nullptr;
}

TEST(MeAudit, WritableMediaClientSendsOneReadWithoutCopyingIntoTheQueue) {
    using Impl = mtdd::Runtime::Impl;
    constexpr auto block = mtdd::detail::kMeReadBatch;
    AuditReactor test("media-send", 2U << 20, block, 64U << 20);
    auto& reactor = *test.reactor;
    auto& me = *reactor.me_pool_[-2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    me.session = std::move(make_ready().session);
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    mtdd::io::UniqueFd peer(pair[1]);
    auto& client = *(reactor.clients_[101] = std::make_unique<Impl::Client>());
    client.token = 101;
    client.fd.reset(pair[0]);
    client.phase = Impl::Client::Phase::relay;
    client.tls.emplace(mtdd::test::ready_fake_tls());
    client.out.emplace(block);
    reactor.attach_to_me(client, me);
    const int roomy = 512 * 1024;
    ASSERT_EQ(::setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &roomy, sizeof(roomy)), 0);
    const auto now = Impl::Clock::now();
    reactor.deliver_payload(me, client.conn_id, Bytes(block, 0x52), now);
    ASSERT_TRUE(client.out->empty());
    ASSERT_GT(client.ensure_burst().s2c_batch.size(), block);
    EXPECT_GE(client.accounted, client.ensure_burst().s2c_batch.capacity());
    const Bytes expected(client.ensure_burst().s2c_batch.begin(), client.ensure_burst().s2c_batch.end());
    reactor.flush_s2c_batches(now);
    ASSERT_TRUE(reactor.clients_.contains(101));
    Bytes received(expected.size());
    const auto n = ::recv(peer.get(), received.data(), received.size(), MSG_DONTWAIT);
    ASSERT_GT(n, 0);
    EXPECT_TRUE(std::equal(received.begin(), received.begin() + n, expected.begin()));
    EXPECT_EQ(client.out->bytes() + client.ensure_burst().s2c_wire.size() - client.ensure_burst().s2c_offset,
              expected.size() - static_cast<std::size_t>(n));
}

TEST(MeAudit, MediaDirectBatchRespectsNormalQueueLimitWhenMaxFrameIsSmall) {
    using Impl = mtdd::Runtime::Impl;
    constexpr auto block = mtdd::detail::kMeReadBatch;
    // max_frame_bytes is below kMeReadBatch, so queue_me_tail()'s normal limit
    // equals connection_queue_bytes (256 KiB) with no +4096 frame headroom.
    AuditReactor test("media-normal-bound", 128U << 10, block, 64U << 20);
    auto& reactor = *test.reactor;
    auto& me = *reactor.me_pool_[-2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    me.session = std::move(make_ready().session);
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    mtdd::io::UniqueFd peer(pair[1]);
    auto& client = *(reactor.clients_[102] = std::make_unique<Impl::Client>());
    client.token = 102;
    client.fd.reset(pair[0]);
    client.phase = Impl::Client::Phase::relay;
    client.tls.emplace(mtdd::test::ready_fake_tls());
    client.out.emplace(block);
    reactor.attach_to_me(client, me);
    // Fill the socket send buffer so flush_s2c_batches() hits EAGAIN and falls
    // back to queue_me_tail().
    const Bytes filler(64U << 10, 0xaa);
    while (::send(pair[0], filler.data(), filler.size(), MSG_DONTWAIT) > 0) {}
    const auto now = Impl::Clock::now();
    for (int i = 0; i < 4; ++i) {
        reactor.deliver_payload(me, client.conn_id, Bytes(64U << 10, static_cast<std::uint8_t>(0x30 + i)), now);
    }
    reactor.flush_s2c_batches(now);
    EXPECT_FALSE(client.close_requested);
    EXPECT_TRUE(reactor.clients_.contains(102));
}

TEST(MeAudit, FramedMediaBlocksAreReusedWithinTheWorkerPoolBudget) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("media-pool", 2U << 20, 256U << 10, 64U << 20);
    auto& reactor = *test.reactor;
    Impl::Client client;
    const auto baseline = reactor.shared_bytes();
    constexpr std::size_t framed = (64U << 10) + 80;
    client.ensure_burst().s2c_batch.resize(framed);
    const auto capacity = client.ensure_burst().s2c_batch.capacity();
    reactor.release_s2c_batch(client);
    ASSERT_EQ(reactor.shared_bytes(), baseline + capacity);
    reactor.acquire_s2c_batch(client);
    EXPECT_TRUE(client.s2c_batch_empty());
    EXPECT_EQ(client.ensure_burst().s2c_batch.capacity(), capacity);
    EXPECT_EQ(reactor.shared_bytes(), baseline);
    for (unsigned i = 0; i < 80; ++i) {
        client.ensure_burst().s2c_batch.resize(framed);
        reactor.release_s2c_batch(client);
    }
    EXPECT_LE(reactor.shared_bytes() - baseline, 4U << 20);
}

TEST(MeAudit, DownstreamBurstChargesLiveBatchAndOnlyBudgetsNewCapacityOnce) {
    using Impl = mtdd::Runtime::Impl;
    constexpr std::size_t normal = (2U << 20) + 4096;
    constexpr std::size_t queue = 256U << 10;
    AuditReactor test("burst-ram", normal - 4096, queue, 64U << 20);
    auto& r = *test.reactor;
    Impl::MeConn me;
    me.dc = -4;
    me.state = Impl::MeConn::State::ready;
    Impl::Client client;
    client.phase = Impl::Client::Phase::relay;
    client.me = &me;
    client.out.emplace(queue);
    client.ensure_burst().s2c_wire.assign(normal, 0x13);
    r.reaccount_shared();
    r.reaccount(client);
    constexpr auto ceiling = 32U << 20;
    // End the request with a newly grown transient batch. Its memory has
    // to count before budgeting a replacement for the existing vector.
    r.budget_used_ = ceiling - (normal + 3 * queue) - 1024;
    client.ensure_burst().s2c_batch.assign(8192, 0x38);
    EXPECT_FALSE(r.queue_me_tail(client, client.ensure_burst().s2c_batch));
    EXPECT_FALSE(client.me_output_burst);
    EXPECT_EQ(client.ensure_burst().s2c_wire.size(), normal);
    EXPECT_GE(r.budget_used_, ceiling - (normal + 3 * queue) + 7168);
    r.budget_used_ -= (1U << 20);
    ASSERT_TRUE(r.queue_me_tail(client, client.ensure_burst().s2c_batch));
    const auto capacity = client.ensure_burst().s2c_wire.capacity();
    r.budget_used_ = ceiling - 1;
    EXPECT_TRUE(r.queue_me_tail(client, client.ensure_burst().s2c_batch));
    EXPECT_EQ(client.ensure_burst().s2c_wire.capacity(), capacity);
    r.budget_used_ = ceiling;
    EXPECT_FALSE(r.queue_me_tail(client, client.ensure_burst().s2c_batch));
    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"-4\",event=\"budget_rejected\"} 2\n"),
              std::string::npos);
    client.me = nullptr;
}

TEST(MeAudit, DownstreamBurstActuallyDrainsAfterEagainAndReleasesCapacity) {
    using Impl = mtdd::Runtime::Impl;
    constexpr std::size_t queue = 32U << 10;
    constexpr std::size_t normal = (256U << 10) + 4096;
    AuditReactor test("reader-resumes", normal - 4096, queue, 32U << 20);
    auto& r = *test.reactor;
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    mtdd::io::UniqueFd reader(pair[1]);
    Impl::Client c;
    c.phase = Impl::Client::Phase::relay;
    c.fd.reset(pair[0]);
    const int buf = 8192;
    ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &buf, sizeof(buf)), 0);
    c.me = &me;
    c.out.emplace(queue);
    Bytes expected(queue, 0x1a);
    ASSERT_EQ(c.out->append(expected), mtdd::io::AppendStatus::ok);
    c.ensure_burst().s2c_wire.assign(normal, 0x26);
    expected.insert(expected.end(), normal, 0x26);
    ASSERT_TRUE(r.queue_me_tail(c, Bytes(queue, 0x37)));
    expected.insert(expected.end(), queue, 0x37);
    ASSERT_TRUE(c.me_output_burst);
    const auto high = r.budget_used_;
    for (int i = 0; i < 10; ++i) r.pump_client_out(c, Impl::Clock::now());
    ASSERT_TRUE(c.me_output_burst);
    ASSERT_TRUE(r.client_wants_write(c));
    Bytes actual;
    std::array<std::uint8_t, 32768> buf_read{};
    for (int i = 0; i < 512 && actual.size() < expected.size(); ++i) {
        const auto n = ::recv(reader.get(), buf_read.data(), buf_read.size(), MSG_DONTWAIT);
        ASSERT_TRUE(n > 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));
        if (n > 0) actual.insert(actual.end(), buf_read.begin(), buf_read.begin() + n);
        r.pump_client_out(c, Impl::Clock::now());
    }
    EXPECT_EQ(actual, expected);
    EXPECT_FALSE(r.client_wants_write(c));
    EXPECT_FALSE(c.me_output_burst);
    EXPECT_EQ(c.burst ? c.burst->s2c_wire.capacity() : 0U, 0U);
    EXPECT_LT(r.budget_used_, high);
    EXPECT_NE(test.stats.prometheus_text().find(
        "mtdd_me_output_total{dc=\"-2\",event=\"burst_drained\"} 1\n"), std::string::npos);
    c.me = nullptr;
}

constexpr std::size_t kProgressQueue = 256U << 10;
constexpr std::size_t kProgressNormal = (2U << 20) + 4096;
constexpr std::size_t kProgressBurst = kProgressNormal + 3 * kProgressQueue;
constexpr std::size_t kProgressLimit = (5U << 20) + (16U << 10) - kProgressQueue;

void prepare_progress_burst(mtdd::Runtime::Impl& reactor, mtdd::Runtime::Impl::Client& client,
                            mtdd::Runtime::Impl::MeConn& me, mtdd::io::UniqueFd& reader) {
    reactor.config_.me_output_progress = true;
    using Impl = mtdd::Runtime::Impl;
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    reader.reset(pair[1]);
    client.fd.reset(pair[0]);
    client.me = &me;
    client.phase = Impl::Client::Phase::relay;
    client.out.emplace(kProgressQueue);
    ASSERT_EQ(client.out->append(Bytes(kProgressQueue, 0x11)), mtdd::io::AppendStatus::ok);
    client.ensure_burst().s2c_wire.assign(kProgressNormal, 0x22);
    ASSERT_TRUE(reactor.queue_me_tail(client, Bytes(kProgressBurst - kProgressNormal, 0x33)));
    ASSERT_EQ(client.ensure_burst().s2c_wire.size(), kProgressBurst);
}

TEST(MeAudit, ProgressingDownstreamKeepsTheFullBoundedBurstInOrder) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("progressing-burst", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));
    const Bytes spill(1, 0x66);
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    const auto before = Impl::Clock::now();
    r.pump_client_out(c, now - std::chrono::milliseconds{100});
    ASSERT_GE(c.ensure_burst().me_output_progress_at, before);
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_bytes : 0U, 0U);
    EXPECT_FALSE(r.queue_me_tail(c, Bytes(kProgressNormal + 1, 0x44)));
    const Bytes body(kProgressNormal, 0x44);
    ASSERT_TRUE(r.queue_me_tail(c, body));
    const Bytes tail(kProgressLimit - kProgressBurst - body.size(), 0x55);
    ASSERT_TRUE(r.queue_me_tail(c, tail));
    EXPECT_EQ(c.ensure_burst().s2c_wire.size(), kProgressLimit);
    EXPECT_EQ(c.ensure_burst().s2c_wire.capacity(), kProgressLimit);
    EXPECT_EQ(r.me_output_extra_staging_bytes_, kProgressLimit - kProgressBurst);
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    const auto queued_metrics = test.stats.prometheus_text();
    EXPECT_NE(queued_metrics.find("mtdd_me_output_total{dc=\"-2\",event=\"limit_rejected\"} 3\n"),
              std::string::npos);
    EXPECT_NE(queued_metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"answer_too_large\"} 1\n"),
              std::string::npos);
    EXPECT_NE(queued_metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"staging_limit\"} 1\n"),
              std::string::npos);
    EXPECT_NE(queued_metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"no_progress\"} 1\n"),
              std::string::npos);
    EXPECT_NE(queued_metrics.find("mtdd_me_output_extension_total{dc=\"-2\",event=\"entered\"} 1\n"),
              std::string::npos);
    EXPECT_NE(queued_metrics.find("mtdd_me_output_extension_total{dc=\"-2\",event=\"drained\"} 0\n"),
              std::string::npos);
    const auto high = r.budget_used_;

    Bytes expected(kProgressQueue, 0x11);
    expected.insert(expected.end(), kProgressNormal, 0x22);
    expected.insert(expected.end(), kProgressBurst - kProgressNormal, 0x33);
    expected.insert(expected.end(), body.begin(), body.end());
    expected.insert(expected.end(), tail.begin(), tail.end());
    Bytes actual;
    actual.reserve(expected.size());
    std::array<std::uint8_t, 32768> chunk{};
    for (int attempt = 0; attempt < 512 && actual.size() < expected.size(); ++attempt) {
        const auto n = ::recv(reader.get(), chunk.data(), chunk.size(), MSG_DONTWAIT);
        ASSERT_TRUE(n > 0 || (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)));
        if (n > 0) actual.insert(actual.end(), chunk.begin(), chunk.begin() + n);
        r.pump_client_out(c, now);
    }
    ASSERT_EQ(actual.size(), expected.size());
    EXPECT_TRUE(actual == expected);
    EXPECT_FALSE(c.me_output_burst);
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_at : Impl::Time{}, Impl::Time{});
    EXPECT_EQ(c.burst ? c.burst->s2c_wire.capacity() : 0U, 0U);
    EXPECT_EQ(r.me_output_extra_staging_bytes_, 0U);
    EXPECT_LT(r.budget_used_, high);
    EXPECT_NE(test.stats.prometheus_text().find(
        "mtdd_me_output_extension_total{dc=\"-2\",event=\"drained\"} 1\n"), std::string::npos);
}

TEST(MeAudit, ExtendedDownstreamCountsReacquiringStagingOnceUntilTheSocketDrains) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("progressing-reacquire", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));
    const Bytes spill(1, 0x66);
    r.pump_client_out(c, now);
    ASSERT_TRUE(r.queue_me_tail(c, spill));

    // Model a nearly empty staged tail and block the socket while the last
    // staged byte can still be transferred into the ordinary queue.
    const Bytes pad(4096, 0x17);
    while (::send(c.fd.get(), pad.data(), pad.size(), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    c.ensure_burst().s2c_offset = c.ensure_burst().s2c_wire.size() - 1;
    r.pump_client_out(c, now);
    ASSERT_EQ(c.burst ? c.burst->s2c_wire.capacity() : 0U, 0U);
    ASSERT_EQ(r.me_output_extra_staging_bytes_, 0U);
    ASSERT_TRUE(r.client_wants_write(c));
    EXPECT_NE(test.stats.prometheus_text().find(
        "mtdd_me_output_extension_total{dc=\"-2\",event=\"drained\"} 0\n"), std::string::npos);

    // A second accumulation in the same still-pending burst may acquire
    // staging again, while its original entry count must remain one.
    c.ensure_burst().s2c_wire.assign(kProgressNormal, 0x77);
    ASSERT_TRUE(r.queue_me_tail(c, Bytes(kProgressBurst - kProgressNormal, 0x88)));
    r.note_me_output_progress(c, 32U << 10, Impl::Clock::now());
    ASSERT_TRUE(r.queue_me_tail(c, spill));
    EXPECT_GT(r.me_output_extra_staging_bytes_, 0U);
    EXPECT_NE(test.stats.prometheus_text().find(
        "mtdd_me_output_extension_total{dc=\"-2\",event=\"entered\"} 1\n"), std::string::npos);
}

TEST(MeAudit, ExtendedDownstreamCountsOnlyCompleteRemoteCloseWrites) {
    using Impl = mtdd::Runtime::Impl;
    for (const auto& [full, has_batch] : {std::pair{true, true}, std::pair{false, true},
                                          std::pair{false, false}}) {
        SCOPED_TRACE(::testing::Message() << "full=" << full << ", has_batch=" << has_batch);
        Impl::MeConn me;
        AuditReactor test("progressing-terminal", kProgressNormal - 4096, kProgressQueue, 64U << 20);
        auto& r = *test.reactor;
        const auto now = Impl::Clock::now();
        r.poll_users(now);
        me.dc = -2;
        me.state = Impl::MeConn::State::ready;
        auto client = std::make_unique<Impl::Client>();
        auto& c = *client;
        mtdd::io::UniqueFd reader;
        ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));

        const int sndbuf = 256 << 10;
        ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)), 0);
        const Bytes spill(1, 0x66);
        r.pump_client_out(c, now);
        ASSERT_TRUE(r.queue_me_tail(c, spill));
        c.ensure_burst().s2c_offset = c.ensure_burst().s2c_wire.size() - 1024;
        if (has_batch) c.ensure_burst().s2c_batch.assign(512, 0x88);
        if (!full) {
            const Bytes pad(4096, 0x17);
            while (::send(c.fd.get(), pad.data(), pad.size(), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
            ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
        }
        c.close_reason = mtdd::control::RelayCloseReason::remote_close;
        constexpr std::uint64_t token = 9376;
        c.token = token;
        me.link_client(c);
        r.clients_.emplace(token, std::move(client));
        r.defer_close(token);
        ASSERT_TRUE(r.finish_s2c_batch(c, true, now));
        EXPECT_EQ(c.me_output_burst, !full);
        EXPECT_TRUE(c.s2c_batch_empty());
        if (!full) {
            // Handle the already-ready EPOLLOUT before deferred close. Only
            // the retained staging and ordinary queue can be written now.
            std::array<std::uint8_t, 32768> chunk{};
            for (int attempt = 0; attempt < 16 && r.client_wants_write(c); ++attempt) {
                while (::recv(reader.get(), chunk.data(), chunk.size(), MSG_DONTWAIT) > 0) {}
                ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
                r.pump_client_out(c, now);
            }
            EXPECT_FALSE(r.client_wants_write(c));
            EXPECT_FALSE(c.me_output_burst);
            EXPECT_TRUE(c.deferred);
        }
        r.close_client(token);
        const auto metrics = test.stats.prometheus_text();
        EXPECT_NE(metrics.find("mtdd_me_output_extension_total{dc=\"-2\",event=\"entered\"} 1\n"),
                  std::string::npos);
        EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"-2\",event=\"burst_drained\"} 1\n"),
                  std::string::npos);
        EXPECT_NE(metrics.find(std::string("mtdd_me_output_extension_total{dc=\"-2\",event=\"drained\"} ") +
                               (full || !has_batch ? "1\n" : "0\n")), std::string::npos);
    }
}

TEST(MeAudit, RejectedMeBatchCannotCountAsExtendedDrainBeforeDeferredClose) {
    using Impl = mtdd::Runtime::Impl;
    constexpr std::size_t queue = 48U << 10;
    constexpr std::size_t max_frame = 32U << 10;
    AuditReactor test("progressing-rejected-batch", max_frame, queue, 128U << 20);
    auto& r = *test.reactor;
    r.config_.me_output_progress = true;
    r.poll_users(Impl::Clock::now());
    if (!r.epoll_.valid()) r.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(r.epoll_.valid());

    auto& me = *r.me_pool_[-2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    me.out.emplace(queue);
    auto upstream = make_ready_config(me_config(max_frame), std::make_unique<Impl::MeSink>(&r, &me));
    me.session = std::move(upstream.session);
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    me.fd.reset(pair[0]);
    mtdd::io::UniqueFd writer(pair[1]);
    me.token = r.add_target({Impl::Kind::me, &me});
    r.update_me_interest(me);

    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    auto client = std::make_unique<Impl::Client>();
    auto& c = *client;
    c.fd.reset(pair[0]);
    mtdd::io::UniqueFd reader(pair[1]);
    c.phase = Impl::Client::Phase::relay;
    c.tls.emplace(mtdd::test::ready_fake_tls());
    c.out.emplace(queue);
    c.token = r.add_target({Impl::Kind::client, &c});
    const auto token = c.token;
    r.attach_to_me(c, me);
    r.clients_.emplace(token, std::move(client));

    ASSERT_EQ(c.out->append(Bytes(queue, 0x11)), mtdd::io::AppendStatus::ok);
    c.ensure_burst().s2c_wire.assign(queue, 0x22);
    ASSERT_TRUE(r.queue_me_tail(c, Bytes(queue / 2, 0x33)));
    r.pump_client_out(c);
    ASSERT_TRUE(r.queue_me_tail(c, Bytes(1, 0x44)));
    ASSERT_TRUE(c.me_output_extended_burst);
    r.pump_client_out(c);
    ASSERT_LT(c.ensure_burst().s2c_wire.size() - c.ensure_burst().s2c_offset, queue);

    // Move the final staged bytes into out while the kernel socket is full.
    // The extension's staging is now gone but its burst is still pending.
    std::array<std::uint8_t, 32768> chunk{};
    while (::send(c.fd.get(), chunk.data(), chunk.size(), MSG_NOSIGNAL) > 0) {}
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    r.pump_client_out(c);
    ASSERT_TRUE(c.s2c_wire_empty());
    ASSERT_FALSE(c.out->empty());
    ASSERT_EQ(r.me_output_extra_staging_bytes_, 0U);
    const auto retained = c.out->bytes();
    // Drop the writable event left ready by the earlier, unblocked pumps.
    r.set_interest(token, c.fd.get(), c.armed, 0);
    r.update_client_interest(c);

    // Two legitimate ME frames form one oversized batch. Make ME readable,
    // then make the client writable and dispatch the two events in that order.
    const Bytes payload(27U << 10, 0x55);
    const auto reply = cat({le32(0x4403da0dU), le32(0), Bytes(c.conn_id.begin(), c.conn_id.end()), payload});
    Bytes wire;
    for (std::int32_t seq = 0; seq < 2; ++seq) {
        const auto frame = me_encrypted_frame(*upstream.read_enc, seq, reply);
        wire.insert(wire.end(), frame.begin(), frame.end());
    }
    ASSERT_EQ(::send(writer.get(), wire.data(), wire.size(), MSG_NOSIGNAL), static_cast<ssize_t>(wire.size()));
    while (::recv(reader.get(), chunk.data(), chunk.size(), MSG_DONTWAIT) > 0) {}
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);

    std::array<epoll_event, 2> events{};
    ASSERT_EQ(::epoll_wait(r.epoll_.get(), events.data(), static_cast<int>(events.size()), 100), 2);
    if (events.front().data.u64 == token) std::swap(events.front(), events.back());
    ASSERT_EQ(events.front().data.u64, me.token);
    ASSERT_NE(events.front().events & EPOLLIN, 0U);
    ASSERT_EQ(events.back().data.u64, token);
    ASSERT_NE(events.back().events & EPOLLOUT, 0U);
    const auto now = Impl::Clock::now();
    r.handle_event(*r.find_target(me.token), events.front().events, now);
    ASSERT_EQ(me.ans_received, 2U);
    ASSERT_TRUE(c.deferred);
    ASSERT_EQ(c.close_reason, mtdd::control::RelayCloseReason::backpressure);
    ASSERT_TRUE(c.s2c_batch_empty());
    ASSERT_EQ(c.out->bytes(), retained);
    r.handle_event(*r.find_target(token), events.back().events, now);
    EXPECT_FALSE(r.client_wants_write(c));
    std::size_t written = 0;
    for (ssize_t n; (n = ::recv(reader.get(), chunk.data(), chunk.size(), MSG_DONTWAIT)) > 0;) {
        written += static_cast<std::size_t>(n);
    }
    EXPECT_EQ(written, retained);
    r.process_deferred();
    EXPECT_EQ(r.clients_.count(token), 0U);

    using Extension = mtdd::control::MeOutputExtensionEvent;
    const auto counts = test.stats.me_snapshot().me_dcs.at("-2").output_extension_events;
    EXPECT_EQ(counts[static_cast<std::size_t>(Extension::entered)], 1U);
    EXPECT_EQ(counts[static_cast<std::size_t>(Extension::drained)], 0U);
}

TEST(MeAudit, BlockedDownstreamCannotRenewAOneTimeSocketWrite) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("progressing-stall", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    r.poll_users(Impl::Clock::now());
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));

    // An already full socket does not provide any evidence of progress.
    const int sndbuf = 8192;
    ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)), 0);
    std::array<std::uint8_t, 32768> padding{};
    while (::send(c.fd.get(), padding.data(), padding.size(), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
    ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
    const Bytes spill(2 * mtdd::detail::kWriteBatch + 1, 0x66);
    const auto blocked = Impl::Clock::now();
    r.pump_client_out(c, blocked);
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_at : Impl::Time{}, Impl::Time{});
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_bytes : 0U, 0U);
    EXPECT_FALSE(r.queue_me_tail(c, spill));

    // A real short write does not qualify by itself.
    ASSERT_GT(::recv(reader.get(), padding.data(), padding.size(), MSG_DONTWAIT), 0);
    const auto before = Impl::Clock::now();
    r.pump_client_out(c);
    ASSERT_EQ(c.ensure_burst().me_output_progress_at, Impl::Time{});
    EXPECT_GE(c.ensure_burst().me_output_progress_started_at, before);
    EXPECT_LE(c.ensure_burst().me_output_progress_started_at, Impl::Clock::now());
    ASSERT_GT(c.ensure_burst().me_output_progress_bytes, 0U);
    ASSERT_LT(c.ensure_burst().me_output_progress_bytes, 32U << 10);
    EXPECT_FALSE(r.queue_me_tail(c, spill));

    // Open the window for one qualifying write, then leave it full.
    ASSERT_GT(::recv(reader.get(), padding.data(), padding.size(), MSG_DONTWAIT), 0);
    const int larger_sndbuf = 65536;
    ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &larger_sndbuf,
                           sizeof(larger_sndbuf)), 0);
    r.pump_client_out(c, blocked);
    ASSERT_NE(c.ensure_burst().me_output_progress_at, Impl::Time{});
    ASSERT_TRUE(r.queue_me_tail(c, spill));
    ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf)), 0);
    c.ensure_burst().me_output_progress_at -= std::chrono::milliseconds{51};
    const auto stale = c.ensure_burst().me_output_progress_at;
    r.pump_client_out(c, blocked);
    EXPECT_EQ(c.ensure_burst().me_output_progress_at, stale);
    EXPECT_GT(c.ensure_burst().s2c_wire.size() - c.ensure_burst().s2c_offset, kProgressBurst);
    EXPECT_FALSE(r.queue_me_tail(c, Bytes(1, 0x77)));
    EXPECT_EQ(r.me_output_extra_staging_bytes_, kProgressLimit - kProgressBurst);
    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"-2\",event=\"limit_rejected\"} 3\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"no_progress\"} 2\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"progress_expired\"} 1\n"),
              std::string::npos);
}

TEST(MeAudit, DownstreamProgressMustFitInOneFiftyMillisecondWindow) {
    using Impl = mtdd::Runtime::Impl;
    using namespace std::chrono_literals;
    AuditReactor test("progressing-window", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));
    const Bytes spill(1, 0x66);

    // Consecutive short writes can all be less than 50 ms apart without
    // providing 32 KiB in any one window.
    for (int i = 0; i < 40; ++i) {
        r.note_me_output_progress(c, 1024, now - 2s + i * 45ms);
    }
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_at : Impl::Time{}, Impl::Time{});
    EXPECT_FALSE(r.queue_me_tail(c, spill));

    const auto first = Impl::Clock::now() - 2ms;
    r.note_me_output_progress(c, 16U << 10, first);
    r.note_me_output_progress(c, 16U << 10, first + 1ms);
    ASSERT_EQ(c.ensure_burst().me_output_progress_at, first);
    r.note_me_output_progress(c, 1024, first + 2ms);
    EXPECT_EQ(c.ensure_burst().me_output_progress_at, first);
    EXPECT_EQ(c.ensure_burst().me_output_progress_bytes, 1024U);
    ASSERT_TRUE(r.queue_me_tail(c, spill));

    // Age just the completed group. A newer partial write cannot renew it.
    c.ensure_burst().me_output_progress_at -= 51ms;
    EXPECT_FALSE(r.queue_me_tail(c, spill));

    r.note_me_output_progress(c, 32U << 10, Impl::Clock::now());
    ASSERT_NE(c.ensure_burst().me_output_progress_at, Impl::Time{});
    r.note_me_output_progress(c, 16U << 10, Impl::Clock::now());
    r.shared_->set_shaping({});
    r.note_me_output_progress(c, 16U << 10, Impl::Clock::now());
    EXPECT_EQ(c.burst ? c.burst->me_output_progress_at : Impl::Time{}, Impl::Time{});
    EXPECT_EQ(c.ensure_burst().me_output_progress_bytes, 16U << 10);
    EXPECT_FALSE(r.queue_me_tail(c, spill));
}

TEST(MeAudit, ExtendedDownstreamCompactsOnlyAfterDrainingAQuarterOfItsCapacity) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("progressing-compaction", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));
    const Bytes body(kProgressNormal, 0x44);
    const Bytes tail(kProgressLimit - kProgressBurst - body.size(), 0x55);
    const Bytes page(4096, 0x66);
    r.pump_client_out(c, now);
    ASSERT_TRUE(r.queue_me_tail(c, body));
    ASSERT_TRUE(r.queue_me_tail(c, tail));
    ASSERT_EQ(c.ensure_burst().s2c_wire.size(), kProgressLimit);
    ASSERT_EQ(c.ensure_burst().s2c_wire.capacity(), kProgressLimit);

    c.ensure_burst().s2c_offset = page.size();
    EXPECT_FALSE(r.queue_me_tail(c, page));
    EXPECT_EQ(c.ensure_burst().s2c_offset, page.size());
    EXPECT_EQ(c.ensure_burst().s2c_wire.size(), kProgressLimit);
    c.ensure_burst().s2c_offset = kProgressLimit / 4;
    ASSERT_TRUE(r.queue_me_tail(c, page));
    EXPECT_EQ(c.ensure_burst().s2c_offset, 0U);
    EXPECT_EQ(c.ensure_burst().s2c_wire.size(), kProgressLimit - kProgressLimit / 4 + page.size());
    EXPECT_EQ(c.ensure_burst().s2c_wire.back(), 0x66);

    // At physical exhaustion, the ordinary queue can still compact when
    // the remaining bytes fit. The normal path never needs fresh progress.
    c.ensure_burst().s2c_wire.resize(kProgressLimit);
    c.ensure_burst().s2c_offset = kProgressLimit - kProgressNormal + page.size();
    c.ensure_burst().me_output_progress_at -= std::chrono::milliseconds{51};
    c.rate_pause_s2c = true;
    ASSERT_TRUE(r.queue_me_tail(c, page));
    EXPECT_EQ(c.ensure_burst().s2c_offset, 0U);
    EXPECT_EQ(c.ensure_burst().s2c_wire.size(), kProgressNormal);

    c.ensure_burst().s2c_offset = page.size();
    ASSERT_TRUE(r.queue_me_tail(c, page));
    EXPECT_EQ(c.ensure_burst().s2c_offset, page.size());
    EXPECT_EQ(c.ensure_burst().s2c_wire.size(), kProgressNormal + page.size());
    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_output_total{dc=\"-2\",event=\"limit_rejected\"} 1\n"),
              std::string::npos);
    EXPECT_NE(metrics.find("mtdd_me_output_limit_rejected_total{dc=\"-2\",reason=\"compaction\"} 1\n"),
              std::string::npos);
}

TEST(MeAudit, ProgressDoesNotBypassPolicyOrTheReactorMemoryBoundary) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("progressing-gates", kProgressNormal - 4096, kProgressQueue, 64U << 20);
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    Impl::MeConn me;
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, c, me, reader));
    r.pump_client_out(c, now);
    ASSERT_NE(c.ensure_burst().me_output_progress_at, Impl::Time{});
    const Bytes spill(1, 0x66);
    const auto check_gate = [&](auto setter) {
        setter(true);
        EXPECT_FALSE(r.queue_me_tail(c, spill));
        setter(false);
    };
    check_gate([&](bool v) { c.rate_pause_c2s = v; });
    check_gate([&](bool v) { c.rate_pause_s2c = v; });
    check_gate([&](bool v) { c.budget_paused = v; });
    check_gate([&](bool v) { c.me_output_policy_changed = v; });
    check_gate([&](bool v) { c.close_requested = v; });
    check_gate([&](bool v) { c.policy_tracked = v; });
    check_gate([&](bool v) { c.has_user_rate_limit = v; });
    check_gate([&](bool v) { me.budget_paused = v; });
    c.ensure_rate().rate_down = 1;
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    c.ensure_rate().rate_down = 0;
    mtdd::control::CreateUserRequest profile;
    profile.name = "progress-test";
    ASSERT_TRUE(test.store->create_user(profile));
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    r.poll_users(now);
    EXPECT_FALSE(r.queue_me_tail(c, spill));

    mtdd::ShapingConfig shaping;
    shaping.media_download.total_kbps = 1;
    r.shared_->set_shaping(shaping);
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    r.shared_->set_shaping({});
    EXPECT_FALSE(r.queue_me_tail(c, spill));
    r.pump_client_out(c, now);
    // The second flush moved bytes out of staging. Refill to its old cap.
    ASSERT_TRUE(r.queue_me_tail(c, Bytes(c.ensure_burst().s2c_offset, 0x77)));
    ASSERT_EQ(c.ensure_burst().s2c_wire.size() - c.ensure_burst().s2c_offset, kProgressBurst);

    // A replacement counts in full while the old vector and newly encoded
    // batch are still live. The net increase would fit here.
    const auto budget_before = r.budget_used_;
    const auto ceiling = test.config.global_buffer_bytes / 2;
    c.ensure_burst().s2c_batch.assign(8192, 0x88);
    r.budget_used_ = ceiling - kProgressLimit - 4096;
    EXPECT_FALSE(r.queue_me_tail(c, c.ensure_burst().s2c_batch));
    EXPECT_EQ(c.ensure_burst().s2c_wire.capacity(), kProgressBurst);
    EXPECT_EQ(r.me_output_extra_staging_bytes_, 0U);
    r.budget_used_ = budget_before + c.ensure_burst().s2c_batch.capacity();

    ASSERT_TRUE(r.queue_me_tail(c, c.ensure_burst().s2c_batch));
    Impl::Client sibling;
    mtdd::io::UniqueFd sibling_reader;
    ASSERT_NO_FATAL_FAILURE(prepare_progress_burst(r, sibling, me, sibling_reader));
    r.pump_client_out(sibling, now);
    ASSERT_NE(sibling.ensure_burst().me_output_progress_at, Impl::Time{});
    EXPECT_FALSE(r.queue_me_tail(sibling, spill));
    auto owned = std::make_unique<Impl::Client>(std::move(c));
    owned->token = 9375;
    me.link_client(*owned);
    const auto token = owned->token;
    r.clients_.emplace(token, std::move(owned));
    r.close_client(token);
    EXPECT_EQ(r.me_output_extra_staging_bytes_, 0U);
    EXPECT_TRUE(r.queue_me_tail(sibling, spill));
}

constexpr std::size_t kLargeMeWrite = 256U << 10;

void connect_me_output_test(mtdd::Runtime::Impl::Client& client, mtdd::io::UniqueFd& reader,
                            mtdd::Runtime::Impl::MeConn& me, int receive_buffer = 0) {
    using Impl = mtdd::Runtime::Impl;
    auto listener = mtdd::io::listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    sockaddr_in bound{};
    socklen_t address_size = sizeof(bound);
    ASSERT_EQ(::getsockname(listener.fd.get(), reinterpret_cast<sockaddr*>(&bound), &address_size), 0);
    reader.reset(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(reader.valid());
    const timeval read_timeout{1, 0};
    ASSERT_EQ(::setsockopt(reader.get(), SOL_SOCKET, SO_RCVTIMEO, &read_timeout,
                           sizeof(read_timeout)), 0);
    if (receive_buffer != 0) {
        ASSERT_EQ(::setsockopt(reader.get(), SOL_SOCKET, SO_RCVBUF, &receive_buffer,
                               sizeof(receive_buffer)), 0);
    }
    ASSERT_EQ(::connect(reader.get(), reinterpret_cast<const sockaddr*>(&bound), address_size), 0);
    client.fd.reset(::accept4(listener.fd.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    ASSERT_TRUE(client.fd.valid());
    me.dc = -2;
    client.me = &me;
    client.phase = Impl::Client::Phase::relay;
    client.out.emplace(2 * kLargeMeWrite);
}

TEST(MeAudit, LargeMeFlushKeepsFifoAcrossTheScheduledPumpAndOnlyQueuesInTheDecoder) {
    using Impl = mtdd::Runtime::Impl;
    constexpr auto regular = mtdd::detail::kWriteBatch;
    AuditReactor test("large-me-fifo", 2 * kLargeMeWrite, kLargeMeWrite, 16U << 20);
    auto& r = *test.reactor;
    r.wait_round_ = 1;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(connect_me_output_test(c, reader, me));
    c.out.emplace(kLargeMeWrite);
    const Bytes first(regular, 0x11);
    const auto expected = cat({first, Bytes(2 * regular, 0x22), Bytes(4 * regular, 0x33)});
    ASSERT_EQ(c.out->append(first), mtdd::io::AppendStatus::ok);
    c.ensure_burst().s2c_batch.assign(expected.begin() + regular, expected.end());
    const auto now = Impl::Clock::now();
    ASSERT_TRUE(r.finish_s2c_batch(c, false, now));
    std::uint8_t probe{};
    ASSERT_EQ(::recv(reader.get(), &probe, 1, MSG_DONTWAIT), -1);
    ASSERT_EQ(errno, EAGAIN);
    EXPECT_EQ(c.out->bytes(), kLargeMeWrite);
    EXPECT_EQ(r.large_me_flushes_, 0U);
    Bytes actual(expected.size());
    std::size_t offset = 0;
    for (const auto bytes : {kLargeMeWrite, regular, regular, regular}) {
        r.pump_client_out(c, now);
        ASSERT_EQ(::recv(reader.get(), actual.data() + offset, bytes, MSG_WAITALL),
                  static_cast<ssize_t>(bytes));
        offset += bytes;
    }
    EXPECT_EQ(actual, expected);
    EXPECT_EQ(c.out->max_bytes(), kLargeMeWrite);
    EXPECT_EQ(r.large_me_flushes_, 1U);
    EXPECT_EQ(c.last_activity, now);
    EXPECT_FALSE(r.client_wants_write(c));
}

TEST(MeAudit, LargeMeFlushFallsBackAfterTheSocketOrWorkerQuotaAndRenewsNextRound) {
    using Impl = mtdd::Runtime::Impl;
    constexpr auto regular = mtdd::detail::kWriteBatch;
    AuditReactor test("large-me-quota");
    auto& r = *test.reactor;
    r.wait_round_ = 1;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    std::array<Impl::Client, 5> clients;
    std::array<mtdd::io::UniqueFd, 5> readers;
    const Bytes data(2 * kLargeMeWrite, 0x41);
    for (std::size_t index = 0; index < clients.size(); ++index) {
        auto& c = clients[index];
        ASSERT_NO_FATAL_FAILURE(connect_me_output_test(c, readers[index], me));
        ASSERT_EQ(c.out->append(data), mtdd::io::AppendStatus::ok);
        const auto result = r.flush_client_out(c);
        EXPECT_EQ(result.status, mtdd::io::FlushStatus::budget_exhausted);
        EXPECT_EQ(result.bytes_written, index < 4 ? kLargeMeWrite : regular);
        if (index == 0) {
            EXPECT_EQ(r.flush_client_out(c).bytes_written, regular);
        }
    }
    EXPECT_EQ(r.large_me_flushes_, 4U);
    auto& last = clients.back();
    ++r.wait_round_;
    EXPECT_EQ(r.flush_client_out(last).bytes_written, kLargeMeWrite);
    EXPECT_EQ(r.large_me_flushes_, 1U);
}

TEST(MeAudit, LargeMeFlushKeepsOtherRoutesPausesAndLiveShapingAtTheRegularBudget) {
    using Impl = mtdd::Runtime::Impl;
    constexpr auto regular = mtdd::detail::kWriteBatch;
    AuditReactor test("large-me-gates");
    auto& r = *test.reactor;
    r.wait_round_ = 1;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    Impl::Client c;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(connect_me_output_test(c, reader, me));
    const auto regular_flush = [&](std::size_t queued) {
        c.out->clear();
        ASSERT_EQ(c.out->append(Bytes(queued, 0x41)), mtdd::io::AppendStatus::ok);
        EXPECT_EQ(r.flush_client_out(c).bytes_written, regular);
        Bytes actual(regular);
        EXPECT_EQ(::recv(reader.get(), actual.data(), actual.size(), MSG_WAITALL),
                  static_cast<ssize_t>(actual.size()));
        EXPECT_EQ(c.last_large_me_flush_round(), 0U);
    };
    ASSERT_NO_FATAL_FAILURE(regular_flush(regular + regular / 2));
    const auto check_gate = [&](auto setter) {
        setter(true);
        ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
        setter(false);
    };
    check_gate([&](bool v) { c.web_stream = v; });
    check_gate([&](bool v) { c.draining = v; });
    check_gate([&](bool v) { c.fin_pending = v; });
    check_gate([&](bool v) { c.read_eof = v; });
    check_gate([&](bool v) { c.close_requested = v; });
    check_gate([&](bool v) { c.budget_paused = v; });
    check_gate([&](bool v) { c.c2s_backpressured = v; });
    check_gate([&](bool v) { c.rate_pause_c2s = v; });
    check_gate([&](bool v) { c.rate_pause_s2c = v; });
    check_gate([&](bool v) { c.has_user_rate_limit = v; });
    check_gate([&](bool v) { me.budget_paused = v; });
    check_gate([&](bool v) { me.failure_deferred = v; });
    c.route = Impl::Client::Route::direct;
    ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
    c.route = Impl::Client::Route::me;
    me.dc = 2;
    ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
    me.dc = -2;
    c.phase = Impl::Client::Phase::tls_handshake;
    ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
    c.phase = Impl::Client::Phase::relay;
    c.ensure_rate().rate_down = 100000;
    ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
    c.ensure_rate().rate_down = 0;
    c.media[1] = true;
    mtdd::ShapingConfig shaping;
    shaping.media_download.total_kbps = 1000;
    r.shared_->set_shaping(shaping);
    ASSERT_NE(r.shaping_revision_, r.shared_->media_shaping_revision.load());
    ASSERT_NO_FATAL_FAILURE(regular_flush(kLargeMeWrite));
    EXPECT_EQ(r.large_me_flushes_, 0U);
}

constexpr std::uint64_t kProfileRate = 16U << 20;

void connect_profiled_me_output_test(AuditReactor& test, mtdd::Runtime::Impl::Client& client,
                                     mtdd::io::UniqueFd& reader,
                                     mtdd::Runtime::Impl::MeConn& me,
                                     const mtdd::control::UserRecord& user) {
    ASSERT_NO_FATAL_FAILURE(connect_me_output_test(client, reader, me));
    auto& r = *test.reactor;
    if (!me.session) me.session = std::move(make_ready().session);
    client.user_name = user.name;
    client.tls.emplace(mtdd::test::ready_fake_tls());
    ASSERT_TRUE(r.admit_user(client, user, mtdd::Runtime::Impl::Clock::now()));
    r.assign_media_classes(client, me.dc);
    r.attach_to_me(client, me);
}

TEST(MeAudit, LargeProfiledMeFlushUsesExistingSlotsAndDoesNotChargeAgain) {
    using Impl = mtdd::Runtime::Impl;
    using RateClass = mtdd::control::UserMetrics::RateClass;
    constexpr auto regular = mtdd::detail::kWriteBatch;
    for (const bool upload_only : {true, false}) {
        SCOPED_TRACE(upload_only);
        Impl::MeConn me;
        me.state = Impl::MeConn::State::ready;
        AuditReactor test("large-profiled-me-slots", 1U << 20, 2 * kLargeMeWrite, 16U << 20);
        auto& r = *test.reactor;
        r.wait_round_ = 1;
        mtdd::control::CreateUserRequest create;
        create.name = "media";
        create.policy.rate_limit_up_bytes_per_sec = kProfileRate;
        if (!upload_only) create.policy.rate_limit_down_bytes_per_sec = kProfileRate;
        const auto created = test.store->create_user(create);
        ASSERT_TRUE(created);
        const auto now = Impl::Clock::now();
        r.poll_users(now);
        const auto& user = created.value().user;
        std::array<Impl::Client*, 5> clients{};
        std::array<mtdd::io::UniqueFd, 5> readers;
        const Bytes payload(6 * regular, 0x41);
        for (std::size_t i = 0; i < clients.size(); ++i) {
            const auto token = i + 1;
            auto& c = *(r.clients_[token] = std::make_unique<Impl::Client>());
            c.token = token;
            ASSERT_NO_FATAL_FAILURE(connect_profiled_me_output_test(test, c, readers[i], me, user));
            clients[i] = &c;
            r.deliver_payload(me, c.conn_id, payload, now);
            ASSERT_GT(c.out->bytes(), kLargeMeWrite + regular);
        }
        const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            now.time_since_epoch()).count();
        auto& metrics = *clients.front()->metrics;
        const auto down_bucket = [&] {
            return metrics.rate_bucket(RateClass::down).resume_at(kProfileRate, 0, now_ns);
        };
        const auto shared_down = down_bucket();
        ASSERT_EQ(metrics.quota_used_bytes(), clients.size() * payload.size());
        for (std::size_t i = 0; i < clients.size(); ++i) {
            auto& c = *clients[i];
            // All five active connections are now known to the fair splitter.
            r.recompute_rate_share(c);
            const auto rate_window = c.ensure_rate().rate_window;
            const auto tat = c.ensure_rate().rate_tat_down;
            const auto queue_max = c.out->max_bytes();
            const auto expected = i < 4 ? kLargeMeWrite : regular;
            EXPECT_EQ(r.flush_client_out(c).bytes_written, expected);
            if (i == 0) {
                EXPECT_EQ(r.flush_client_out(c).bytes_written, regular);
            }
            EXPECT_EQ(c.ensure_rate().rate_window, rate_window);
            EXPECT_EQ(c.ensure_rate().rate_tat_down, tat);
            EXPECT_EQ(c.out->max_bytes(), queue_max);
        }
        EXPECT_EQ(r.large_me_flushes_, 4U);
        EXPECT_EQ(metrics.quota_used_bytes(), clients.size() * payload.size());
        EXPECT_EQ(down_bucket(), shared_down);
        auto& last = *clients.back();
        ++r.wait_round_;
        EXPECT_EQ(r.flush_client_out(last).bytes_written, kLargeMeWrite);
        EXPECT_EQ(r.large_me_flushes_, 1U);
        EXPECT_NE(test.stats.prometheus_text().find(
                      "mtdd_user_me_output_total{user=\"media\",event=\"large_write\"} 5\n"),
                  std::string::npos);
    }
}

TEST(MeAudit, LargeProfiledMeFlushFallsBackForPausesDebtAndPolicyChanges) {
    using Impl = mtdd::Runtime::Impl;
    using RateClass = mtdd::control::UserMetrics::RateClass;
    constexpr auto regular = mtdd::detail::kWriteBatch;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    AuditReactor test("large-profiled-me-gates", 1U << 20, 2 * kLargeMeWrite, 16U << 20);
    auto& r = *test.reactor;
    r.wait_round_ = 1;
    mtdd::control::CreateUserRequest create;
    create.name = "media";
    create.policy.rate_limit_down_bytes_per_sec = kProfileRate;
    const auto created = test.store->create_user(create);
    ASSERT_TRUE(created);
    const auto now = Impl::Clock::now();
    r.poll_users(now);
    auto& c = *(r.clients_[1] = std::make_unique<Impl::Client>());
    c.token = 1;
    mtdd::io::UniqueFd reader;
    ASSERT_NO_FATAL_FAILURE(connect_profiled_me_output_test(test, c, reader, me, created.value().user));
    const Bytes payload(6 * regular, 0x42);
    const auto restage = [&] {
        c.out->clear();
        r.deliver_payload(me, c.conn_id, payload, Impl::Clock::now());
        EXPECT_GT(c.out->bytes(), kLargeMeWrite);
    };
    const auto regular_flush = [&] {
        ASSERT_GE(c.out->bytes(), 2 * regular);
        EXPECT_EQ(r.flush_client_out(c).bytes_written, regular);
        Bytes copied(regular);
        EXPECT_EQ(::recv(reader.get(), copied.data(), copied.size(), MSG_WAITALL),
                  static_cast<ssize_t>(copied.size()));
        EXPECT_EQ(c.last_large_me_flush_round(), 0U);
    };
    restage();
    const auto check_gate = [&](auto setter) {
        setter(true);
        ASSERT_NO_FATAL_FAILURE(regular_flush());
        setter(false);
        restage();
    };
    check_gate([&](bool v) { c.rate_pause_c2s = v; });
    check_gate([&](bool v) { c.rate_pause_s2c = v; });
    check_gate([&](bool v) { c.canary = v; });
    check_gate([&](bool v) { me.draining = v; });

    ++c.ensure_rate().share_generation;
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    r.recompute_rate_share(c);
    c.ensure_rate().rate_down = regular;
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    r.recompute_rate_share(c);
    const auto saved_tat = c.ensure_rate().rate_tat_down;
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
        Impl::Clock::now().time_since_epoch()).count();
    c.ensure_rate().rate_tat_down = now_ns + 2'000'000'000;
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    c.ensure_rate().rate_tat_down = saved_tat;

    restage();
    // Another connection can overdraw the shared bucket before this
    // connection sees its own next gate. Leave the local TAT in credit.
    auto& shared_bucket = c.metrics->rate_bucket(RateClass::down);
    ASSERT_GT(shared_bucket.charge(2 * kProfileRate, kProfileRate, kProfileRate, now_ns), now_ns);
    ASSERT_FALSE(c.rate_pause_s2c);
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    shared_bucket.refund(2 * kProfileRate, kProfileRate, now_ns);
    EXPECT_TRUE(r.profiled_me_flush_allowed(c, kLargeMeWrite));

    mtdd::ShapingConfig shaping;
    shaping.media_download.total_kbps = 100000;
    r.shared_->set_shaping(shaping);
    r.recompute_rate_share(c);
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    r.shared_->set_shaping({});
    r.recompute_rate_share(c);
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    restage();
    EXPECT_TRUE(r.profiled_me_flush_allowed(c, kLargeMeWrite));
    ASSERT_TRUE(r.push_client_wire(c, Bytes(32, 0x43), false));
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    restage();

    mtdd::control::UpdateUserRequest update;
    update.name = create.name;
    update.policy.canary = true;
    ASSERT_TRUE(test.store->update_user(update));
    r.poll_users(now);
    EXPECT_FALSE(c.canary);  // the existing session opened as an ordinary user
    restage();
    ASSERT_FALSE(c.me_output_policy_changed);
    ASSERT_NO_FATAL_FAILURE(regular_flush());
    update.policy.canary = false;
    ASSERT_TRUE(test.store->update_user(update));
    r.poll_users(now);
    restage();
    EXPECT_TRUE(r.profiled_me_flush_allowed(c, kLargeMeWrite));
    update.policy.canary.reset();

    update.policy.rate_limit_down_bytes_per_sec.emplace(std::nullopt);
    ASSERT_TRUE(test.store->update_user(update));
    ASSERT_NO_FATAL_FAILURE(regular_flush());  // publication before reactor poll
    r.poll_users(now);
    EXPECT_FALSE(c.has_user_rate_limit);
    ASSERT_NO_FATAL_FAILURE(regular_flush());  // old queued bytes after poll
    EXPECT_EQ(r.large_me_flushes_, 0U);
}

TEST(MeAudit, LargeMeFlushPreservesPendingBytesOnEagainOrAShortWrite) {
    using Impl = mtdd::Runtime::Impl;
    for (const bool blocked : {true, false}) {
        SCOPED_TRACE(blocked);
        AuditReactor test("large-me-partial");
        auto& r = *test.reactor;
        r.wait_round_ = 1;
        Impl::MeConn me;
        me.state = Impl::MeConn::State::ready;
        Impl::Client c;
        mtdd::io::UniqueFd reader;
        ASSERT_NO_FATAL_FAILURE(connect_me_output_test(c, reader, me, 1024));
        c.metrics = test.stats.user("partial");
        const int buffer = blocked ? 128 * 1024 : 4096;
        ASSERT_EQ(::setsockopt(c.fd.get(), SOL_SOCKET, SO_SNDBUF, &buffer, sizeof(buffer)), 0);
        if (blocked) {
            const Bytes filler(kLargeMeWrite, 0x99);
            ASSERT_GT(::send(c.fd.get(), filler.data(), filler.size(), MSG_DONTWAIT), 0);
            // Unsent data exceeds the peer's entire window. With low-water 1,
            // the next write stays blocked until the test reader takes data.
            int unsent = 0;
            ASSERT_EQ(::ioctl(c.fd.get(), SIOCOUTQNSD, &unsent), 0);
            ASSERT_GT(unsent, 16384);
            const int lowat = 1;
            ASSERT_EQ(::setsockopt(c.fd.get(), IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat,
                                   sizeof(lowat)), 0);
        }
        Bytes data(kLargeMeWrite);
        for (std::size_t index = 0; index < data.size(); ++index) {
            data[index] = static_cast<std::uint8_t>((index / 1024) % 251);
        }
        ASSERT_EQ(c.out->append(data), mtdd::io::AppendStatus::ok);
        const auto result = r.flush_client_out(c);
        EXPECT_EQ(result.status, mtdd::io::FlushStatus::would_block);
        EXPECT_LE(result.bytes_written, mtdd::detail::kWriteBatch);
        EXPECT_NE(test.stats.prometheus_text().find(
                      "mtdd_user_me_output_total{user=\"partial\",event=\"large_write\"} 0\n"),
                  std::string::npos);
        if (blocked) {
            EXPECT_EQ(result.bytes_written, 0U);
        } else {
            ASSERT_GT(result.bytes_written, 0U);
            ASSERT_LT(result.bytes_written, kLargeMeWrite);
            Bytes received(result.bytes_written);
            ASSERT_EQ(::recv(reader.get(), received.data(), received.size(), MSG_WAITALL),
                      static_cast<ssize_t>(received.size()));
            EXPECT_TRUE(std::equal(received.begin(), received.end(), data.begin()));
        }
        Bytes remaining(data.size() - result.bytes_written);
        ASSERT_EQ(c.out->peek(remaining), remaining.size());
        EXPECT_TRUE(std::equal(remaining.begin(), remaining.end(), data.begin() + result.bytes_written));
        EXPECT_EQ(c.ensure_burst().last_large_me_flush_round, r.wait_round_);
        EXPECT_EQ(r.large_me_flushes_, 1U);

        Impl::Client sibling;
        mtdd::io::UniqueFd sibling_reader;
        ASSERT_NO_FATAL_FAILURE(connect_me_output_test(sibling, sibling_reader, me));
        sibling.metrics = test.stats.user("full");
        ASSERT_EQ(sibling.out->append(data), mtdd::io::AppendStatus::ok);
        EXPECT_EQ(r.flush_client_out(sibling).bytes_written, kLargeMeWrite);
        EXPECT_EQ(r.large_me_flushes_, 2U);
        EXPECT_NE(test.stats.prometheus_text().find(
                      "mtdd_user_me_output_total{user=\"full\",event=\"large_write\"} 1\n"),
                  std::string::npos);
    }
}

TEST(MeAudit, DownstreamBurstRemoteCloseOnlyCountsCompleteSocketWrites) {
    using Impl = mtdd::Runtime::Impl;
    for (const bool full : {false, true}) {
        AuditReactor test("terminal-burst", 8192, 8192, 8U << 20);
        auto& r = *test.reactor;
        Impl::MeConn me;
        me.dc = -2;
        me.state = Impl::MeConn::State::ready;
        int pair[2];
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
        mtdd::io::UniqueFd peer(pair[1]);
        Impl::Client c;
        c.fd.reset(pair[0]);
        c.phase = Impl::Client::Phase::relay;
        c.me = &me;
        c.out.emplace(8192);
        c.ensure_burst().s2c_wire.assign(12288, 0x44);
        ASSERT_TRUE(r.queue_me_tail(c, Bytes(512, 0x37)));
        ASSERT_TRUE(c.me_output_burst);
        if (!full) {
            const Bytes pad(4096, 0x17);
            while (::send(c.fd.get(), pad.data(), pad.size(), MSG_DONTWAIT | MSG_NOSIGNAL) > 0) {}
            ASSERT_TRUE(errno == EAGAIN || errno == EWOULDBLOCK);
        }
        c.ensure_burst().s2c_batch.assign(512, 0x29);
        c.close_reason = mtdd::control::RelayCloseReason::remote_close;
        c.close_requested = true;
        ASSERT_TRUE(r.finish_s2c_batch(c, true, Impl::Clock::now()));
        EXPECT_EQ(c.me_output_burst, !full);
        const auto metrics = test.stats.prometheus_text();
        EXPECT_NE(metrics.find(std::string("mtdd_me_output_total{dc=\"-2\",event=\"burst_drained\"} ") +
                               (full ? "1\n" : "0\n")), std::string::npos);
        c.me = nullptr;
    }
}

TEST(MeAudit, PartialStagingMustNotRetainUnboundedConsumedPrefix) {
    AuditReactor test("stage");
    mtdd::Runtime::Impl::Client client;
    client.out.emplace(4096);
    client.ensure_burst().s2c_wire.assign(8000, 0x11);
    client.ensure_burst().s2c_offset = 7000;
    const Bytes next(7000, 0x22);
    ASSERT_TRUE(test.reactor->push_client_wire(client, next, false));
    EXPECT_LE(client.ensure_burst().s2c_wire.size(), test.config.max_frame_bytes + 4096)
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
    client.ensure_rate().rate_down = 1024 * 1024;
    reactor.shared_->media[1].total_rate = client.rate_down();
    ASSERT_FALSE(reactor.precharge_media_request(client, now));
    ASSERT_GT(client.ensure_rate().precharge_down, 0u);
    reactor.refund_precharge(client);
    ASSERT_TRUE(reactor.rate_clients_.empty());
    EXPECT_GT(reactor.wait_timeout_ms(now), 0);
}

TEST(MeAudit, PrechargeOfPreviouslyIdleMediaRejoinsPeriodicRefunds) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("idle-refund");
    auto& reactor = *test.reactor;
    auto& client = *(reactor.clients_[12345] = std::make_unique<Impl::Client>());
    client.token = 12345;
    client.media[1] = true;
    client.ensure_rate().rate_down = 1024 * 1024;
    reactor.shared_->media[1].total_rate = client.rate_down();
    ASSERT_FALSE(reactor.precharge_media_request(client, Impl::Clock::now()));
    ASSERT_TRUE(client.in_rate_tracked);
    ASSERT_EQ(reactor.rate_tracked_clients_.size(), 1U);
    reactor.update_rate_demand(client);
    EXPECT_EQ(client.ensure_rate().precharge_down, 0U);
}

TEST(MeAudit, PausedMediaDrainsPaidOutputThenSleepsUntilResume) {
    using Impl = mtdd::Runtime::Impl;
    using namespace std::chrono_literals;
    AuditReactor test("media-epoll");
    auto& r = *test.reactor;
    r.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(r.epoll_.valid());
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    mtdd::io::UniqueFd peer(pair[1]);
    auto& c = *(r.clients_[12345] = std::make_unique<Impl::Client>());
    c.token = 12345;
    c.fd.reset(pair[0]);
    c.phase = Impl::Client::Phase::relay;
    c.media[1] = true;
    c.out.emplace(4096);
    ASSERT_EQ(c.out->append(Bytes(32, 1)), mtdd::io::AppendStatus::ok);
    ASSERT_EQ(::send(peer.get(), "x", 1, MSG_NOSIGNAL), 1);
    const auto now = Impl::Clock::now();
    r.next_poll_ = r.next_gauge_ = now + 5s;
    c.ensure_rate().rate_down = 65536;
    r.shared_->media[1].total_rate = c.rate_down();
    ASSERT_TRUE(r.precharge_media_request(c, now));
    epoll_event event{};
    ASSERT_EQ(::epoll_wait(r.epoll_.get(), &event, 1, 0), 1);
    EXPECT_EQ(event.events, EPOLLOUT);
    r.handle_client(c, event.events, now);
    std::array<char, 32> data{};
    ASSERT_EQ(::recv(peer.get(), data.data(), data.size(), 0), 32);
    EXPECT_EQ(::epoll_wait(r.epoll_.get(), &event, 1, 0), 0);
    EXPECT_GT(r.wait_timeout_ms(now), 0);
    r.process_rate_resumes(now + 3s);
    ASSERT_EQ(::epoll_wait(r.epoll_.get(), &event, 1, 0), 1);
    EXPECT_EQ(event.events, EPOLLIN);
    // A stale timer without a waiter cannot be serviced by the event loop.
    ASSERT_TRUE(r.rate_clients_.empty());
    r.rate_refund_pending_ = true;
    EXPECT_GT(r.wait_timeout_ms(now), 0);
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
    client.ensure_rate().rate_down = 65536;
    reactor.shared_->media[1].total_rate = client.rate_down();
    client.c2s.push_back({Bytes(16, 1), false});
    client.c2s_capacity = client.c2s.front().data.capacity();
    const auto now = Impl::Clock::now();
    reactor.pause_rate(client, false, 0, false);
    reactor.process_rate_resumes(now);
    ASSERT_TRUE(reactor.clients_.contains(12345));
    ASSERT_TRUE(client.c2s.empty());
    ASSERT_TRUE(client.rate_pause_s2c);
    EXPECT_TRUE(reactor.rate_clients_.next().has_value());
    reactor.process_rate_resumes(now + std::chrono::seconds(3));
    EXPECT_FALSE(client.rate_pause_s2c);
    EXPECT_TRUE(reactor.rate_clients_.empty());
}

TEST(MeAudit, RateTimersOnlyVisitDueClientsAndBoundEachPass) {
    using Impl = mtdd::Runtime::Impl;
    using namespace std::chrono_literals;
    AuditReactor test("rate-timers");
    auto& r = *test.reactor;
    const auto now = Impl::Clock::now();
    const auto later = std::chrono::duration_cast<std::chrono::nanoseconds>(
        (now + 200ms).time_since_epoch()).count();
    for (std::uint64_t token = 1; token <= 600; ++token) {
        auto& c = *(r.clients_[token] = std::make_unique<Impl::Client>());
        c.token = token;
        r.pause_rate(c, true, later, true);
        if (token <= 300) r.pause_rate(c, false, 0, true);
    }
    r.process_rate_resumes(now);
    EXPECT_EQ(r.rate_clients_.size(), 344U);
    EXPECT_EQ(r.loop_stats_.rate_resume_scanned, 256U);
    r.process_rate_resumes(now);
    EXPECT_EQ(r.rate_clients_.size(), 300U);
    EXPECT_EQ(r.loop_stats_.rate_resume_scanned, 300U);
    r.process_rate_resumes(now + 201ms);
    EXPECT_EQ(r.rate_clients_.size(), 44U);
    EXPECT_EQ(r.loop_stats_.rate_resume_scanned, 556U);
    r.process_rate_resumes(now + 201ms);
    EXPECT_TRUE(r.rate_clients_.empty());
    EXPECT_EQ(r.loop_stats_.rate_resume_scanned, 600U);
}

TEST(MeAudit, EpollInterestRepairsMissingAndDuplicateRegistrations) {
    AuditReactor test("epoll-repair");
    auto& r = *test.reactor;
    r.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(r.epoll_.valid());
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    mtdd::io::UniqueFd fd(pair[0]), peer(pair[1]);
    std::uint32_t armed = EPOLLIN;
    r.set_interest(42, fd.get(), armed, EPOLLOUT);
    epoll_event event{};
    ASSERT_EQ(::epoll_wait(r.epoll_.get(), &event, 1, 0), 1);
    EXPECT_EQ(event.data.u64, 42U);
    armed = 0;
    r.set_interest(43, fd.get(), armed, EPOLLIN);
    EXPECT_EQ(::epoll_wait(r.epoll_.get(), &event, 1, 0), 0);
    EXPECT_EQ(r.loop_stats_.epoll_ctl_errors, 2U);
    r.set_interest(43, -1, armed, EPOLLOUT);
    EXPECT_EQ(armed, EPOLLIN);
    EXPECT_EQ(r.loop_stats_.epoll_ctl_errors, 3U);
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

TEST(MeAudit, PreReadyRetryKeepsQueueAndOriginalClientDeadline) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("wait-retry");
    auto& r = *test.reactor;
    auto& me = *r.me_pool_[2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = 2;
    me.state = Impl::MeConn::State::handshaking;
    me.token = r.add_target({Impl::Kind::me, &me});
    const auto now = Impl::Clock::now();
    auto owned = std::make_unique<Impl::Client>();
    auto& client = *owned;
    const auto token = r.add_target({Impl::Kind::client, &client});
    r.clients_[token] = std::move(owned);
    client.token = token;
    client.phase = Impl::Client::Phase::relay;
    r.attach_to_me(client, me);
    r.schedule_client_deadline(client, now);
    client.c2s.push_back({Bytes(16, 1), false});
    r.enqueue_ready(client);
    r.deadlines_.set(me.token, now + std::chrono::milliseconds(1));
    r.process_deadlines(now + std::chrono::milliseconds(1));
    ASSERT_TRUE(r.clients_.contains(token));
    EXPECT_EQ(me.ready_clients.front(), token);
    EXPECT_EQ(me.queued_clients, 1U);
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("2").waiting_clients, 1U);
    r.deadlines_.erase(me.token);
    r.process_deadlines(now + test.config.handshake_timeout);
    EXPECT_FALSE(r.clients_.contains(token));
    EXPECT_EQ(me.clients, 0U);
    EXPECT_EQ(me.queued_clients, 0U);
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

TEST(MeAudit, FastOutPartialDrainCompactsAndBoundsCapacity) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("fast-out-compact");
    auto& reactor = *test.reactor;
    if (!reactor.epoll_.valid()) reactor.epoll_.reset(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(reactor.epoll_.valid());
    constexpr std::size_t kMaxBytes = 40000;
    Impl::MeConn me;
    me.state = Impl::MeConn::State::ready;
    me.token = reactor.add_target({Impl::Kind::me, &me});
    me.out.emplace(kMaxBytes);

    // Reclaim the consumed prefix before growing past out->max_bytes().
    me.fast_out.assign(30000, 0xaa);
    me.fast_offset = 20000;
    EXPECT_FALSE(me.prepare_fast_out(30001));
    ASSERT_TRUE(me.prepare_fast_out(15000));
    EXPECT_EQ(me.fast_offset, 0U);
    EXPECT_EQ(me.fast_out.size(), 10000U);
    EXPECT_LE(me.fast_out.capacity(), kMaxBytes);
    me.clear_fast_out();

    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    me.fd.reset(sockets[0]);
    mtdd::io::UniqueFd peer(sockets[1]);
    const int small = 4096;
    ASSERT_EQ(::setsockopt(me.fd.get(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);

    Bytes expected;
    Bytes received;
    const auto append_chunk = [&](std::size_t size, std::uint8_t tag) {
        Bytes chunk(size);
        for (std::size_t i = 0; i < size; ++i) {
            chunk[i] = static_cast<std::uint8_t>((tag + i) % 251);
        }
        expected.insert(expected.end(), chunk.begin(), chunk.end());
        return chunk;
    };
    const Bytes seed = append_chunk(16000, 1);
    me.fast_out.assign(seed.begin(), seed.end());
    reactor.reaccount(me);

    for (std::size_t round = 0; round < 32; ++round) {
        reactor.pump_me_out(me);
        std::array<std::uint8_t, 8192> buf{};
        const ssize_t n = ::recv(peer.get(), buf.data(), buf.size(), MSG_DONTWAIT);
        if (n > 0) {
            received.insert(received.end(), buf.data(), buf.data() + n);
        }
        const Bytes part = append_chunk(8000, static_cast<std::uint8_t>(round + 2));
        ASSERT_TRUE(reactor.stage_me_bytes(me, part)) << round;
        reactor.reaccount(me);
        EXPECT_LE(me.fast_out.capacity(), kMaxBytes) << round;
        EXPECT_LE(me.pending_out_bytes(), kMaxBytes) << round;
        EXPECT_EQ(me.accounted, me.out->capacity_bytes() + me.fast_out.capacity() + me.frame_capacity)
            << round;
    }

    while (received.size() < expected.size()) {
        reactor.pump_me_out(me);
        std::array<std::uint8_t, 16384> buf{};
        const ssize_t n = ::recv(peer.get(), buf.data(), buf.size(), MSG_DONTWAIT);
        ASSERT_GT(n, 0) << "no progress draining the remaining bytes";
        received.insert(received.end(), buf.data(), buf.data() + n);
    }
    EXPECT_EQ(received, expected);
    EXPECT_EQ(me.tx_bytes, expected.size());
    EXPECT_FALSE(me.has_pending_out());
    reactor.remove_target(me.token);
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
    client.direct().fd.adopt(mtdd::io::UniqueFd(sockets[0]),
                             test.reactor->shared_->client_extra_fds[0]);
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
    client.direct().fd.adopt(mtdd::io::UniqueFd(sockets[0]),
                             test.reactor->shared_->client_extra_fds[0]);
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
    client.direct().fd.adopt(mtdd::io::UniqueFd(sockets[0]),
                             test.reactor->shared_->client_extra_fds[0]);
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

TEST(MeAudit, ExpiredRequestCannotAgeANewWaiterOrAnIdleSibling) {
    using Impl = mtdd::Runtime::Impl;
    Impl::MeConn me;
    Impl::Client expired, idle, fresh;
    const auto now = Impl::Clock::now();
    const auto cutoff = now - std::chrono::seconds{60};
    for (auto* client : {&expired, &idle, &fresh}) {
        client->phase = Impl::Client::Phase::relay;
        me.link_client(*client);
    }
    expired.note_forward(cutoff - std::chrono::seconds{1});
    expired.note_forward(now);
    me.unanswered_since = expired.reply_wait_since;
    EXPECT_TRUE(me.has_stalled_client(cutoff)) << "a retry cannot postpone the first wait";
    expired.close_requested = true;
    fresh.note_forward(now);
    EXPECT_FALSE(me.has_stalled_client(cutoff));
    EXPECT_EQ(me.unanswered_since, now);
    me.unlink_client(expired);
    EXPECT_TRUE(me.has_stalled_client(now));
    me.unlink_client(fresh);
    EXPECT_FALSE(me.has_stalled_client(now));
    EXPECT_EQ(me.unanswered_since, Impl::Time{});
    me.unlink_client(idle);
}

TEST(MeAudit, LocalReadPauseAndSharedSlowdownCannotTriggerReplacement) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("me-pause-stall");
    auto& pool = test.reactor->me_pool_[2];
    auto add_writer = [&]() -> Impl::MeConn& {
        auto writer = std::make_unique<Impl::MeConn>();
        writer->dc = 2;
        writer->state = Impl::MeConn::State::ready;
        pool.conns.push_back(std::move(writer));
        return *pool.conns.back();
    };
    auto& me = add_writer();
    auto& sibling = add_writer();
    Impl::Client client;
    client.phase = Impl::Client::Phase::relay;
    me.link_client(client);
    const auto now = Impl::Clock::now();
    const auto past = now - std::chrono::seconds{90};
    client.note_forward(past);
    me.unanswered_since = past;
    me.slow_since = past;
    me.rtt_last_us = 8'000'000;
    me.budget_paused = true;
    test.reactor->evict_slow_me_writers(now);
    EXPECT_FALSE(me.draining);
    EXPECT_EQ(me.slow_since, Impl::Time{});
    me.budget_paused = false;
    test.reactor->evict_slow_me_writers(now);
    EXPECT_EQ(me.slow_since, now);
    EXPECT_FALSE(me.draining);
    me.slow_since = past;
    sibling.budget_paused = true;
    test.reactor->evict_slow_me_writers(now);
    EXPECT_FALSE(me.draining) << "a paused sibling cannot serve as replacement";
    sibling.budget_paused = false;
    sibling.rtt_last_us = 8'000'000;
    client.close_requested = true;
    test.reactor->evict_slow_me_writers(now);
    EXPECT_EQ(me.unanswered_since, past) << "no scan when the entire DC is slow";
    sibling.rtt_last_us = 0;
    pool.next_slow_evict = now + std::chrono::seconds{1};
    test.reactor->evict_slow_me_writers(now);
    EXPECT_EQ(me.unanswered_since, past) << "no scan during cooldown";
    test.reactor->evict_slow_me_writers(pool.next_slow_evict);
    EXPECT_EQ(me.unanswered_since, Impl::Time{});
    EXPECT_EQ(pool.slow_evictions_total, 0u);
    me.unlink_client(client);
}

TEST(MeAudit, ReplyToASiblingRestartsButCannotEraseALiveWait) {
    using Impl = mtdd::Runtime::Impl;
    Impl::MeConn me;
    Impl::Client a, b;
    a.phase = b.phase = Impl::Client::Phase::relay;
    me.link_client(a);
    me.link_client(b);
    const auto now = Impl::Clock::now();
    a.note_forward(now - std::chrono::seconds{90});
    me.unanswered_since = a.reply_wait_since;
    me.note_staged_reply(now);
    EXPECT_EQ(me.unanswered_since, now);
    EXPECT_TRUE(me.has_stalled_client(now));
    me.unlink_client(a);
    me.note_staged_reply(now);
    EXPECT_EQ(me.unanswered_since, Impl::Time{});
    me.unlink_client(b);
}

TEST(MeAudit, UnroutableRepliesDoNotHideAStalledWriter) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("me-unroutable-progress");
    auto writer = std::make_unique<Impl::MeConn>();
    auto& me = *writer;
    me.dc = 2;
    me.state = Impl::MeConn::State::ready;
    me.token = test.reactor->add_target({Impl::Kind::me, &me});
    test.reactor->me_pool_[2].conns.push_back(std::move(writer));
    const auto now = Impl::Clock::now();
    const auto since = now - std::chrono::seconds{90};
    const Bytes payload{1, 2, 3, 4};
    const std::array<std::uint8_t, 4> ack{1, 2, 3, 4};
    mtdd::detail::ConnId id{};
    id.fill(0x24);
    me.unanswered_since = since;
    test.reactor->deliver_payload(me, id, payload, now);
    test.reactor->deliver_quick_ack(me, id, ack, now);
    EXPECT_EQ(me.unanswered_since, since) << "session unavailable";
    me.session = std::move(make_ready().session);
    test.reactor->deliver_payload(me, id, payload, now);
    test.reactor->deliver_quick_ack(me, id, ack, now);
    EXPECT_EQ(me.unanswered_since, since) << "expired id";
    EXPECT_EQ(me.ans_dropped_unknown, 1u);
    EXPECT_EQ(me.last_answer_at, now);
    EXPECT_TRUE(me.answer_seen);
    Impl::Client client;
    client.phase = Impl::Client::Phase::relay;
    client.tls.emplace(mtdd::test::ready_fake_tls());
    test.reactor->clients_by_conn_.emplace(id, &client);
    test.reactor->deliver_payload(me, id, payload, now);
    test.reactor->deliver_quick_ack(me, id, ack, now);
    EXPECT_EQ(me.unanswered_since, since) << "wrong owner";
    me.link_client(client);
    client.close_requested = true;
    test.reactor->deliver_payload(me, id, payload, now);
    test.reactor->deliver_quick_ack(me, id, ack, now);
    EXPECT_EQ(me.unanswered_since, since) << "closing client";
    EXPECT_FALSE(client.pending_quick_ack.has_value());
    EXPECT_EQ(me.ans_delivered, 0u);
    test.reactor->clients_by_conn_.erase(id);
    me.unlink_client(client);
    EXPECT_EQ(me.unanswered_since, Impl::Time{});
    test.reactor->remove_target(me.token);
    test.reactor->me_pool_.clear();
}

TEST(MeAudit, FirstMeReplyIncludesTheZeroCopyPathAndKeepsItsOriginalWatermark) {
    using Impl = mtdd::Runtime::Impl;
    using Event = mtdd::control::MeFirstReplyEvent;
    AuditReactor test("first-me-reply-direct");
    auto& reactor = *test.reactor;
    auto& me = *reactor.me_pool_[-2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    me.session = std::move(make_ready().session);
    me.out.emplace(test.config.connection_queue_bytes);
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    me.fd.reset(pair[0]);
    mtdd::io::UniqueFd peer(pair[1]);

    auto client = std::make_unique<Impl::Client>();
    constexpr std::uint64_t token = 101;
    client->token = token;
    client->phase = Impl::Client::Phase::relay;
    // Padded intermediate frame, 64 bytes of application payload.
    Bytes wire{0x17, 0x03, 0x03, 0x00, 68, 64, 0, 0, 0};
    wire.resize(73, 0x31);
    client->tls.emplace(mtdd::test::ready_fake_tls(std::span(wire).subspan(5)));
    client->decoder.emplace(mtdd::protocol::TransportDecoder::Config{
        client->tls->proto_tag(), test.config.max_frame_bytes});
    client->out.emplace(test.config.connection_queue_bytes);
    reactor.attach_to_me(*client, me);
    auto& live = *reactor.clients_.emplace(token, std::move(client)).first->second;
    const auto now = Impl::Clock::now();
    const auto count = [&](Event event) {
        return test.stats.me_snapshot().me_dcs.at("-2").first_reply_events[static_cast<std::size_t>(event)];
    };
    reactor.feed_client_tls(live, wire, now);
    ASSERT_TRUE(reactor.clients_.contains(token));
    ASSERT_TRUE(live.c2s.empty());
    ASSERT_FALSE(me.fast_out.empty());
    ASSERT_LT(live.first_reply_slot, mtdd::detail::kMeFirstReplySlots);
    const auto& sample = me.first_replies[live.first_reply_slot];
    const auto first_end = sample.write_end;
    ASSERT_EQ(first_end, me.fast_out.size());
    EXPECT_EQ(count(Event::sampled), 1U);

    // A second queued request on this mapping cannot replace the first one.
    live.c2s.push_back({Bytes(64, 0x32), false});
    live.c2s_capacity = live.c2s.front().data.capacity();
    reactor.pump_c2s(live, now + std::chrono::milliseconds{1});
    ASSERT_TRUE(live.c2s.empty());
    EXPECT_GT(me.pending_out_bytes(), first_end);
    EXPECT_EQ(sample.write_end, first_end);
    EXPECT_EQ(sample.since, now);
    EXPECT_EQ(count(Event::sampled), 1U);
    EXPECT_EQ(count(Event::sent), 0U);
    reactor.pump_me_out(me);
    ASSERT_EQ(count(Event::sent), 1U);
    reactor.deliver_payload(me, live.conn_id, Bytes(8, 0xab), Impl::Clock::now());
    EXPECT_EQ(count(Event::reply_lt_1s), 1U);
}

TEST(MeAudit, FirstMeReplyIsTimedFromTheFinalRequestByteWritten) {
    using Impl = mtdd::Runtime::Impl;
    using Event = mtdd::control::MeFirstReplyEvent;
    AuditReactor test("first-me-reply");
    auto& reactor = *test.reactor;
    auto& me = *reactor.me_pool_[-2].conns.emplace_back(std::make_unique<Impl::MeConn>());
    me.dc = -2;
    me.state = Impl::MeConn::State::ready;
    me.session = std::move(make_ready().session);
    // The first encoded request is larger than the queue: the first actual
    // write advances the socket watermark without finishing the request.
    me.out.emplace(64);
    int pair[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, pair), 0);
    me.fd.reset(pair[0]);
    mtdd::io::UniqueFd peer(pair[1]);
    auto client = std::make_unique<Impl::Client>();
    constexpr std::uint64_t token = 101;
    client->token = token;
    client->phase = Impl::Client::Phase::relay;
    client->tls.emplace(mtdd::test::ready_fake_tls());
    client->out.emplace(test.config.connection_queue_bytes);
    client->c2s.push_back({Bytes(64, 0x31), false});
    client->c2s_capacity = client->c2s.front().data.capacity();
    reactor.attach_to_me(*client, me);
    auto& live = *reactor.clients_.emplace(token, std::move(client)).first->second;
    const auto now = Impl::Clock::now();
    const auto count = [&](Event event) {
        return test.stats.me_snapshot().me_dcs.at("-2").first_reply_events[static_cast<std::size_t>(event)];
    };

    const auto staged_at = now - std::chrono::seconds{2};
    reactor.pump_c2s(live, staged_at);
    ASSERT_LT(live.first_reply_slot, mtdd::detail::kMeFirstReplySlots);
    const auto& sample = me.first_replies[live.first_reply_slot];
    EXPECT_EQ(count(Event::sampled), 1U);
    EXPECT_EQ(count(Event::sent), 0U);
    EXPECT_EQ(sample.since, staged_at);
    reactor.pump_me_out(me);
    ASSERT_GT(me.tx_bytes, 0U);
    ASSERT_GT(sample.write_end, me.tx_bytes);
    EXPECT_EQ(count(Event::sent), 0U);
    for (int attempt = 0; attempt < 8 && me.has_pending_out(); ++attempt) {
        reactor.pump_me_out(me);
    }
    ASSERT_EQ(sample.write_end, 0U);
    EXPECT_GE(sample.since, now);
    EXPECT_EQ(count(Event::sent), 1U);

    reactor.deliver_quick_ack(me, live.conn_id, {1, 2, 3, 4}, now);
    EXPECT_EQ(sample.token, token);
    EXPECT_EQ(count(Event::reply_lt_1s), 0U);
    reactor.deliver_payload(me, live.conn_id, Bytes(8, 0xab), now);
    EXPECT_EQ(sample.token, 0U);
    EXPECT_EQ(count(Event::reply_lt_1s), 1U);
    reactor.deliver_payload(me, live.conn_id, Bytes(8, 0xcd), now);
    EXPECT_EQ(count(Event::reply_lt_1s), 1U);
    const auto metrics = test.stats.prometheus_text();
    EXPECT_NE(metrics.find("mtdd_me_first_reply_total{dc=\"-2\",event=\"sent\"} 1\n"),
              std::string::npos);
    EXPECT_EQ(metrics.find("mtdd_me_first_reply_total{dc=\"2\""), std::string::npos);
}

TEST(MeAudit, FirstMeReplySampleIsCensoredOnReadPauseAndCannotBeReusedByItsClient) {
    using Impl = mtdd::Runtime::Impl;
    using Event = mtdd::control::MeFirstReplyEvent;
    AuditReactor test("first-me-reply-censored");
    auto& reactor = *test.reactor;
    Impl::MeConn me;
    me.dc = -2;
    me.out.emplace(64);
    me.fast_out.resize(32);
    Impl::Client old_client;
    old_client.token = 101;
    const auto now = Impl::Clock::now();
    reactor.sample_me_first_reply(me, old_client, now);
    const auto index = old_client.first_reply_slot;
    ASSERT_LT(index, mtdd::detail::kMeFirstReplySlots);
    reactor.clear_me_first_replies(me);
    EXPECT_EQ(me.first_reply_writes, 0U);
    Impl::Client new_client;
    new_client.token = 102;
    reactor.sample_me_first_reply(me, new_client, now);
    ASSERT_EQ(new_client.first_reply_slot, index);
    reactor.finish_me_first_reply(me, old_client, now);
    EXPECT_EQ(me.first_replies[index].token, new_client.token);
    const auto snapshot = test.stats.me_snapshot();
    const auto& counts = snapshot.me_dcs.at("-2").first_reply_events;
    EXPECT_EQ(counts[static_cast<std::size_t>(Event::censored)], 1U);
    EXPECT_EQ(counts[static_cast<std::size_t>(Event::sampled)], 2U);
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

    const auto since = mtdd::Runtime::Impl::Clock::now() - std::chrono::seconds{90};
    me.unanswered_since = since;
    good->awaiting_reply = true;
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
        EXPECT_EQ(me.unanswered_since, since) << "encoding failure is not progress";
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

    test.reactor->deliver_quick_ack(me, good_conn, {1, 2, 3, 4},
                                     mtdd::Runtime::Impl::Clock::now());
    ASSERT_TRUE(good->pending_quick_ack.has_value());
    EXPECT_EQ(me.unanswered_since, since) << "a buffered ack has not been sent";
    EXPECT_TRUE(good->awaiting_reply);
    // The sibling still receives a valid answer through the same writer.
    const Bytes good_payload{0x0a, 0x0b, 0x0c, 0x0d};
    const auto delivered_before = me.ans_delivered;
    test.reactor->deliver_payload(me, good_conn, good_payload,
                                  mtdd::Runtime::Impl::Clock::now());
    EXPECT_EQ(me.ans_delivered, delivered_before + 1);
    EXPECT_EQ(me.unanswered_since, mtdd::Runtime::Impl::Time{});
    EXPECT_FALSE(good->pending_quick_ack.has_value());
    EXPECT_FALSE(good->awaiting_reply);
    EXPECT_TRUE(!good->s2c_batch_empty() || !good->out->empty())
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

namespace {

class SingleReadyMeScaling : public ::testing::Test {
protected:
    using Impl = mtdd::Runtime::Impl;
    using Seconds = std::chrono::seconds;
    static constexpr std::int16_t dc = -2;
    const Impl::Time now{Seconds{120}};
    AuditReactor test{"single-ready-me"};
    Impl& reactor = *test.reactor;
    Impl::DcPool& pool = reactor.me_pool_[dc];
    mtdd::io::UniqueFd listener;
    mtdd::io::UniqueFd peer;
    ReadyMe handshake;
    Impl::Client client;
    Impl::MeConn* writer = nullptr;

    void SetUp() override {
        reactor.config_.me_stall_reserve = true;
        reactor.config_.me_connections_per_dc = 4;
        reactor.config_.me_clients_per_writer = 10;
        reactor.ping_tuning_ = {};
        auto bound = mtdd::io::listen_tcp("127.0.0.1", 0, 8);
        ASSERT_TRUE(bound.ok());
        listener = std::move(bound.fd);
        const auto address = mtdd::io::local_endpoint(listener.get());
        ASSERT_TRUE(address.has_value());
        auto metadata = me_metadata(address->port);
        metadata->endpoints.front().dc = dc;
        reactor.metadata_snapshot_ = std::move(metadata);
        (void)reactor.ensure_me(dc, now - Seconds{30});
        ASSERT_EQ(pool.conns.size(), 1U);
        writer = pool.conns.front().get();
        writer->state = Impl::MeConn::State::ready;
        pool.serving_generation = pool.desired_generation;
        writer->slow_since = now - Seconds{6};
        writer->pending_pings.emplace_back(1, now - Seconds{9});
        writer->unanswered_pings = 1;
        client.phase = Impl::Client::Phase::relay;
        client.note_forward(now - Seconds{6});
        writer->link_client(client);
        writer->unanswered_since = client.reply_wait_since;
    }

    void TearDown() override {
        if (client.me) client.me->unlink_client(client);
    }

    void expect_floor(Impl::Time at) {
        reactor.scale_me_pool(dc, at);
        EXPECT_EQ(pool.scale_target, 1U);
        EXPECT_EQ(pool.scale_up_total, 0U);
    }

    void queue_handshake(Impl::MeConn& probe) {
        handshake = make_ready_config(me_config(), std::make_unique<Impl::MeSink>(&reactor, &probe),
                                      false);
        int fds[2];
        ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, fds), 0);
        reactor.set_interest(probe.token, probe.fd.get(), probe.armed, 0);
        probe.fd.reset(fds[0]);
        peer.reset(fds[1]);
        probe.session = std::move(handshake.session);
        probe.state = Impl::MeConn::State::handshaking;
        ASSERT_EQ(::send(peer.get(), handshake.handshake_answer_enc.data(),
                         handshake.handshake_answer_enc.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(handshake.handshake_answer_enc.size()));
    }

    void receive_pong(Impl::MeConn& probe, Impl::Time at, std::int32_t seq = 0,
                      std::uint32_t id_offset = 0, bool finish = false) {
        ASSERT_FALSE(probe.pending_pings.empty());
        const auto id = static_cast<std::uint32_t>(probe.pending_pings.front().first);
        const auto frame = me_encrypted_frame(*handshake.read_enc, seq,
                                              cat({le32(0x8430eaa7u), le32(id + id_offset), le32(0)}));
        ASSERT_EQ(::send(peer.get(), frame.data(), frame.size(), MSG_NOSIGNAL),
                  static_cast<ssize_t>(frame.size()));
        if (finish) {
            ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);
            reactor.handle_me(probe, EPOLLIN | EPOLLRDHUP, at);
        } else {
            reactor.handle_me(probe, EPOLLIN, at);
        }
    }
};

} // namespace

TEST_F(SingleReadyMeScaling, OpensOneAlternativeAtTheSlowBoundary) {
    writer->slow_since = now - Seconds{3};
    writer->pending_pings.front().second = now - Seconds{3};
    client.reply_wait_since = writer->unanswered_since = now - Seconds{3};
    pool.next_scale = now;
    expect_floor(now - std::chrono::milliseconds{1});
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& reserve = *pool.conns.back();
    EXPECT_TRUE(reserve.draining);
    EXPECT_EQ(reactor.pick_me(dc), writer);
    reactor.reap_me_pool(now + Seconds{1});
    ASSERT_EQ(pool.conns.size(), 2U);
    ASSERT_NO_FATAL_FAILURE(queue_handshake(reserve));
    reactor.handle_me(reserve, EPOLLIN, now + Seconds{1});
    ASSERT_EQ(reserve.state, Impl::MeConn::State::ready);
    ASSERT_EQ(reserve.pending_pings.size(), 1U);
    EXPECT_EQ(pool.scale_target, 1U);
    writer->state = Impl::MeConn::State::backoff;
    EXPECT_EQ(reactor.pick_me(dc), writer);
    writer->state = Impl::MeConn::State::ready;
    ASSERT_NO_FATAL_FAILURE(receive_pong(reserve, now + Seconds{2}, 0, 1));
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_TRUE(reserve.draining);
    ASSERT_NO_FATAL_FAILURE(receive_pong(reserve, now + Seconds{2}, 1));
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_EQ(pool.scale_up_total, 1U);
    EXPECT_EQ(client.me, writer);
    EXPECT_FALSE(writer->draining);
    EXPECT_EQ(reserve.state, Impl::MeConn::State::ready);
    EXPECT_FALSE(reserve.draining);
    reactor.scale_me_pool(dc, now + Seconds{10});
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_EQ(pool.scale_up_total, 1U);
    reactor.scale_me_pool(dc, now + Seconds{300});
    EXPECT_EQ(pool.scale_target, 2U);
    reactor.scale_me_pool(dc, now + Seconds{310});
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(pool.scale_down_total, 1U);
    EXPECT_EQ(client.me, writer);
    EXPECT_FALSE(writer->draining);
}

TEST_F(SingleReadyMeScaling, NeedsSustainedSlownessAnOutstandingPingAndLiveDemand) {
    writer->slow_since = now - Seconds{3} + std::chrono::milliseconds{1};
    expect_floor(now);
    writer->slow_since = now - Seconds{6};
    writer->pending_pings.front().second = now + Seconds{7} + std::chrono::milliseconds{1};
    expect_floor(now + Seconds{10});
    reactor.handle_me_pong(*writer, 1, now + Seconds{20});
    ASSERT_TRUE(writer->pending_pings.empty());
    expect_floor(now + Seconds{20});
    writer->pending_pings.emplace_back(2, now + Seconds{20});
    client.awaiting_reply = false;
    expect_floor(now + Seconds{30});
    client.awaiting_reply = true;
    client.close_requested = true;
    expect_floor(now + Seconds{40});
    client.close_requested = false;
    client.phase = Impl::Client::Phase::tls_handshake;
    expect_floor(now + Seconds{50});
    writer->unlink_client(client);
    expect_floor(now + Seconds{60});
    EXPECT_EQ(pool.conns.size(), 1U);
}

TEST_F(SingleReadyMeScaling, UsefulRepliesAndNewWaitersDoNotBorrowAnOldStall) {
    Impl::Client sibling;
    writer->link_client(sibling);
    writer->note_staged_reply(now - Seconds{1});
    writer->unlink_client(sibling);
    expect_floor(now);
    EXPECT_EQ(pool.conns.size(), 1U);
    writer->unanswered_since = now - Seconds{6};
    client.reply_wait_since = now + Seconds{9};
    expect_floor(now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(writer->unanswered_since, client.reply_wait_since);
}

TEST_F(SingleReadyMeScaling, RespectsBufferLimitsAndGenerationChanges) {
    reactor.config_.me_connections_per_dc = 1;
    expect_floor(now);
    reactor.config_.me_connections_per_dc = 4;
    writer->budget_paused = true;
    expect_floor(now + Seconds{10});
    writer->budget_paused = false;
    reactor.budget_used_ = reactor.config_.global_buffer_bytes;
    expect_floor(now + Seconds{20});
    reactor.budget_used_ = 0;
    pool.serving_generation = 0;
    expect_floor(now + Seconds{30});
    pool.serving_generation = pool.desired_generation;
    auto draining = std::make_unique<Impl::MeConn>();
    draining->draining = true;
    pool.conns.push_back(std::move(draining));
    expect_floor(now + Seconds{40});
    pool.conns.pop_back();
    EXPECT_EQ(pool.conns.size(), 1U);
}

TEST_F(SingleReadyMeScaling, ExhaustedQuotaDoesNotLeaveAQueuedExtraWriter) {
    reactor.shared_->me_connections_per_dc_total.store(1);
    expect_floor(now);
    expect_floor(now + Seconds{10});
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("-2").writer_cap_refusals_total, 0U);
    reactor.shared_->me_connections_per_dc_total.store(2);
    pool.cap_retry_at = now + Seconds{30};
    expect_floor(now + Seconds{20});
    client.awaiting_reply = false;
    expect_floor(now + Seconds{30});
    EXPECT_EQ(pool.conns.size(), 1U);
    client.note_forward(now + Seconds{31});
    writer->unanswered_since = client.reply_wait_since;
    expect_floor(now + Seconds{40});
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 2U);
}

TEST_F(SingleReadyMeScaling, AFailedStallGrowthLeavesLoadScalingAvailable) {
    const auto metadata = reactor.metadata_snapshot_;
    auto invalid_route = std::make_shared<mtdd::MeMetadata>(*metadata);
    invalid_route->endpoints.front().host = "invalid-numeric-address";
    reactor.metadata_snapshot_ = std::move(invalid_route);
    expect_floor(now);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    EXPECT_EQ(pool.creation_failures_total, 1U);
    EXPECT_EQ(test.stats.snapshot().me_dcs.at("-2").pool_target, 1U);
    reactor.metadata_snapshot_ = metadata;
    expect_floor(now + Seconds{10});
    ASSERT_EQ(pool.conns.size(), 1U);
    writer->clients = 31;
    reactor.scale_me_pool(dc, now + Seconds{20});
    EXPECT_EQ(pool.scale_target, 4U);
    EXPECT_EQ(pool.scale_up_total, 3U);
    EXPECT_EQ(pool.conns.size(), 4U);
    writer->clients = 1;
}

TEST_F(SingleReadyMeScaling, AsyncFailureIsRetiredWithoutRetryOrStaleTarget) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    const auto token = probe.token;
    reactor.handle_me(probe, EPOLLERR, now + Seconds{1});
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    EXPECT_EQ(probe.next_attempt, Impl::Time::max());
    reactor.reap_me_pool(now + Seconds{1});
    ASSERT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(reactor.find_target(token), nullptr);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    expect_floor(now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
}

TEST_F(SingleReadyMeScaling, ProbeExpiresAtTheConnectDeadlineDuringHandshake) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    reactor.port_public_.store(12345);
    const auto deadline = now + reactor.config_.handshake_timeout;
    reactor.on_me_connected(probe, deadline - Seconds{1});
    ASSERT_EQ(probe.state, Impl::MeConn::State::handshaking);
    reactor.process_deadlines(deadline);
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    reactor.reap_me_pool(deadline);
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    EXPECT_EQ(pool.scale_target, 1U);
}

TEST_F(SingleReadyMeScaling, RecoveryDuringHandshakeDiscardsTheProbe) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    writer->note_staged_reply(now + Seconds{1});
    client.awaiting_reply = false;
    ASSERT_NO_FATAL_FAILURE(queue_handshake(probe));
    reactor.handle_me(probe, EPOLLIN, now + Seconds{1});
    ASSERT_NO_FATAL_FAILURE(receive_pong(probe, now + Seconds{2}));
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    reactor.reap_me_pool(now + Seconds{2});
    expect_floor(now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(client.me, writer);
}

TEST_F(SingleReadyMeScaling, GenerationChangeCancelsTheSpeculativeWriter) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    const auto token = pool.conns.back()->token;
    reactor.advance_me_generation(dc, now + Seconds{1});
    ASSERT_EQ(pool.conns.size(), 2U);
    EXPECT_EQ(reactor.find_target(token), nullptr);
    EXPECT_EQ(pool.conns.back()->generation, pool.desired_generation);
    EXPECT_EQ(pool.serving_generation, writer->generation);
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(client.me, writer);
}

TEST_F(SingleReadyMeScaling, OrdinaryLoadCanKeepTheInFlightWriter) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    writer->clients = 11;
    reactor.scale_me_pool(dc, now + Seconds{10});
    writer->clients = 1;
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_EQ(pool.scale_up_total, 1U);
    EXPECT_FALSE(probe.draining);
    EXPECT_EQ(probe.stall_probe_until, Impl::Time{});
    reactor.handle_me(probe, EPOLLERR, now + Seconds{11});
    reactor.reap_me_pool(now + Seconds{11});
    EXPECT_EQ(pool.conns.size(), 2U);
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 2U);
}

TEST_F(SingleReadyMeScaling, OrdinaryGrowthDoesNotWaiveTheEvictionProof) {
    reactor.config_.handshake_timeout = Seconds{15};
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& reserve = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(reserve));
    reactor.handle_me(reserve, EPOLLIN, now + Seconds{1});
    ASSERT_EQ(reserve.state, Impl::MeConn::State::ready);
    ASSERT_TRUE(reserve.draining);
    EXPECT_FALSE(reserve.rtt_valid);
    writer->clients = 11;
    reactor.scale_me_pool(dc, now + Seconds{10});
    writer->clients = 1;
    ASSERT_EQ(pool.scale_target, 2U);
    ASSERT_FALSE(reserve.draining);
    EXPECT_TRUE(reserve.stall_reserve);
    // Adoption must survive a reconnect before the first proof.
    reactor.handle_me(reserve, EPOLLERR, now + Seconds{11});
    reactor.connect_me(reserve, now + Seconds{12});
    ASSERT_NO_FATAL_FAILURE(queue_handshake(reserve));
    reactor.handle_me(reserve, EPOLLIN, now + Seconds{13});
    ASSERT_EQ(reserve.state, Impl::MeConn::State::ready);
    reactor.evict_slow_me_writers(now + Seconds{70});
    EXPECT_FALSE(writer->draining);
    reactor.send_me_ping(reserve, now + Seconds{70});
    ASSERT_NO_FATAL_FAILURE(receive_pong(reserve, now + Seconds{71}));
    reactor.evict_slow_me_writers(now + Seconds{71});
    EXPECT_TRUE(writer->draining);
    EXPECT_EQ(client.me, writer);
}

TEST_F(SingleReadyMeScaling, MatchingPongAndFinDoNotPromoteTheProbe) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(probe));
    reactor.handle_me(probe, EPOLLIN, now + Seconds{1});
    ASSERT_EQ(probe.state, Impl::MeConn::State::ready);
    ASSERT_NO_FATAL_FAILURE(receive_pong(probe, now + Seconds{2}, 0, 0, true));
    EXPECT_TRUE(probe.rtt_valid);
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(pool.scale_up_total, 0U);
    reactor.reap_me_pool(now + Seconds{2});
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    EXPECT_EQ(client.me, writer);
    EXPECT_EQ(reactor.pick_me(dc), writer);
}

TEST_F(SingleReadyMeScaling, FinWithTheHandshakeNeverCommitsAnExtraWriter) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(probe));
    ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);
    reactor.handle_me(probe, EPOLLIN | EPOLLRDHUP, now + Seconds{1});
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(pool.scale_up_total, 0U);
    reactor.reap_me_pool(now + Seconds{1});
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    expect_floor(now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
}

TEST_F(SingleReadyMeScaling, ReadyProbeWithoutPongExpiresOnItsOriginalDeadline) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(probe));
    reactor.handle_me(probe, EPOLLIN, now + Seconds{1});
    ASSERT_EQ(probe.state, Impl::MeConn::State::ready);
    const auto deadline = now + reactor.config_.handshake_timeout;
    reactor.reap_me_pool(deadline - std::chrono::milliseconds{1});
    ASSERT_EQ(pool.conns.size(), 2U);
    reactor.reap_me_pool(deadline);
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
}

TEST_F(SingleReadyMeScaling, EofBeforePongReturnsQuotaWithoutReconnect) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& probe = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(probe));
    reactor.handle_me(probe, EPOLLIN, now + Seconds{1});
    ASSERT_EQ(probe.state, Impl::MeConn::State::ready);
    ASSERT_FALSE(probe.pending_pings.empty());
    ASSERT_EQ(::shutdown(peer.get(), SHUT_WR), 0);
    reactor.handle_me(probe, EPOLLIN, now + Seconds{2});
    EXPECT_EQ(probe.state, Impl::MeConn::State::backoff);
    EXPECT_EQ(probe.next_attempt, Impl::Time::max());
    reactor.reap_me_pool(now + Seconds{2});
    expect_floor(now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
}

TEST_F(SingleReadyMeScaling, ReconnectedReserveNeedsPongOnItsNewTcpConnection) {
    expect_floor(now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& reserve = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(reserve));
    reactor.handle_me(reserve, EPOLLIN, now + Seconds{1});
    ASSERT_NO_FATAL_FAILURE(receive_pong(reserve, now + Seconds{2}));
    ASSERT_EQ(pool.scale_target, 2U);
    reserve.note_staged_reply(now + Seconds{3});
    reactor.handle_me(reserve, EPOLLERR, now + Seconds{4});
    reactor.connect_me(reserve, now + Seconds{5});
    EXPECT_FALSE(reserve.rtt_valid);
    ASSERT_NO_FATAL_FAILURE(queue_handshake(reserve));
    reactor.handle_me(reserve, EPOLLIN, now + Seconds{6});
    ASSERT_EQ(reserve.state, Impl::MeConn::State::ready);
    reactor.evict_slow_me_writers(now + Seconds{70});
    EXPECT_FALSE(writer->draining);
    reactor.send_me_ping(reserve, now + Seconds{70});
    ASSERT_NO_FATAL_FAILURE(receive_pong(reserve, now + Seconds{71}));
    reactor.evict_slow_me_writers(now + Seconds{71});
    EXPECT_TRUE(writer->draining);
    EXPECT_EQ(client.me, writer);
}

class MediaDemandScaling : public SingleReadyMeScaling {
protected:
    void SetUp() override {
        SingleReadyMeScaling::SetUp();
        if (HasFatalFailure()) return;
        reactor.config_.me_stall_reserve = false;
        reactor.config_.me_media_spare = true;
        reactor.config_.me_clients_per_writer = 400;
        writer->slow_since = {};
        writer->pending_pings.clear();
        writer->unanswered_pings = 0;
        writer->unanswered_since = {};
        writer->rtt_valid = true;
        writer->rtt_last_us = 20000;
        client.awaiting_reply = false;
        writer->clients = 134;  // ceil(400 / 3)
    }

    void two_scale_samples() {
        reactor.scale_me_pool(dc, now);
        ASSERT_EQ(pool.scale_target, 1U);
        reactor.scale_me_pool(dc, now + Seconds{10});
    }
};

TEST_F(MediaDemandScaling, SustainedMediaDemandOpensASecondWriterWithHealthyPong) {
    reactor.scale_me_pool(dc, now);
    EXPECT_EQ(pool.conns.size(), 1U);
    reactor.scale_me_pool(dc, now + Seconds{9});
    EXPECT_EQ(pool.conns.size(), 1U);
    writer->clients = 133;
    reactor.scale_me_pool(dc, now + Seconds{10});
    EXPECT_EQ(pool.conns.size(), 1U);
    writer->clients = 134;
    reactor.scale_me_pool(dc, now + Seconds{20});
    EXPECT_EQ(pool.conns.size(), 1U);
    reactor.scale_me_pool(dc, now + Seconds{30});
    ASSERT_EQ(pool.conns.size(), 2U);
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_EQ(pool.scale_up_total, 1U);
    auto& second = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(second));
    reactor.handle_me(second, EPOLLIN, now + Seconds{31});
    EXPECT_EQ(second.state, Impl::MeConn::State::ready);
    EXPECT_TRUE(second.stall_reserve);
    EXPECT_FALSE(second.rtt_valid);
    EXPECT_EQ(writer->state, Impl::MeConn::State::ready);
    EXPECT_FALSE(writer->draining);
    EXPECT_EQ(client.me, writer);
    EXPECT_EQ(reactor.stats_.snapshot().me_dcs.at("-2").ready_connections, 2U);
}

TEST_F(MediaDemandScaling, MediaSpareRetainsBindingsWhenDemandFalls) {
    ASSERT_NO_FATAL_FAILURE(two_scale_samples());
    ASSERT_EQ(pool.conns.size(), 2U);
    auto& second = *pool.conns.back();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(second));
    reactor.handle_me(second, EPOLLIN, now + Seconds{11});
    ASSERT_EQ(second.state, Impl::MeConn::State::ready);
    auto spare_client = std::make_unique<Impl::Client>();
    constexpr std::uint64_t token = 101;
    spare_client->token = token;
    second.link_client(*spare_client);
    reactor.clients_.emplace(token, std::move(spare_client));

    writer->clients = 80;  // 81 total, above the down threshold
    reactor.scale_me_pool(dc, now + Seconds{20});
    reactor.scale_me_pool(dc, now + Seconds{330});
    EXPECT_EQ(pool.scale_target, 2U);
    writer->clients = 79;  // 80 total, at the down threshold
    reactor.scale_me_pool(dc, now + Seconds{340});
    reactor.scale_me_pool(dc, now + Seconds{630});
    EXPECT_EQ(pool.scale_target, 2U);
    reactor.scale_me_pool(dc, now + Seconds{640});
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_TRUE(second.scale_draining);
    reactor.reap_me_pool(now + Seconds{650});
    ASSERT_EQ(reactor.clients_.count(token), 1U);
    EXPECT_EQ(reactor.clients_.at(token)->me, &second);
    EXPECT_EQ(client.me, writer);
}

TEST_F(MediaDemandScaling, RefusedMediaSpareLeavesNoTargetThatCanWakeAnIdleDc) {
    reactor.config_.me_connections_per_dc = 1;
    ASSERT_NO_FATAL_FAILURE(two_scale_samples());
    EXPECT_EQ(pool.scale_target, 1U);
    reactor.config_.me_connections_per_dc = 4;
    reactor.budget_used_ = reactor.config_.global_buffer_bytes;
    reactor.scale_me_pool(dc, now + Seconds{20});
    reactor.scale_me_pool(dc, now + Seconds{30});
    EXPECT_EQ(pool.scale_target, 1U);
    reactor.budget_used_ = 0;
    reactor.shared_->me_connections_per_dc_total.store(1);
    // Discretionary capacity must never use the quota exemption for replacing
    // two members of an old generation that are still draining.
    for (int i = 0; i < 2; ++i) {
        auto old = std::make_unique<Impl::MeConn>();
        old->generation = pool.desired_generation - 1;
        old->draining = true;
        pool.conns.push_back(std::move(old));
    }
    reactor.scale_me_pool(dc, now + Seconds{40});
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(pool.scale_up_total, 0U);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 1U);
    ASSERT_EQ(pool.conns.size(), 3U);
    pool.conns.pop_back();
    pool.conns.pop_back();
    reactor.shared_->me_connections_per_dc_total.store(2);
    writer->unlink_client(client);
    writer->clients = 0;
    reactor.scale_me_pool(dc, now + Seconds{50});
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(pool.conns.size(), 1U);
}

TEST_F(MediaDemandScaling, SmallWriterTargetsStillRequireTwoMediaClients) {
    reactor.config_.me_clients_per_writer = 2;
    writer->clients = 1;
    ASSERT_NO_FATAL_FAILURE(two_scale_samples());
    EXPECT_EQ(pool.scale_target, 1U);
    writer->clients = 2;
    reactor.scale_me_pool(dc, now + Seconds{20});
    EXPECT_EQ(pool.scale_target, 1U);
    reactor.scale_me_pool(dc, now + Seconds{30});
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_EQ(pool.conns.size(), 2U);
    writer->clients = 1;
    reactor.scale_me_pool(dc, now + Seconds{40});
    reactor.scale_me_pool(dc, now + Seconds{340});
    EXPECT_EQ(pool.scale_target, 1U);
    EXPECT_EQ(client.me, writer);
}

TEST_F(MediaDemandScaling, EarlyMediaGrowthDoesNotApplyToPositiveDc) {
    auto metadata = std::make_shared<mtdd::MeMetadata>(*reactor.metadata_snapshot_);
    auto endpoint = metadata->endpoints.front();
    endpoint.dc = 2;
    metadata->endpoints.push_back(endpoint);
    reactor.metadata_snapshot_ = std::move(metadata);
    const auto now_positive = now + Seconds{1};
    auto* positive = reactor.ensure_me(2, now_positive);
    ASSERT_NE(positive, nullptr);
    positive->state = Impl::MeConn::State::ready;
    positive->clients = 134;
    auto& positive_pool = reactor.me_pool_.at(2);
    positive_pool.serving_generation = positive_pool.desired_generation;
    reactor.scale_me_pool(2, now_positive);
    reactor.scale_me_pool(2, now_positive + Seconds{10});
    EXPECT_EQ(positive_pool.scale_target, 1U);
    EXPECT_EQ(positive_pool.conns.size(), 1U);
}

TEST_F(MediaDemandScaling, UsesAReadyDrainingWriterWithoutTakingAnotherSlot) {
    pool.scale_target = 2;
    (void)reactor.ensure_me(dc, now);
    ASSERT_EQ(pool.conns.size(), 2U);
    auto* const existing = pool.conns.back().get();
    ASSERT_NO_FATAL_FAILURE(queue_handshake(*existing));
    reactor.handle_me(*existing, EPOLLIN, now);
    ASSERT_EQ(existing->state, Impl::MeConn::State::ready);
    existing->draining = existing->scale_draining = true;
    pool.scale_target = 1;
    reactor.shared_->me_connections_per_dc_total.store(2);
    ASSERT_NO_FATAL_FAILURE(two_scale_samples());
    ASSERT_EQ(pool.conns.size(), 2U);
    EXPECT_EQ(pool.conns.back().get(), existing);
    EXPECT_EQ(pool.scale_target, 2U);
    EXPECT_FALSE(existing->draining);
    EXPECT_EQ(reactor.shared_->me_writers_of(dc), 2U);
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

TEST(MeAudit, ActiveEndpointDrainHasOneBudgetAcrossSiblingReadinessAndFallback) {
    using namespace std::chrono_literals;
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("endpoint-drain");
    auto& reactor = *test.reactor;
    reactor.metadata_snapshot_ = me_metadata(1);
    auto& pool = reactor.me_pool_[2];
    pool.serving_generation = pool.desired_generation = 2;
    pool.endpoint_only = true;
    const auto now = Impl::Clock::now();
    auto& old = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    old.dc = 2;
    old.generation = 1;
    old.meta = me_metadata(2);
    old.state = Impl::MeConn::State::ready;
    reactor.clients_[123] = std::make_unique<Impl::Client>();
    auto& client = *reactor.clients_.at(123);
    client.token = 123;
    client.last_activity = now;
    reactor.attach_to_me(client, old);

    reactor.drain_me_generations_below(pool, 2, now);
    ASSERT_TRUE(old.endpoint_drain);
    const auto limit = old.endpoint_drain->limit;
    EXPECT_GE(limit, now + 600s);
    EXPECT_LT(limit, now + 900s);
    reactor.drain_me_generations_below(pool, 2, now + 10s);
    EXPECT_EQ(old.draining_deadline, now + 300s);
    // A previous DC can trigger a readiness check before this DC has
    // processed the new snapshot. Never restore a writer with the old key.
    auto rotated = me_metadata(1);
    rotated->secret.front() ^= 1;
    reactor.metadata_snapshot_ = rotated;
    EXPECT_FALSE(reactor.restore_me_serving_generation());
    reactor.metadata_snapshot_ = me_metadata(1);
    ASSERT_TRUE(reactor.restore_me_serving_generation());
    auto& successor = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    successor.dc = 2;
    successor.generation = 2;
    successor.state = Impl::MeConn::State::ready;
    pool.serving_generation = 2;
    reactor.drain_me_generations_below(pool, 2, now + 20s);
    ASSERT_TRUE(old.endpoint_drain);
    EXPECT_EQ(old.endpoint_drain->limit, limit);
    EXPECT_EQ(old.draining_deadline, now + 300s);

    client.last_me_payload = now + 299s;
    reactor.reap_me_pool(now + 300s);
    ASSERT_TRUE(reactor.clients_.contains(123));
    ASSERT_EQ(pool.conns.size(), 2U);
    EXPECT_EQ(old.draining_deadline, now + 600s);
    client.last_me_payload = limit - 1ms;
    reactor.reap_me_pool(limit);
    EXPECT_TRUE(reactor.clients_.empty());
    ASSERT_EQ(pool.conns.size(), 1U);
    EXPECT_EQ(pool.conns.front().get(), &successor);
}

TEST(MeAudit, MeLostCountsOnlyRelayClosesBySignedDcAndCause) {
    using Impl = mtdd::Runtime::Impl;
    using mtdd::control::RelayCloseReason;
    AuditReactor test("me-lost-causes");
    auto& reactor = *test.reactor;
    const auto now = Impl::Clock::now();
    const auto cutoff = now + mtdd::detail::me_drain_deadline();
    auto add_writer = [&](std::int16_t dc, Impl::Time deadline) -> Impl::MeConn& {
        auto& members = reactor.me_pool_[dc].conns;
        auto& me = *members.emplace_back(std::make_unique<Impl::MeConn>());
        me.dc = dc;
        me.state = Impl::MeConn::State::ready;
        me.draining = true;
        me.draining_deadline = deadline;
        return me;
    };
    auto add_client = [&](Impl::MeConn& me, std::uint64_t token) -> Impl::Client& {
        auto& client = *(reactor.clients_[token] = std::make_unique<Impl::Client>());
        client.token = token;
        client.phase = Impl::Client::Phase::relay;
        me.link_client(client);
        return client;
    };

    auto& old = add_writer(4, now);
    old.endpoint_drain = Impl::MeConn::EndpointDrain{now, cutoff};
    add_client(old, 200);
    add_client(old, 201).last_me_payload = now;
    reactor.reap_me_pool(now);
    EXPECT_FALSE(reactor.clients_.contains(200));
    ASSERT_TRUE(reactor.clients_.contains(201));
    reactor.reap_me_pool(cutoff);
    EXPECT_FALSE(reactor.clients_.contains(201));

    auto& failed = add_writer(-4, cutoff);
    failed.endpoint_drain = Impl::MeConn::EndpointDrain{now, cutoff};
    add_client(failed, 202);
    add_client(failed, 203).phase = Impl::Client::Phase::tls_handshake;
    reactor.note_close(add_client(failed, 204), RelayCloseReason::remote_close);
    reactor.fail_me(failed, cutoff);
    reactor.fail_me(failed, cutoff);
    reactor.reap_me_pool(cutoff);

    auto& retired = add_writer(-4, cutoff);
    add_client(retired, 205);
    (void)add_writer(4, cutoff);  // An empty retirement never closes a relay.
    reactor.reap_me_pool(cutoff);
    EXPECT_TRUE(reactor.clients_.empty());

    const auto snap = test.stats.snapshot();
    using CauseCounts = std::array<std::uint64_t, mtdd::control::kMeLostCauses>;
    EXPECT_EQ(snap.me_dcs.at("4").relay_closes_by_cause, (CauseCounts{1, 1, 0, 0}));
    EXPECT_EQ(snap.me_dcs.at("-4").relay_closes_by_cause, (CauseCounts{0, 0, 1, 1}));
    std::uint64_t total = 0;
    for (const auto& [dc, counters] : snap.me_dcs) {
        for (const auto count : counters.relay_closes_by_cause) total += count;
    }
    EXPECT_EQ(total, 4U);
    EXPECT_EQ(snap.relay_closes_total[static_cast<std::size_t>(RelayCloseReason::me_lost)], total);
    EXPECT_EQ(snap.relay_closes_total[static_cast<std::size_t>(RelayCloseReason::remote_close)], 1U);
}

TEST(MeAudit, AnotherMetadataChangeCancelsTheExtensionAndPreservesShorterDrains) {
    using namespace std::chrono_literals;
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("endpoint-churn");
    auto& reactor = *test.reactor;
    reactor.config_.me_connections_per_dc = 1;
    reactor.metadata_snapshot_ = me_metadata(1);
    reactor.next_me_generation_ = 2;
    auto& pool = reactor.me_pool_[2];
    pool.serving_generation = pool.desired_generation = 2;
    pool.endpoint_only = true;
    const auto now = Impl::Clock::now();
    auto& old = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    old.dc = 2;
    old.generation = 1;
    old.meta = me_metadata(2);
    old.state = Impl::MeConn::State::ready;
    auto& current = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
    current.dc = 2;
    current.generation = 2;
    current.meta = reactor.metadata_snapshot_;
    current.state = Impl::MeConn::State::ready;
    reactor.drain_me_generations_below(pool, 2, now);
    ASSERT_TRUE(old.endpoint_drain);
    old.draining_deadline = now + 600s;

    // A rekey back to the original bytes still invalidates the extension.
    reactor.advance_me_generation(2, now + 301s, true);
    EXPECT_EQ(old.draining_deadline, now + 300s);
    EXPECT_FALSE(old.endpoint_drain);
    reactor.drain_me_generations_below(pool, 3, now + 302s);
    EXPECT_FALSE(current.endpoint_drain);
    EXPECT_FALSE(reactor.restore_me_serving_generation());
    current.draining_deadline = now + 322s;  // shorter slow-writer deadline
    reactor.drain_me_generations_below(pool, 3, now + 303s);
    reactor.drain_me_pool(2, now + 304s);
    EXPECT_EQ(current.draining_deadline, now + 322s);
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

    // A replacement may be ready while still waiting for its first PONG.
    slow->rtt_valid = false;
    test.reactor->publish_me_pool(2);
    snapshot = test.reactor->stats_.snapshot();
    EXPECT_EQ(snapshot.me_dcs.at("2").ping_rtt_us, 0U);
    slow->rtt_valid = true;
    slow->rtt_ema_us = 8'000.0;
    test.reactor->publish_me_rtt(2);
    EXPECT_EQ(test.reactor->stats_.snapshot().me_dcs.at("2").ping_rtt_us, 8'000U);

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

TEST(MeAudit, FailedSuccessorRollsBackOnlyItsSignedDc) {
    using Impl = mtdd::Runtime::Impl;
    AuditReactor test("signed-dc-rollback");
    auto& reactor = *test.reactor;
    reactor.enabled_users_ = 1;
    auto snapshot = me_metadata(1);
    auto media = snapshot->endpoints.front();
    media.dc = -2;
    snapshot->endpoints.push_back(media);
    reactor.metadata_snapshot_ = snapshot;

    const auto now = Impl::Clock::now();
    for (const auto dc : std::array<std::int16_t, 2>{2, -2}) {
        auto& pool = reactor.me_pool_[dc];
        pool.serving_generation = pool.desired_generation = 2;
        pool.endpoint_only = true;
        for (std::uint64_t generation : {1U, 2U}) {
            auto& writer = *pool.conns.emplace_back(std::make_unique<Impl::MeConn>());
            writer.dc = dc;
            writer.generation = generation;
            writer.meta = snapshot;
            writer.state = Impl::MeConn::State::ready;
        }
        reactor.drain_me_generations_below(pool, 2, now);
        ASSERT_TRUE(pool.conns.front()->endpoint_drain);
    }

    auto& primary = reactor.me_pool_.at(2);
    auto& media_pool = reactor.me_pool_.at(-2);
    media_pool.conns.back()->state = Impl::MeConn::State::backoff;
    reactor.recompute_ready();

    EXPECT_TRUE(test.stats.ready());
    EXPECT_EQ(media_pool.serving_generation, 1U);
    EXPECT_EQ(media_pool.desired_generation, 2U);
    EXPECT_FALSE(media_pool.conns.front()->draining);
    EXPECT_EQ(primary.serving_generation, 2U);
    EXPECT_TRUE(primary.conns.front()->draining);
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
    old_me->meta = me_metadata(2);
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
    idle_me->meta = me_metadata(2);
    idle_me->out.emplace(test.config.connection_queue_bytes);
    pool.conns.push_back(std::move(idle_owned));

    pool.endpoint_only = true;
    test.reactor->drain_me_generations_below(pool, 2, mtdd::Runtime::Impl::Clock::now());
    ASSERT_TRUE(old_me->draining);
    ASSERT_TRUE(idle_me->draining);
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
    client.ensure_hs().held_server_hello = hello;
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
    EXPECT_TRUE(client.held_server_hello_empty());
    EXPECT_EQ(client.hs ? client.hs->held_server_hello.capacity() : 0U, 0U);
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

// The WEB queues count in the reactor's budget, but a WEB stream's input
// already waits (and is counted) in its session: taking it into the relay
// adds nothing. A budget full of WEB queues must still let the streams that
// drain them read, or neither the queues nor the budget ever empty.
TEST(MeAudit, WebQueuesInTheBudgetDoNotStopTheStreamsThatDrainThem) {
    using Impl = mtdd::Runtime::Impl;
    CountingPort port;  // outlives the reactor, which ends the stream
    AuditReactor test("web-budget");
    Impl& reactor = *test.reactor;
    const auto now = Impl::Clock::now();
    const std::size_t limit = test.config.global_buffer_bytes;

    auto web = std::make_unique<Impl::Client>();
    web->token = 4301;
    web->pipe = std::make_unique<Impl::PipeStream>(reactor, web->token, port);
    Impl::Client& stream = *reactor.clients_.emplace(web->token, std::move(web)).first->second;
    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets), 0);
    mtdd::io::UniqueFd peer(sockets[1]);
    auto tcp = std::make_unique<Impl::Client>();
    tcp->token = 4302;
    tcp->fd.reset(sockets[0]);
    Impl::Client& socket_client =
        *reactor.clients_.emplace(tcp->token, std::move(tcp)).first->second;

    // Every byte in use is WEB queues.
    reactor.web_accounted_ = limit;
    reactor.budget_used_ = limit;
    EXPECT_TRUE(reactor.client_may_read(stream, now));
    EXPECT_FALSE(stream.budget_paused);
    EXPECT_FALSE(reactor.client_may_read(socket_client, now)) << "a socket read is new memory";
    EXPECT_TRUE(socket_client.budget_paused);

    // The relay's own buffers fill as well: the stream waits too...
    reactor.budget_used_ = 2 * limit;
    EXPECT_FALSE(reactor.client_may_read(stream, now));
    EXPECT_TRUE(stream.budget_paused);
    // ...and resumes once they drain, with the WEB queues still in place.
    reactor.budget_used_ = limit;
    reactor.unpause_clients_if_possible(now);
    EXPECT_FALSE(stream.budget_paused);
    EXPECT_TRUE(socket_client.budget_paused) << "the socket waits for the WEB queues";
    EXPECT_EQ(reactor.paused_clients_.size(), 1U);

    reactor.web_accounted_ = 0;
    reactor.budget_used_ = 0;
    reactor.unpause_clients_if_possible(now);
    EXPECT_FALSE(socket_client.budget_paused);
    EXPECT_TRUE(reactor.paused_clients_.empty());
}

namespace {

class MeWriterChoice : public testing::Test {
protected:
    using Impl = mtdd::Runtime::Impl;
    using State = Impl::MeConn::State;

    Impl::MeConn& writer(std::size_t clients, std::int16_t dc = 2) {
        auto connection = std::make_unique<Impl::MeConn>();
        connection->dc = dc;
        connection->state = State::ready;
        connection->clients = clients;
        auto& pool = reactor.me_pool_[dc];
        pool.conns.push_back(std::move(connection));
        return *pool.conns.back();
    }

    void make_stalled(Impl::MeConn& connection) {
        connection.rtt_last_us = 8'000'000;
        connection.pending_pings.emplace_back(1, now - std::chrono::seconds(8));
    }

    AuditReactor test{"writer-choice"};
    Impl& reactor = *test.reactor;
    const Impl::Time now = Impl::Clock::now();
};

TEST_F(MeWriterChoice, DoNotBindNewClientToDoomedWriter) {
    auto& doomed = writer(10, -2);
    doomed.failure_deferred = true;
    EXPECT_EQ(reactor.pick_me(-2), &doomed) << "caller preserves me_unavailable";
    auto& healthy = writer(40, -2);
    EXPECT_EQ(reactor.pick_me(-2), &healthy);
    EXPECT_EQ(reactor.pick_me(-2, false), &doomed);
    doomed.failure_deferred = false;
    EXPECT_EQ(reactor.pick_me(-2), &doomed);
}

TEST_F(MeWriterChoice, DeferPressuredMediaBaselineOnlyWithComparableHealthyPeer) {
    auto& busy = writer(100, -2);
    const auto high = reactor.config_.connection_queue_bytes * 3 / 4;
    busy.stage_frame(Bytes(high));
    EXPECT_EQ(reactor.pick_me(-2), &busy);
    auto& peer = writer(110, -2);
    EXPECT_EQ(reactor.pick_me(-2), &peer);
    EXPECT_EQ(reactor.pick_me(-2, false), &busy);
    peer.clients = 127;
    EXPECT_EQ(reactor.pick_me(-2), &busy);
    peer.clients = 110;
    peer.budget_paused = true;
    EXPECT_EQ(reactor.pick_me(-2), &busy);
    peer.budget_paused = false;
    peer.failure_deferred = true;
    EXPECT_EQ(reactor.pick_me(-2), &busy);
    peer.failure_deferred = false;
    busy.clear_frames();
    busy.stage_frame(Bytes(high - 1));
    EXPECT_EQ(reactor.pick_me(-2), &busy);
    EXPECT_EQ(busy.clients, 100u);
    EXPECT_EQ(peer.clients, 110u);
}

TEST_F(MeWriterChoice, TimelyPongsCannotMaskDelayedMediaWithBusyFastCandidate) {
    using namespace std::chrono_literals;
    auto& slow = writer(100, -2);
    slow.first_replies[0] = {23, 0, now - 4s};
    slow.first_replies[1] = {24, 0, now - 4s};
    auto& fast = writer(110, -2);
    fast.last_fast_first_reply = now;
    fast.failure_deferred = true;
    EXPECT_EQ(reactor.pick_me(-2), &slow);
    fast.failure_deferred = false;
    EXPECT_EQ(reactor.pick_me(-2), &fast);
}

TEST_F(MeWriterChoice, PreserveSlowSignalsAcrossPartialPongsWithBoundedBookkeeping) {
    using namespace std::chrono_literals;
    auto& me = writer(10, -2);
    me.session = std::move(make_ready().session);
    me.out.emplace(test.config.connection_queue_bytes);
    me.token = reactor.add_target({Impl::Kind::me, &me});
    me.ping_token = reactor.add_target({Impl::Kind::me_ping, &me});
    const auto k = reactor.ping_tuning_.max_unanswered;
    ASSERT_EQ(k, 3U);
    for (int i = 0; i < 10; ++i) {
        const auto start = now + i * 75s;
        for (int j = 0; j < 3; ++j) {
            reactor.on_me_ping_deadline(me, start + j * 25s);
            ASSERT_EQ(me.state, State::ready);
        }
        const auto first = me.pending_pings.front().first;
        reactor.handle_me_pong(me, first, start + 74s);
        EXPECT_GE(me.rtt_last_us, 74000000U);
        EXPECT_EQ(me.unanswered_pings, 0U);
        EXPECT_LE(me.pending_pings.size(), 16U);
        if (i == 3) { EXPECT_EQ(me.rtt_last_us, 224000000U); }
        EXPECT_EQ(me.clients, 10U);
    }
    EXPECT_EQ(me.untimed_ping_floor, 0);
    for (int j = 0; j < 3; ++j) reactor.send_me_ping(me, now + 750s + j * 25s);
    const auto expired = me.untimed_ping_floor;
    ASSERT_GT(expired, 0);
    const auto pongs = [&] { return test.stats.me_snapshot().me_dcs.at("-2").pongs_received_total; };
    const auto seen = pongs();
    const auto saved_rtt = me.rtt_last_us;
    ASSERT_EQ(me.unanswered_pings, 3U);
    reactor.handle_me_pong(me, expired - 1, now + 801s);
    EXPECT_EQ(me.unanswered_pings, 3U);
    reactor.handle_me_pong(me, expired, now + 802s);
    EXPECT_EQ(pongs(), seen + 1);
    EXPECT_EQ(me.unanswered_pings, 0U);
    EXPECT_EQ(me.rtt_last_us, saved_rtt);
    reactor.send_me_ping(me, now + 803s);
    reactor.handle_me_pong(me, expired, now + 804s);
    EXPECT_EQ(pongs(), seen + 1);
    EXPECT_EQ(me.unanswered_pings, 1U);
    const auto latest = me.pending_pings.back().first;
    reactor.handle_me_pong(me, latest, now + 805s);
    EXPECT_EQ(me.untimed_ping_floor, 0);
    EXPECT_EQ(me.rtt_last_us, 2000000U);
    me.untimed_ping_floor = 1;
    me.reset_ping_history();
    EXPECT_EQ(me.untimed_ping_floor, 0);
    EXPECT_TRUE(me.pending_pings.empty());
    reactor.remove_target(me.ping_token);
    reactor.remove_target(me.token);
    me.ping_token = 0;
    me.token = 0;
}

TEST_F(MeWriterChoice, PrefersResponsiveWriterAtComparableLoad) {
    auto& stalled = writer(200);
    make_stalled(stalled);
    auto& responsive = writer(230);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    responsive.clients = 401;
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    responsive.clients = 402;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
}

TEST_F(MeWriterChoice, NewMediaConnectionPrefersRecentFirstReplyDespiteHealthyPongs) {
    using namespace std::chrono_literals;
    constexpr std::int16_t dc = -2;
    auto& delayed = writer(100, dc);
    auto& sibling = writer(110, dc);
    for (auto* connection : {&delayed, &sibling}) {
        connection->pending_pings.emplace_back(1, now - 20ms);
        reactor.handle_me_pong(*connection, 1, now);
        ASSERT_EQ(connection->rtt_last_us, 20000U);
    }

    delayed.first_replies[0] = {101, 0, now - 4s};
    delayed.first_replies[1] = {102, 4096, now - 4s};
    Impl::Client answered;
    answered.token = 201;
    answered.first_reply_slot = 0;
    sibling.first_replies[0] = {answered.token, 0, now - 100ms};
    reactor.finish_me_first_reply(sibling, answered, now);
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "queued bytes are not a second first reply wait";

    delayed.first_replies[1].write_end = 0;
    EXPECT_EQ(reactor.pick_me(dc, false), &delayed) << "maintaining the pool does not divert a client";
    EXPECT_EQ(reactor.pick_me(dc), &sibling);
    EXPECT_EQ(delayed.clients, 100U);
    EXPECT_EQ(sibling.clients, 110U);

    sibling.clients = 127;
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "do not overload the sibling";
    sibling.clients = 110;
    sibling.budget_paused = true;
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "a locally paused sibling cannot serve";
    sibling.budget_paused = false;
    sibling.first_replies[0] = {202, 0, now - 4s};
    sibling.first_replies[1] = {203, 0, now - 4s};
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "fallback if both writers are delayed";
    sibling.first_replies = {};

    sibling.last_fast_first_reply = now - 4s;
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "the sibling's fast reply must be recent";
    sibling.last_fast_first_reply = now;
    delayed.first_replies[0].since = now - 12s;
    EXPECT_EQ(reactor.pick_me(dc), &delayed) << "late evidence expires";
    EXPECT_NE(test.stats.prometheus_text().find(
                  "mtdd_me_first_reply_total{dc=\"-2\",event=\"preferred_sibling\"} 1\n"),
              std::string::npos);
}

TEST_F(MeWriterChoice, FirstReplyEvidenceDoesNotAffectPositiveDc) {
    using namespace std::chrono_literals;
    auto& delayed = writer(10);
    auto& sibling = writer(12);
    delayed.first_replies[0] = {101, 0, now - 4s};
    delayed.first_replies[1] = {102, 0, now - 4s};
    sibling.last_fast_first_reply = now;
    EXPECT_EQ(reactor.pick_me(2), &delayed);
}

TEST_F(MeWriterChoice, LimitsTheBiasFromAnIsolatedPingSignal) {
    auto& candidate = writer(200);
    auto& responsive = writer(230);
    candidate.pending_pings.emplace_back(1, now - std::chrono::seconds(8));
    candidate.pending_pings.emplace_back(2, now);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    responsive.clients = 252;
    candidate.unanswered_since = now - std::chrono::seconds(8);
    EXPECT_EQ(reactor.pick_me(2), &candidate);
    candidate.pending_pings.back().second = now - std::chrono::seconds(4);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    candidate.pending_pings.pop_back();
    candidate.rtt_last_us = 8'000'000;
    EXPECT_EQ(reactor.pick_me(2), &responsive);

    // Both an isolated RTT sample and the observed slow marker merit the
    // smaller bias. Once the signals clear, ordinary balancing resumes.
    candidate.pending_pings.clear();
    EXPECT_EQ(reactor.pick_me(2), &candidate);
    responsive.clients = 230;
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    candidate.rtt_last_us = 10'000;
    candidate.slow_since = now - std::chrono::seconds(8);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    candidate.slow_since = Impl::Time{};
    EXPECT_EQ(reactor.pick_me(2), &candidate);
}

TEST_F(MeWriterChoice, KeepsReadyPriorityAndDropsDrainingWritersFromSelection) {
    auto& stalled = writer(1);
    make_stalled(stalled);
    auto& draining = writer(0);
    draining.draining = true;
    auto& connecting = writer(0);
    connecting.state = State::connecting;
    auto& retry = writer(0);
    retry.state = State::backoff;
    auto& other_dc = writer(0, 4);
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    EXPECT_EQ(reactor.pick_me(4), &other_dc);
    EXPECT_EQ(reactor.pick_me(3), nullptr);
    stalled.draining = true;
    EXPECT_EQ(reactor.pick_me(2), &connecting);
}

TEST_F(MeWriterChoice, PreservesQueueOrderingWhenAllReadyWritersAreSlow) {
    auto& first = writer(200);
    make_stalled(first);
    auto& second = writer(200);
    second.rtt_last_us = 8'000'000;
    EXPECT_EQ(reactor.pick_me(2), &first);
    first.stage_frame(Bytes{1});
    EXPECT_EQ(reactor.pick_me(2), &second);
    second.fast_out.push_back(1);
    EXPECT_EQ(reactor.pick_me(2), &first);
    second.clients = 199;
    EXPECT_EQ(reactor.pick_me(2), &second);

    first.pending_pings.clear();
    first.rtt_last_us = 0;
    second.rtt_last_us = 0;
    second.clients = 200;
    EXPECT_EQ(reactor.pick_me(2), &first);
    second.fast_out.clear();
    EXPECT_EQ(reactor.pick_me(2), &second);
}

TEST_F(MeWriterChoice, SkipsPressuredSiblingsWhenDivertingNewSessions) {
    auto& stalled = writer(0);
    make_stalled(stalled);
    auto& pressured = writer(0);
    pressured.stage_frame(Bytes(reactor.config_.connection_queue_bytes * 3 / 4));
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    auto& responsive = writer(1);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    responsive.clients = 2;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
}

TEST_F(MeWriterChoice, UsesRecentPayloadAsFallbackWhenPongsAreMissing) {
    auto& stalled = writer(200);
    make_stalled(stalled);
    auto& relaying = writer(230);
    relaying.pending_pings.emplace_back(1, now - std::chrono::seconds(8));
    relaying.last_answer_at = now;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    relaying.last_staged_answer = now - std::chrono::seconds(4);
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    relaying.last_staged_answer = now;
    EXPECT_EQ(reactor.pick_me(2), &relaying);

    auto& responsive = writer(240);
    EXPECT_EQ(reactor.pick_me(2), &responsive);
    responsive.draining = true;
    relaying.clients = 252;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    relaying.clients = 230;
    relaying.last_staged_answer = Impl::Time{};
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    relaying.pending_pings.clear();
    EXPECT_EQ(reactor.pick_me(2), &relaying);
}

TEST_F(MeWriterChoice, DivertsNewSessionsFromPausedReadersWithinTheSmallMargin) {
    auto& paused = writer(200);
    paused.budget_paused = true;
    EXPECT_EQ(reactor.pick_me(2), &paused);
    auto& ready = writer(230);
    EXPECT_EQ(reactor.pick_me(2), &ready);
    ready.clients = 252;
    EXPECT_EQ(reactor.pick_me(2), &paused);
    ready.clients = 230;
    ready.budget_paused = true;
    EXPECT_EQ(reactor.pick_me(2), &paused);
    paused.budget_paused = false;
    EXPECT_EQ(reactor.pick_me(2), &paused);
}

TEST_F(MeWriterChoice, SkipsBudgetPausedAlternatives) {
    auto& stalled = writer(200);
    make_stalled(stalled);
    auto& paused = writer(210);
    paused.budget_paused = true;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    paused.pending_pings.emplace_back(1, now - std::chrono::seconds(8));
    paused.last_staged_answer = now;
    EXPECT_EQ(reactor.pick_me(2), &stalled);
    paused.budget_paused = false;
    EXPECT_EQ(reactor.pick_me(2), &paused);
}

}  // namespace

// ---------------------------------------------------------------------------
// Unique-IP history: a new period starts with everyone who is online
// ---------------------------------------------------------------------------

// The one reactor that saw the change counts them, a few shards per tick: all
// at once would stop its clients at the top of every hour.
TEST(IpHistorySeed, NewHourCountsOnlineAddressesOverSeveralTicks) {
    CapReactors test(2, 0);
    test.stats.enable_ip_history();
    ASSERT_EQ(test.stats.pool().apply(nlohmann::json::parse(
                  R"({"profiles":{"main":{"users":["pool"],"hll_key":")" + std::string(64, 'a') +
                  R"(","ad_tags":[{"ad_tag":")" + std::string(32, '1') + R"(","weight":1}]}}})")),
              "");
    constexpr std::uint32_t kOnline = 6000;  // every second in the pool, every third active
    for (std::uint32_t i = 0; i < kOnline; ++i) {
        mtdd::detail::IpKey ip{0x20, 0x01, 0x0d, 0xb8};
        ip[6] = static_cast<std::uint8_t>(i >> 8);
        ip[7] = static_cast<std::uint8_t>(i);
        auto& shard = test.shared->ip_shard_for(ip);
        const std::string user = i % 2 == 0 ? "pool" : "other";
        shard.unique_ip_counts[ip] = 1;
        shard.user_unique_ip_counts[{user, ip}] = 1;
        if (i % 3 == 0) {
            shard.active_ip_counts[ip] = 1;
            shard.user_active_ip_counts[{user, ip}] = 1;
        }
    }
    const auto history = [&] { return test.stats.snapshot().unique_ip_history; };
    const auto next_hour = std::chrono::duration_cast<std::chrono::seconds>(
                               std::chrono::system_clock::now().time_since_epoch())
                               .count() + 3600;
    const auto now = mtdd::Runtime::Impl::Clock::now();
    test.at(0).refresh_ip_history(next_hour);
    test.at(1).refresh_ip_history(next_hour);  // the change is already taken
    test.at(1).housekeeping(now);
    EXPECT_EQ(history().hour, 0U);

    test.at(0).housekeeping(now);
    EXPECT_GT(history().hour, 0U);
    EXPECT_LT(history().hour, kOnline / 2);
    for (int tick = 0; tick < 20; ++tick) test.at(0).housekeeping(now);
    EXPECT_EQ(test.at(0).ip_seed_shard_, mtdd::detail::SharedState::kIpShards);
    // The sketches are estimates with a standard error of 3.25%.
    EXPECT_NEAR(static_cast<double>(history().hour), 6000.0, 1200.0);
    EXPECT_NEAR(static_cast<double>(history().hour_active), 2000.0, 400.0);
    const auto pool = test.stats.pool().view()["profiles"]["main"]["hll"];
    EXPECT_NEAR(pool["hour"].get<double>(), 3000.0, 600.0);
    EXPECT_NEAR(pool["hour_active"].get<double>(), 1000.0, 200.0);
}
