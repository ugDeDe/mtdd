#include "../support/runtime_fixture.hpp"
#include "mtdd/reactor_ring.hpp"

#include <cstdlib>
#include <system_error>

namespace {

bool ring_available() {
    try {
        mtdd::io::ReactorRing probe;
        return true;
    } catch (const std::system_error&) {
        return false;
    }
}

void require_ring(mtdd::Config& config) {
    config.reactor_backend = mtdd::ReactorBackend::io_uring;
    config.masking = false;
}

}  // namespace

TEST(ReactorHybrid, ReceivesHelloAndRelaysAfterDescriptorReuse) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    FakeMe me{me_secret(), 10, 0ms, 1, 0ms, 0ms, true, 0, 5000};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) {
        require_ring(config);
        // Ten abandoned connects per round run back to back; keep the global
        // caps above a burst so slow ASan/parallel runs test descriptor reuse
        // instead of tripping the fixture's 32-handshake overload limit.
        config.max_connections = 256;
        config.max_handshakes = 256;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    for (std::uint8_t round = 1; round <= 10; ++round) {
        for (int i = 0; i < 10; ++i) {
            mtdd::io::UniqueFd abandoned(connect_loopback(daemon.port()));
            ASSERT_TRUE(abandoned.valid());
        }
        TestClient client(daemon.port(), secret_bytes());
        ASSERT_TRUE(client.send_hello(0, round));
        ASSERT_TRUE(client.start_obfuscation(2));
        ASSERT_TRUE(client.send_message(burst_payload(0)));
        Bytes response;
        ASSERT_TRUE(client.read_message(response));
        EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
    }
}

TEST(ReactorHybrid, ReopensListenerAfterCapAndCancelsQuietReadsOnShutdown) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    Daemon daemon(1, false, [](mtdd::Config& config) {
        require_ring(config);
        config.max_connections = 1;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    mtdd::io::UniqueFd first(connect_loopback(daemon.port()));
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(wait_for([&] { return daemon.accepted_per_worker().front() == 1; }, 2s));
    first.close();
    TestClient next(daemon.port(), secret_bytes());
    ASSERT_TRUE(next.send_hello());
    daemon.stop();
    EXPECT_EQ(daemon.accepted_per_worker().front(), 2U);
}

TEST(ReactorHybrid, AutomaticUsesEpollWhenRingBuffersWouldExhaustBudget) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.global_buffer_bytes = 2U << 20;
        config.reactor_backend = mtdd::ReactorBackend::automatic;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient client(daemon.port(), secret_bytes());
    EXPECT_TRUE(client.send_hello());
}

TEST(ReactorHybrid, ExplicitRingRequiresRoomForItsReadBuffers) {
    Services services(1, false, [](mtdd::Config& config) {
        require_ring(config);
        config.global_buffer_bytes = 2U << 20;
    });
    mtdd::Runtime runtime(services.config, *services.store, services.stats, *services.metadata,
                          services.barrier);
    runtime.request_stop();
    EXPECT_THROW(runtime.run(), std::system_error);
}

TEST(ReactorHybrid, SilentConnectionFallsBackToSiteAfterHelloMaskingTimeout) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    EchoBackend echo;
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        config.reactor_backend = mtdd::ReactorBackend::io_uring;
        config.masking = true;
        config.fallback_port = echo.port();
        config.handshake_timeout = 10s;
        config.hello_masking_timeout = 200ms;
    });
    const int fd = connect_loopback(daemon.port());
    ASSERT_GE(fd, 0);
    EXPECT_TRUE(wait_for([&] { return echo.accepted() >= 1U; }, 3000ms));
    const Bytes later{'G', 'E', 'T', ' ', '/'};
    ASSERT_TRUE(send_all(fd, later));
    Bytes echoed(later.size());
    ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000));
    EXPECT_EQ(echoed, later);
    ::close(fd);
}

TEST(ReactorHybrid, PartialClientHelloWithRingReadForwardsBytesToSite) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    EchoBackend echo;
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        config.reactor_backend = mtdd::ReactorBackend::io_uring;
        config.masking = true;
        config.fallback_port = echo.port();
        config.handshake_timeout = 10s;
        config.hello_masking_timeout = 200ms;
    });
    const int fd = connect_loopback(daemon.port());
    ASSERT_GE(fd, 0);
    Bytes head{0x16, 0x03, 0x01, 0x02, 0x00};
    for (int i = 0; i < 100; ++i) head.push_back(static_cast<std::uint8_t>(i));
    ASSERT_TRUE(send_all(fd, head));
    Bytes echoed(head.size());
    ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000));
    EXPECT_EQ(echoed, head);
    const Bytes rest(412, 0x33);
    ASSERT_TRUE(send_all(fd, rest));
    Bytes tail(rest.size());
    ASSERT_TRUE(recv_exact(fd, tail.data(), tail.size(), 3000));
    EXPECT_EQ(tail, rest);
    ::close(fd);
}

namespace {

struct DirectEnv {
    explicit DirectEnv(bool zero_copy) {
        ::setenv("MTDD_IO_URING_DIRECT_RELAY", "1", 1);
        ::setenv("MTDD_IO_URING_SEND_ZC", zero_copy ? "1" : "0", 1);
    }
    ~DirectEnv() {
        ::unsetenv("MTDD_IO_URING_DIRECT_RELAY");
        ::unsetenv("MTDD_IO_URING_SEND_ZC");
    }
};

// A reader with a small window, so most sends are short, while answers keep
// coming. Returns how many arrive intact and in order.
int read_slowly(bool zero_copy) {
    const DirectEnv env{zero_copy};
    constexpr std::size_t kAnswer = 48U * 1024U;
    constexpr int kCount = 16;
    FakeMe me{me_secret(), 100000, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000};
    Daemon daemon(me.port(), true, [&](mtdd::Config& config) {
        require_ring(config);
        std::ofstream file{config.me_config_path, std::ios::binary};
        file << "proxy_for -2 127.0.0.1:" << me.port() << ";\n";
        config.idle_timeout = 60s;
        config.connection_queue_bytes = 256U << 10;
    });
    if (!daemon.services.add_user("alice", std::string(kSecretHex))) return -1;
    if (!wait_for([&] { return daemon.services.stats.ready(); }, 4s)) return -1;
    TestClient client(TestClient::Adopt{}, connect_loopback_with_rcvbuf(daemon.port(), 16384),
                      secret_bytes());
    if (!client.valid() || !client.send_hello() || !client.start_obfuscation(-2)) return -1;
    int good = 0;
    // Eight answers outstanding: more than the socket takes, so later ones wait
    // in the output queue and its overflow behind an unfinished send.
    for (int sent = 0; good < kCount; ++good) {
        while (sent < kCount && sent < good + 8) {
            if (!client.send_message(burst_payload(static_cast<std::size_t>(sent++)))) return good;
            std::this_thread::sleep_for(10ms);
        }
        Bytes response;
        if (!client.read_message(response, 5000) || response.size() != kAnswer) break;
    }
    return good;
}

}  // namespace

TEST(ReactorDirect, ShortSendsKeepStreamOrderForSlowReader) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    EXPECT_EQ(read_slowly(false), 16);
}

TEST(ReactorDirect, ShortZeroCopySendsKeepStreamOrderForSlowReader) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    EXPECT_EQ(read_slowly(true), 16);
}

namespace {

// Stops the proxy while answers for several clients stream through it and
// expects each client to see whole answers up to a clean end, and at least one:
// draining waits for it, unless the shared ME stream lost bytes. The stop lands
// at a different point of the flow each round.
void stop_mid_stream(bool zero_copy) {
    const DirectEnv env{zero_copy};
    constexpr std::size_t kAnswer = 48U * 1024U;
    constexpr int kClients = 12;
    constexpr int kRequests = 5;  // their answers fit one client's queue
    for (int round = 0; round < 10; ++round) {
        FakeMe me{me_secret(), kClients * kRequests, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000};
        me.answer_at_once();
        Daemon daemon(me.port(), true, [](mtdd::Config& config) {
            require_ring(config);
            config.shutdown_timeout = 5s;
        });
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
        std::vector<Bytes> requests;
        for (int i = 0; i < kRequests; ++i) {
            requests.push_back(burst_payload(static_cast<std::size_t>(i)));
        }
        std::vector<std::unique_ptr<TestClient>> clients;
        for (int i = 0; i < kClients; ++i) {
            auto& client = *clients.emplace_back(
                std::make_unique<TestClient>(daemon.port(), secret_bytes()));
            ASSERT_TRUE(client.send_hello(0, static_cast<std::uint8_t>(i + 1)));
            ASSERT_TRUE(client.start_obfuscation(2));
            ASSERT_TRUE(client.send_bulk_messages(requests));
        }
        Bytes answer;
        ASSERT_TRUE(clients.front()->read_message(answer)) << "round " << round;
        std::this_thread::sleep_for(round * 500us);
        std::thread stopper([&] { daemon.stop(); });
        for (int i = 0; i < kClients; ++i) {
            // The first client has read its first answer already.
            EXPECT_GE(clients[static_cast<std::size_t>(i)]->read_to_end(kAnswer), i == 0 ? 0 : 1)
                << "round " << round << ", client " << i << " (-1: cut or reordered)";
        }
        stopper.join();
    }
}

}  // namespace

TEST(ReactorDirect, StopMidStreamKeepsAnswersWhole) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    stop_mid_stream(false);
}

TEST(ReactorDirect, StopMidStreamKeepsZeroCopyAnswersWhole) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    stop_mid_stream(true);
}

// The DC closes the session right behind its last answer, while the ring may
// still hold the send of an earlier one.
TEST(ReactorDirect, RemoteCloseFollowsEveryAnswerInOrder) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    constexpr std::size_t kAnswer = 8U * 1024U;
    constexpr int kCount = 12;
    for (const bool zero_copy : {false, true}) {
        const DirectEnv env{zero_copy};
        FakeMe me{me_secret(), kCount, 0ms, 1, 0ms, 0ms, true, kAnswer, 30000};
        me.close_after_answer();
        Daemon daemon(me.port(), true, [](mtdd::Config& config) { require_ring(config); });
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
        TestClient client(daemon.port(), secret_bytes());
        ASSERT_TRUE(client.send_hello());
        ASSERT_TRUE(client.start_obfuscation(2));
        std::vector<Bytes> requests;
        for (int i = 0; i < kCount; ++i) {
            requests.push_back(burst_payload(static_cast<std::size_t>(i)));
        }
        ASSERT_TRUE(client.send_bulk_messages(requests));
        EXPECT_EQ(client.read_to_end(kAnswer), kCount) << "zero_copy " << zero_copy;
        const auto reason = static_cast<std::size_t>(mtdd::control::RelayCloseReason::remote_close);
        EXPECT_EQ(daemon.services.stats.snapshot().relay_closes_total[reason], 1U);
    }
}

// A read that finds no buffer budget waits, and what the client sent after it
// must not overtake it. An upload moves the client to epoll and small messages
// bring it back to the ring: every round crosses both borders.
TEST(ReactorDirect, ReadsRefusedForBudgetKeepStreamOrder) {
    if (!ring_available()) GTEST_SKIP() << "io_uring unavailable";
    const DirectEnv env{false};
    constexpr int kUploads = 5;
    constexpr int kSmall = 24;  // more than HybridReactor::kQuietReads
    constexpr int kCount = kUploads * (kSmall + 1);
    FakeMe me{me_secret(), kCount, 0ms, 1, 0ms, 0ms, true, 0, 30000, 256};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) { require_ring(config); });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 4s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    Bytes answer;
    Bytes upload(200U * 1024U);  // many ring buffers
    for (std::size_t i = 0; i < upload.size(); ++i) {
        upload[i] = static_cast<std::uint8_t>(i * 7 + i / 251);
    }
    for (int i = 1; i <= kUploads; ++i) {
        for (int n = 0; n < kSmall; ++n) {
            ASSERT_TRUE(client.send_message(Bytes(256, static_cast<std::uint8_t>(n))));
            ASSERT_TRUE(client.read_message(answer)) << "message " << n << " before upload " << i;
        }
        mtdd::detail::set_ring_read_refusals_for_test(i);
        ASSERT_TRUE(client.send_message_chunked(upload));
        ASSERT_TRUE(client.read_message(answer)) << "upload " << i << " was reordered";
        EXPECT_EQ(mtdd::detail::set_ring_read_refusals_for_test(0), 0)
            << "upload " << i << " did not start in the ring";
    }
    ASSERT_EQ(me.future().wait_for(10s), std::future_status::ready);
    const auto seen = me.future().get();
    EXPECT_TRUE(seen.ok);
    EXPECT_EQ(seen.inner, upload);
}
