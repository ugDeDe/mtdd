#include "../support/runtime_fixture.hpp"
#include "mtdd/reactor_ring.hpp"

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
