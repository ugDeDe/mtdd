#include "../support/runtime_fixture.hpp"

#include <barrier>
#include <cerrno>
#include <fcntl.h>
#include <stdexcept>
#include <sys/eventfd.h>

namespace {

bool gauge_is(const mtdd::control::Statistics& stats, unsigned count) {
    return stats.prometheus_text().find(
               "\nmtdd_client_slot_extra_fds " + std::to_string(count) + "\n") != std::string::npos;
}

TEST(ClientExtraFd, ReplacementAndCloseFollowOwnership) {
    mtdd::detail::ClientExtraFdCounts counts(1);
    mtdd::detail::ClientExtraFd extra;
    extra.adopt({}, counts[0]);
    EXPECT_EQ(counts.total(), 0U);

    mtdd::io::UniqueFd first(::eventfd(0, EFD_CLOEXEC));
    mtdd::io::UniqueFd next(::eventfd(0, EFD_CLOEXEC));
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(next.valid());
    const int first_fd = first.get();
    const int next_fd = next.get();

    extra.adopt(std::move(first), counts[0]);
    EXPECT_EQ(counts.total(), 1U);
    EXPECT_EQ(extra.get(), first_fd);
    extra.adopt(std::move(next), counts[0]);
    EXPECT_EQ(counts.total(), 1U);
    EXPECT_EQ(extra.get(), next_fd);
    EXPECT_EQ(::fcntl(first_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);

    extra.close();
    extra.close();
    EXPECT_FALSE(extra.valid());
    EXPECT_EQ(counts.total(), 0U);
    EXPECT_EQ(::fcntl(next_fd, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST(ClientExtraFd, AggregatesWorkersAndUnwindsWithoutExplicitClose) {
    mtdd::detail::ClientExtraFdCounts counts(2);
    mtdd::control::Statistics stats(1);
    stats.set_client_extra_fd_counter([&] { return counts.total(); });
    EXPECT_TRUE(gauge_is(stats, 0));
    mtdd::io::UniqueFd first(::eventfd(0, EFD_CLOEXEC));
    mtdd::io::UniqueFd second(::eventfd(0, EFD_CLOEXEC));
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(second.valid());
    mtdd::detail::ClientExtraFd other_worker;
    other_worker.adopt(std::move(first), counts[0]);
    EXPECT_THROW(
        {
            mtdd::detail::ClientExtraFd extra;
            extra.adopt(std::move(second), counts[1]);
            EXPECT_TRUE(gauge_is(stats, 2));
            throw std::runtime_error("fixture error");
        },
        std::runtime_error);
    EXPECT_TRUE(gauge_is(stats, 1));
    other_worker.close();
    EXPECT_TRUE(gauge_is(stats, 0));
}

TEST(ClientExtraFd, StatsCanScrapeAfterRuntimeIsDestroyed) {
    Services services(1, false);
    {
        mtdd::Runtime runtime(services.config, *services.store, services.stats,
                              *services.metadata, services.barrier);
        ASSERT_NE(runtime.port(), 0);
        EXPECT_TRUE(gauge_is(services.stats, 0));
    }
    EXPECT_TRUE(gauge_is(services.stats, 0));
    EXPECT_TRUE(services.stats.server_timings().empty());
}

TEST(ClientExtraFd, ReadsTwoWorkerShardsWhileBothOwnDescriptors) {
    mtdd::detail::ClientExtraFdCounts counts(2);
    mtdd::io::UniqueFd first(::eventfd(0, EFD_CLOEXEC));
    mtdd::io::UniqueFd second(::eventfd(0, EFD_CLOEXEC));
    ASSERT_TRUE(first.valid());
    ASSERT_TRUE(second.valid());

    std::barrier owners(2);
    std::jthread worker([&] {
        mtdd::detail::ClientExtraFd link;
        link.adopt(std::move(second), counts[1]);
        owners.arrive_and_wait();
        owners.arrive_and_wait();
    });
    mtdd::detail::ClientExtraFd link;
    link.adopt(std::move(first), counts[0]);
    owners.arrive_and_wait();
    EXPECT_EQ(counts.total(), 2U);
    owners.arrive_and_wait();
    worker.join();
    EXPECT_EQ(counts.total(), 1U);
}

TEST(ClientExtraFd, FallbackTracksOnlyBackendAcrossCloseAndReuse) {
    EchoBackend echo;
    Daemon daemon(1, false, [&](mtdd::Config& config) { config.fallback_port = echo.port(); });
    const Bytes request{0x47, 0x45, 0x54, 0x20, 0x2f, 0x0d, 0x0a};
    for (int attempt = 0; attempt < 2; ++attempt) {
        mtdd::io::UniqueFd peer(connect_loopback(daemon.port()));
        ASSERT_TRUE(peer.valid());
        ASSERT_TRUE(wait_for(
            [&] { return daemon.services.stats.snapshot().connections_active == 1; }, 2s));
        EXPECT_TRUE(gauge_is(daemon.services.stats, 0));
        ASSERT_TRUE(send_all(peer.get(), request));
        Bytes response(request.size());
        ASSERT_TRUE(recv_exact(peer.get(), response.data(), response.size(), 3000));
        EXPECT_EQ(response, request);
        EXPECT_TRUE(gauge_is(daemon.services.stats, 1));
        if (attempt == 0) {
            peer.close();
            ASSERT_TRUE(wait_for(
                [&] { return daemon.services.stats.snapshot().connections_active == 0; }, 3s));
        } else {
            daemon.stop();
        }
        EXPECT_TRUE(gauge_is(daemon.services.stats, 0));
    }
}

TEST(ClientExtraFd, SharedMeSocketDoesNotBelongToClient) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

    TestClient peer(daemon.port(), secret_bytes());
    ASSERT_TRUE(peer.valid());
    ASSERT_TRUE(peer.send_hello());
    ASSERT_TRUE(peer.start_obfuscation(2));
    ASSERT_TRUE(peer.send_message(burst_payload(0)));
    Bytes response;
    ASSERT_TRUE(peer.read_message(response, 3000));
    const Bytes expected{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44};
    EXPECT_EQ(response, expected);
    EXPECT_TRUE(gauge_is(daemon.services.stats, 0));
}

TEST(ClientExtraFd, RefusedFallbackLeavesNoOwnedDescriptor) {
    const auto port = closed_loopback_port();
    Daemon daemon(1, false, [&](mtdd::Config& config) { config.fallback_port = port; });
    mtdd::io::UniqueFd peer(connect_loopback(daemon.port()));
    ASSERT_TRUE(peer.valid());
    const Bytes request{0x47, 0x45, 0x54, 0x20, 0x2f, 0x0d, 0x0a};
    ASSERT_TRUE(send_all(peer.get(), request));
    ASSERT_TRUE(wait_closed(peer.get(), 3000));
    EXPECT_TRUE(wait_for([&] { return gauge_is(daemon.services.stats, 0); }, 2s));
}

}  // namespace
