#include "../support/runtime_fixture.hpp"

// ---------------------------------------------------------------------------
// Per-connection syscall cost: what one new connection costs the reactor in
// epoll_ctl calls and EAGAIN-only recv()/accept4() probes, counted by
// detail::reactor_syscall_telemetry(). The wire answers are checked too, so a
// saved syscall never means a changed or missing answer.
// ---------------------------------------------------------------------------

namespace {

using Clock = std::chrono::steady_clock;

struct SyscallCounts {
    std::uint64_t epoll_ctl{0};
    std::uint64_t recv_eagain{0};
    std::uint64_t accept_eagain{0};

    static SyscallCounts read() {
        const auto& telemetry = mtdd::detail::reactor_syscall_telemetry();
        return {telemetry.epoll_ctl.load(), telemetry.recv_eagain.load(),
                telemetry.accept_eagain.load()};
    }
    SyscallCounts operator-(const SyscallCounts& other) const {
        return {epoll_ctl - other.epoll_ctl, recv_eagain - other.recv_eagain,
                accept_eagain - other.accept_eagain};
    }
};

// ServerHello, CCS and the ApplicationData flight, in that order.
bool read_flight(int fd, int timeout_ms = 3000) {
    for (const std::uint8_t type : {std::uint8_t{0x16}, std::uint8_t{0x14}, std::uint8_t{0x17}}) {
        std::array<std::uint8_t, 5> header{};
        if (!recv_exact(fd, header.data(), header.size(), timeout_ms)) return false;
        if (header[0] != type) return false;
        Bytes body((static_cast<std::size_t>(header[3]) << 8) | header[4]);
        if (!body.empty() && !recv_exact(fd, body.data(), body.size(), timeout_ms)) return false;
    }
    return true;
}

// Waits until the reactor has accepted `count` connections in all.
bool wait_accepted(Daemon& daemon, std::uint64_t count) {
    return wait_for([&] {
        const auto accepted = daemon.accepted_per_worker();
        return !accepted.empty() && accepted[0] >= count;
    }, 3s);
}

}  // namespace

TEST(ConnectionCost, ServerHelloLeavesInTheSameRoundWithoutEpollout) {
    Daemon daemon(1, false);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    for (std::uint8_t variant = 1; variant <= 3; ++variant) {
        const int fd = connect_loopback(daemon.port());
        ASSERT_GE(fd, 0);
        ASSERT_TRUE(wait_accepted(daemon, variant));
        // The accept registered the socket; from here on the hello must be
        // read and answered with no interest change at all: no EPOLLOUT
        // armed for the flight (it is written at once) and no EAGAIN probe
        // after the exactly-read ClientHello.
        std::this_thread::sleep_for(20ms);
        const auto before = SyscallCounts::read();
        ASSERT_TRUE(send_all(fd, make_client_hello(secret_bytes(), current_timestamp(), kDomain, variant)));
        ASSERT_TRUE(read_flight(fd)) << variant;
        std::this_thread::sleep_for(20ms);
        const auto spent = SyscallCounts::read() - before;
        EXPECT_EQ(spent.epoll_ctl, 0U) << variant;
        EXPECT_EQ(spent.recv_eagain, 0U) << variant;
        ::close(fd);
    }
}

TEST(ConnectionCost, HeldServerHelloOfAQuietClientCostsNoInterestChange) {
    Daemon daemon(1, false, [](mtdd::Config& config) {
        config.server_hello_delay_min = 80ms;
        config.server_hello_delay_max = 80ms;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    const int fd = connect_loopback(daemon.port());
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(wait_accepted(daemon, 1));
    std::this_thread::sleep_for(20ms);
    const auto before = SyscallCounts::read();
    const auto sent = Clock::now();
    ASSERT_TRUE(send_all(fd, make_client_hello(secret_bytes(), current_timestamp(), kDomain, 1)));
    ASSERT_TRUE(read_flight(fd));
    // The delay itself is unchanged.
    EXPECT_GE(Clock::now() - sent, 80ms);
    std::this_thread::sleep_for(20ms);
    const auto spent = SyscallCounts::read() - before;
    // EPOLLIN stayed armed through the hold: nothing to disarm or re-arm.
    EXPECT_EQ(spent.epoll_ctl, 0U);
    EXPECT_EQ(spent.recv_eagain, 0U);
    ::close(fd);
}

TEST(ConnectionCost, ClientSpeakingDuringAHeldHelloIsReadOnlyAfterTheRelease) {
    // The lazy EPOLLIN drop: bytes sent while the hello is held raise one
    // EPOLLIN, which drops the bit (no busy loop, nothing read), and the
    // release re-arms it; the pipelined bytes are then processed in order.
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) {
        config.server_hello_delay_min = 150ms;
        config.server_hello_delay_max = 150ms;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(wait_accepted(daemon, 1));
    std::this_thread::sleep_for(20ms);
    const auto before = SyscallCounts::read();
    const auto sent = Clock::now();
    ASSERT_TRUE(client.send_hello_bytes(
        make_client_hello(secret_bytes(), current_timestamp(), kDomain, 7)));
    ASSERT_TRUE(client.start_obfuscation(2));
    ASSERT_TRUE(client.send_message(burst_payload(0)));
    ASSERT_TRUE(read_flight(client.fd()));
    EXPECT_GE(Clock::now() - sent, 150ms);
    Bytes response;
    ASSERT_TRUE(client.read_message(response, 5000));
    EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
    const auto spent = SyscallCounts::read() - before;
    // One drop while held and one re-arm at the release, not a pair per
    // EPOLLIN: a level-triggered spin would show as many more.
    EXPECT_LE(spent.epoll_ctl, 4U);
}

namespace {

struct MaskingTarget {
    explicit MaskingTarget(std::uint16_t port) {
        mtdd::detail::set_masking_endpoint_override(
            mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~MaskingTarget() { mtdd::detail::set_masking_endpoint_override(std::nullopt); }
    MaskingTarget(const MaskingTarget&) = delete;
    MaskingTarget& operator=(const MaskingTarget&) = delete;
};

}  // namespace

TEST(ConnectionCost, MaskedHelloIsRelayedWithoutEpolloutOrEagainProbes) {
    EchoBackend echo;
    MaskingTarget target(echo.port());
    Daemon daemon(1, false, [](mtdd::Config& config) { config.masking = true; });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    A16 wrong{};
    wrong.fill(0x5a);
    for (std::uint8_t variant = 1; variant <= 3; ++variant) {
        const int fd = connect_loopback(daemon.port());
        ASSERT_GE(fd, 0);
        ASSERT_TRUE(wait_accepted(daemon, variant));
        std::this_thread::sleep_for(20ms);
        const auto before = SyscallCounts::read();
        const Bytes hello = make_client_hello(wrong, current_timestamp(), kDomain, variant);
        ASSERT_TRUE(send_all(fd, hello));
        // The site's answer (the echo) comes back verbatim.
        Bytes answer(hello.size());
        ASSERT_TRUE(recv_exact(fd, answer.data(), answer.size(), 3000)) << variant;
        EXPECT_EQ(answer, hello);
        std::this_thread::sleep_for(20ms);
        const auto spent = SyscallCounts::read() - before;
        // The backend's ADD while it connects, then one MOD once the hello
        // went out: no EPOLLOUT pair around that first write, and no read
        // that could only return EAGAIN (client after the classified hello,
        // backend after a short read).
        EXPECT_EQ(spent.epoll_ctl, 2U) << variant;
        EXPECT_EQ(spent.recv_eagain, 0U) << variant;
        // The client closes; the pair still winds down cleanly.
        ::close(fd);
    }
    EXPECT_TRUE(wait_for([&] { return daemon.services.stats.snapshot().connections_active == 0; }, 3s));
}

TEST(ConnectionCost, LoneConnectionsAreAcceptedWithoutEagainProbes) {
    Daemon daemon(1, false);
    std::this_thread::sleep_for(50ms);
    const auto before = SyscallCounts::read();
    std::vector<int> fds;
    for (std::uint64_t i = 1; i <= 8; ++i) {
        const int fd = connect_loopback(daemon.port());
        ASSERT_GE(fd, 0);
        fds.push_back(fd);
        ASSERT_TRUE(wait_accepted(daemon, i));
        std::this_thread::sleep_for(15ms);
    }
    // One accept4 per connection: none returned only EAGAIN.
    EXPECT_EQ((SyscallCounts::read() - before).accept_eagain, 0U);
    for (const int fd : fds) ::close(fd);
}
