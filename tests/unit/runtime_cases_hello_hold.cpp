#include "../support/runtime_fixture.hpp"

#include <linux/sockios.h>
#include <sys/ioctl.h>

// ---------------------------------------------------------------------------
// hello_hold_min_ms / hello_hold_max_ms: the listener offers the smallest
// receive window, so a long ClientHello stops after its first bytes (zero
// window); the connection is left unread for the hold, then the window opens
// and the handshake completes as usual.
// ---------------------------------------------------------------------------

namespace {

using Clock = std::chrono::steady_clock;

void hold_ms(mtdd::Config& config, int min, int max) {
    config.hello_hold_min = std::chrono::milliseconds(min);
    config.hello_hold_max = std::chrono::milliseconds(max);
}

std::uint32_t now_unix() {
    return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

// Reads ServerHello, CCS and the ApplicationData flight; the time from `sent`
// to the first byte, or nullopt when the answer is not that shape.
std::optional<Clock::duration> read_server_flight(int fd, Clock::time_point sent,
                                                  int timeout_ms = 4000) {
    std::optional<Clock::duration> first;
    for (const std::uint8_t type : {std::uint8_t{0x16}, std::uint8_t{0x14}, std::uint8_t{0x17}}) {
        std::array<std::uint8_t, 5> header{};
        if (!recv_exact(fd, header.data(), header.size(), timeout_ms)) return std::nullopt;
        if (!first) first = Clock::now() - sent;
        if (header[0] != type) return std::nullopt;
        Bytes body((static_cast<std::size_t>(header[3]) << 8) | header[4]);
        if (!body.empty() && !recv_exact(fd, body.data(), body.size(), timeout_ms)) {
            return std::nullopt;
        }
    }
    return first;
}

// Bytes the local stack could not deliver yet (unsent + unacknowledged).
int unsent(int fd) {
    int value = -1;
    if (::ioctl(fd, SIOCOUTQ, &value) != 0) return -1;
    return value;
}

}  // namespace

TEST(HelloHold, LongHelloStallsOnAZeroWindowThenTheSessionWorks) {
    FakeMe me{me_secret()};
    testing::internal::CaptureStderr();
    {
        Daemon daemon(me.port(), true, [](mtdd::Config& config) {
            hold_ms(config, 500, 500);
            config.watch_ips = {"127.0.0.1"};
        });
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));

        TestClient client(daemon.port(), secret_bytes());
        ASSERT_TRUE(client.valid());
        // A post-quantum hello (~1.5 KB) is longer than the first window.
        const auto hello = make_client_hello(secret_bytes(), now_unix(), kDomain, 0, true);
        ASSERT_GT(hello.size(), 1300U);
        const auto sent = Clock::now();
        ASSERT_TRUE(client.send_hello_bytes(hello));
        ASSERT_TRUE(client.start_obfuscation(2));
        ASSERT_TRUE(client.send_message(burst_payload(0)));

        // Mid-hold: part of the hello is still on the client side.
        std::this_thread::sleep_for(200ms);
        EXPECT_GT(unsent(client.fd()), 0) << "the window must be closed during the hold";

        const auto first = read_server_flight(client.fd(), sent);
        ASSERT_TRUE(first.has_value()) << "the handshake completes after the hold";
        EXPECT_GE(*first, 500ms);
        EXPECT_LT(*first, 3s);

        Bytes response;
        ASSERT_TRUE(client.read_message(response));
        EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
        EXPECT_GE(stat_counter(daemon.services.stats, "handshakes", "success"), 1U);
    }
    const std::string log = testing::internal::GetCapturedStderr();
    EXPECT_NE(log.find(" hello_hold held_ms="), std::string::npos) << log;
}

TEST(HelloHold, HoldsAreDrawnFromTheConfiguredRange) {
    Daemon daemon(1, false, [](mtdd::Config& config) { hold_ms(config, 150, 300); });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    for (std::uint8_t variant = 0; variant < 4; ++variant) {
        const int fd = connect_loopback(daemon.port());
        ASSERT_GE(fd, 0);
        const auto sent = Clock::now();
        ASSERT_TRUE(send_all(fd, make_client_hello(secret_bytes(), now_unix(), kDomain, variant)));
        const auto first = read_server_flight(fd, sent);
        ::close(fd);
        ASSERT_TRUE(first.has_value());
        EXPECT_GE(*first, 150ms);
        EXPECT_LT(*first, 300ms + 700ms) << "bounded by the maximum plus scheduling";
    }
}

TEST(HelloHold, ResetDuringTheHoldIsClosedAtOnce) {
    Daemon daemon(1, false, [](mtdd::Config& config) { hold_ms(config, 2000, 2000); });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    const int fd = connect_loopback(daemon.port());
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all(fd, make_client_hello(secret_bytes(), now_unix(), kDomain, 0, true)));
    ASSERT_TRUE(wait_for([&] {
        return daemon.services.stats.snapshot().connections_active == 1;
    }, 2s));
    const auto reset_at = Clock::now();
    linger option{1, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_LINGER, &option, sizeof(option));
    ::close(fd);
    ASSERT_TRUE(wait_for([&] {
        return daemon.services.stats.snapshot().connections_active == 0;
    }, 2s));
    EXPECT_LT(Clock::now() - reset_at, 1500ms) << "not left until the hold ends";
}
