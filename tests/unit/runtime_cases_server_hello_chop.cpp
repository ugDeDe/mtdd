#include "../support/runtime_fixture.hpp"

#include <netinet/tcp.h>

// ---------------------------------------------------------------------------
// server_hello_chop_bytes: the first answer on each connection leaves in small
// writes, each its own TCP segment, so no packet carries a whole ServerHello
// record. The bytes are the same; only their segmentation changes.
// ---------------------------------------------------------------------------

namespace {

std::uint32_t now_unix() {
    return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                          std::chrono::system_clock::now().time_since_epoch())
                                          .count());
}

// Reads ServerHello, CCS and the ApplicationData flight; their total size, or
// 0 when the answer is not that shape.
std::size_t read_flight(int fd) {
    std::size_t total = 0;
    for (const std::uint8_t type : {std::uint8_t{0x16}, std::uint8_t{0x14}, std::uint8_t{0x17}}) {
        std::array<std::uint8_t, 5> header{};
        if (!recv_exact(fd, header.data(), header.size(), 3000) || header[0] != type) return 0;
        Bytes body((static_cast<std::size_t>(header[3]) << 8) | header[4]);
        if (!body.empty() && !recv_exact(fd, body.data(), body.size(), 3000)) return 0;
        total += header.size() + body.size();
    }
    return total;
}

std::uint32_t segments_in(int fd) {
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return 0;
    return info.tcpi_segs_in;
}

struct Flight {
    std::size_t bytes{0};
    std::uint32_t segments{0};
};

// One authenticated hello: the flight's size and how many segments carried it.
Flight authenticated_flight(std::uint16_t port) {
    Flight out;
    const int fd = connect_loopback(port);
    if (fd < 0) return out;
    const std::uint32_t before = segments_in(fd);  // the SYN-ACK
    if (send_all(fd, make_client_hello(secret_bytes(), now_unix(), kDomain))) {
        out.bytes = read_flight(fd);
        out.segments = segments_in(fd) - before;
    }
    ::close(fd);
    return out;
}

void chop(mtdd::Config& config, std::uint32_t bytes) {
    config.server_hello_chop_bytes = bytes;
    config.server_hello_delay_auto = false;
}

}  // namespace

TEST(ServerHelloChop, FlightArrivesWholeInSmallSegments) {
    Daemon chopped(1, false, [](mtdd::Config& config) { chop(config, 92); });
    ASSERT_TRUE(chopped.services.add_user("alice", std::string(kSecretHex)));
    const auto small = authenticated_flight(chopped.port());
    ASSERT_GT(small.bytes, 500U) << "the flight must parse record by record";
    // Every piece is its own segment: at least one per 92 bytes.
    EXPECT_GE(small.segments, small.bytes / 92) << small.bytes << " bytes";

    Daemon plain(1, false, [](mtdd::Config& config) { chop(config, 0); });
    ASSERT_TRUE(plain.services.add_user("alice", std::string(kSecretHex)));
    const auto whole = authenticated_flight(plain.port());
    ASSERT_GT(whole.bytes, 500U);
    EXPECT_LT(whole.segments, small.segments / 4) << "without chopping the flight is a few segments";
}

TEST(ServerHelloChop, SessionRelaysThroughTheChoppedStart) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) {
        chop(config, 64);
        config.server_hello_chop_limit_bytes = 16384;  // past the flight into the relay
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    ASSERT_TRUE(wait_for([&] { return daemon.services.stats.ready(); }, 3s));
    TestClient client(daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    const Bytes request = burst_payload(0);
    ASSERT_TRUE(client.send_message(request));
    ASSERT_EQ(me.future().wait_for(5s), std::future_status::ready);
    const auto observation = me.future().get();
    ASSERT_TRUE(observation.ok);
    EXPECT_EQ(observation.inner, request);
}

TEST(ServerHelloChop, MaskedAnswerIsChoppedToo) {
    // A prober must not tell masking from the proxy by segmentation: the
    // site's answer (here an echo of the probe) is chopped the same way.
    EchoBackend site;
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        chop(config, 92);
        config.masking = true;
        config.fallback_host = "127.0.0.1";
        config.fallback_port = site.port();
    });
    const int fd = connect_loopback(daemon.port());
    ASSERT_GE(fd, 0);
    const std::uint32_t before = segments_in(fd);
    Bytes probe(2000, 0x41);  // not TLS: masked at once
    ASSERT_TRUE(send_all(fd, probe));
    Bytes echoed(probe.size());
    ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000));
    EXPECT_EQ(echoed, probe);
    EXPECT_GE(segments_in(fd) - before, probe.size() / 92);
    ::close(fd);
}
