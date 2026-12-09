#include "../support/runtime_fixture.hpp"

#include <cstdio>
#include <set>

namespace mtdd_test {
// runtime_cases_server_hello_chop_tcp.cpp
std::uint32_t tcp_segments_in(int fd);
std::uint32_t tcp_data_segments_out(int fd);
int accepted_fd(int client_fd, std::uint16_t daemon_port);
}  // namespace mtdd_test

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

std::uint32_t segments_in(int fd) { return mtdd_test::tcp_segments_in(fd); }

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

    Daemon plain(1, false, [](mtdd::Config& config) { config.server_hello_delay_auto = false; });
    ASSERT_TRUE(plain.services.add_user("alice", std::string(kSecretHex)));
    const auto whole = authenticated_flight(plain.port());
    ASSERT_GT(whole.bytes, 500U);
    EXPECT_LT(whole.segments, small.segments / 4) << "the default does not chop the flight";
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

// ---------------------------------------------------------------------------
// server_hello_split: one cut inside the first TLS record of the first answer
// (the field result: a ban counts only a ServerHello record that lies whole in
// the first packet), then the usual flush. "after_record" is the negative
// control: the cut right after the whole record.
// ---------------------------------------------------------------------------

namespace {

using Split = mtdd::Config::ServerHelloSplit;

struct SplitRun {
    std::size_t flight{0};
    std::uint32_t server_segments{0};  // data segments the daemon sent for it
    std::size_t first{0}, record{0};   // from the watch log
};

SplitRun split_flight(Split mode, std::uint8_t variant) {
    SplitRun run;
    testing::internal::CaptureStderr();
    {
        Daemon daemon(1, false, [mode](mtdd::Config& config) {
            config.server_hello_split = mode;
            config.server_hello_delay_auto = false;
            config.watch_ips = {"127.0.0.1"};
        });
        EXPECT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        const int fd = connect_loopback(daemon.port());
        if (fd >= 0) {
            if (send_all(fd, make_client_hello(secret_bytes(), now_unix(), kDomain, variant, true))) {
                run.flight = read_flight(fd);
                const int server = mtdd_test::accepted_fd(fd, daemon.port());
                if (server >= 0) run.server_segments = mtdd_test::tcp_data_segments_out(server);
            }
            ::close(fd);
        }
    }
    const std::string log = testing::internal::GetCapturedStderr();
    const auto at = log.find(" split first=");
    if (at != std::string::npos) {
        std::sscanf(log.c_str() + at, " split first=%zu record=%zu", &run.first, &run.record);
    }
    return run;
}

}  // namespace

TEST(ServerHelloSplit, FirstPieceEndsInsideTheFirstRecord) {
    using mtdd::detail::server_hello_first_piece;
    // A post-quantum ServerHello record: 5 + 1210 bytes, then CCS and more.
    const std::array<std::uint8_t, 5> head{0x16, 0x03, 0x03, 0x04, 0xba};
    std::set<std::size_t> cuts;
    for (std::uint32_t draw = 0; draw < 2000; draw += 7) {
        const auto piece = server_hello_first_piece(Split::record, head, 4000, draw);
        ASSERT_GE(piece, 1U);
        ASSERT_LE(piece, 256U);
        cuts.insert(piece);
    }
    EXPECT_GT(cuts.size(), 100U) << "the cut point varies";
    // A short (classical) record: at most half of it.
    const std::array<std::uint8_t, 5> short_head{0x16, 0x03, 0x03, 0x00, 0x7a};
    for (std::uint32_t draw = 0; draw < 500; ++draw) {
        EXPECT_LE(server_hello_first_piece(Split::record, short_head, 4000, draw), (5U + 0x7aU) / 2);
    }
    // Never past what is queued; a header still arriving is all inside.
    EXPECT_EQ(server_hello_first_piece(Split::record, head, 3, 255), 3U);
    EXPECT_EQ(server_hello_first_piece(Split::record, std::span(head).first(2), 2, 99), 2U);
    // The control: exactly the whole record, or nothing when it is not all here.
    EXPECT_EQ(server_hello_first_piece(Split::after_record, head, 4000, 1), 5U + 0x4baU);
    EXPECT_EQ(server_hello_first_piece(Split::after_record, head, 1000, 1), 0U);
    // Not a TLS handshake record (an HTTP answer of a masked site): as usual.
    const std::array<std::uint8_t, 5> http{'H', 'T', 'T', 'P', '/'};
    EXPECT_EQ(server_hello_first_piece(Split::record, http, 4000, 5), 0U);
    const std::array<std::uint8_t, 5> alert{0x15, 0x03, 0x03, 0x00, 0x02};
    EXPECT_EQ(server_hello_first_piece(Split::record, alert, 7, 5), 0U);
    EXPECT_EQ(server_hello_first_piece(Split::off, head, 4000, 5), 0U);
}

TEST(ServerHelloSplit, FlightLeavesInTwoSegmentsCutInsideTheServerHello) {
    // Flight sizes are drawn per connection: each must parse record by record.
    const auto plain = split_flight(Split::off, 0);
    ASSERT_GT(plain.flight, 1000U);
    EXPECT_EQ(plain.first, 0U) << "no split decision without the option";

    const auto split = split_flight(Split::record, 1);
    ASSERT_GT(split.flight, 1000U);
    ASSERT_GT(split.record, 5U);
    EXPECT_GE(split.first, 1U);
    EXPECT_LT(split.first, split.record) << "the cut lies inside the ServerHello record";
    EXPECT_LE(split.first, 256U);
    // Two sends: the piece, then the rest in one go (not a segment per piece).
    if (plain.server_segments != 0) {
        EXPECT_EQ(split.server_segments, plain.server_segments + 1);
    }

    const auto control = split_flight(Split::after_record, 2);
    ASSERT_GT(control.flight, 1000U);
    EXPECT_EQ(control.first, control.record) << "the control keeps the record whole";
    if (plain.server_segments != 0) {
        EXPECT_EQ(control.server_segments, plain.server_segments + 1);
    }
}

TEST(ServerHelloSplit, MaskedHttpAnswerGoesAsUsual) {
    EchoBackend site;
    testing::internal::CaptureStderr();
    {
        Daemon daemon(1, false, [&](mtdd::Config& config) {
            config.server_hello_split = Split::record;
            config.masking = true;
            config.fallback_host = "127.0.0.1";
            config.fallback_port = site.port();
            config.watch_ips = {"127.0.0.1"};
        });
        const int fd = connect_loopback(daemon.port());
        ASSERT_GE(fd, 0);
        const std::string request = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        ASSERT_TRUE(send_all(fd, Bytes(request.begin(), request.end())));
        Bytes echoed(request.size());
        ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000));
        EXPECT_EQ(std::string(echoed.begin(), echoed.end()), request);
        ::close(fd);
    }
    const std::string log = testing::internal::GetCapturedStderr();
    EXPECT_NE(log.find(" split first=0 "), std::string::npos) << log;
}

TEST(ServerHelloSplit, SessionRelaysThroughTheSplitStart) {
    FakeMe me{me_secret()};
    Daemon daemon(me.port(), true, [](mtdd::Config& config) { config.server_hello_split = Split::record; });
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
    Bytes response;
    ASSERT_TRUE(client.read_message(response));
    EXPECT_EQ(response, (Bytes{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}));
}
