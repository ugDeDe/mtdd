#ifdef MTDD_WEBRTC
#include "../../src/web/rtc/transport.hpp"

#include <arpa/inet.h>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <openssl/hmac.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <array>
#include <chrono>
#include <string>

namespace {
using namespace mtdd::web::rtc;

TEST(WebRtcSignaling, ValidatesRfc5769BindingRequest) {
    const Bytes packet{
        0x00,0x01,0x00,0x58,0x21,0x12,0xa4,0x42,
        0xb7,0xe7,0xa7,0x01,0xbc,0x34,0xd6,0x86,0xfa,0x87,0xdf,0xae,
        0x80,0x22,0x00,0x10,0x53,0x54,0x55,0x4e,0x20,0x74,0x65,0x73,
        0x74,0x20,0x63,0x6c,0x69,0x65,0x6e,0x74,
        0x00,0x24,0x00,0x04,0x6e,0x00,0x01,0xff,
        0x80,0x29,0x00,0x08,0x93,0x2f,0xf9,0xb1,0x51,0x26,0x3b,0x36,
        0x00,0x06,0x00,0x09,0x65,0x76,0x74,0x6a,0x3a,0x68,0x36,0x76,
        0x59,0x20,0x20,0x20,
        0x00,0x08,0x00,0x14,0x9a,0xea,0xa7,0x0c,0xbf,0xd8,0xcb,0x56,
        0x78,0x1e,0xf2,0xb5,0xb2,0xd3,0xf2,0x49,0xc1,0xb5,0x71,0xa2,
        0x80,0x28,0x00,0x04,0xe5,0x7a,0x3b,0xcf,
    };
    const auto request = parse_binding(packet);
    ASSERT_TRUE(request);
    EXPECT_EQ(request->username, "evtj:h6vY");
    EXPECT_FALSE(request->nominated);
    EXPECT_TRUE(authenticate(packet, *request, "VOkJxbRl1RmTxUk/WvJxBt"));
    EXPECT_FALSE(authenticate(packet, *request, "wrong password"));
    for (std::size_t n = 0; n < packet.size(); ++n) EXPECT_FALSE(parse_binding(std::span{packet}.first(n)));
    auto tampered = packet;
    tampered.back() ^= 1;
    EXPECT_FALSE(parse_binding(tampered));
}

TEST(WebRtcSignaling, NegotiatesADataSectionAndRejectsOtherMedia) {
    const std::string offer =
        "v=0\r\na=group:BUNDLE 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "a=mid:0\r\na=ice-ufrag:abcd\r\na=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\n"
        "a=fingerprint:sha-256 "
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:"
        "10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f\r\n"
        "a=setup:actpass\r\na=sctp-port:5000\r\n";
    const auto parsed = parse_offer(offer);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->fingerprint.back(), 0x1f);
    EXPECT_TRUE(parsed->bundled);
    const std::array<std::uint16_t, 2> ports{5001, 3478};
    const auto answer = make_answer(*parsed, "127.0.0.1", ports, "abcd", "abcdefghijklmnopqrstuvwxyz",
                                    parsed->fingerprint);
    EXPECT_NE(answer.find("a=ice-lite\r\n"), std::string::npos);
    EXPECT_NE(answer.find("a=setup:passive\r\n"), std::string::npos);
    EXPECT_NE(answer.find("m=application 5001 "), std::string::npos);
    // One host candidate per port, the first preferred.
    EXPECT_NE(answer.find("a=candidate:1 1 UDP 2130706431 127.0.0.1 5001 typ host\r\n"), std::string::npos);
    EXPECT_NE(answer.find("a=candidate:2 1 UDP 2130706175 127.0.0.1 3478 typ host\r\n"), std::string::npos);
    EXPECT_LT(answer.find("a=candidate:2"), answer.find("a=end-of-candidates"));
    EXPECT_FALSE(parse_offer(offer + "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"));
    // Conflicting duplicate a=ice-ufrag inside m=application is rejected.
    EXPECT_FALSE(parse_offer(offer + "a=ice-ufrag:other\r\n"));
    // Session-level ice-ufrag overridden once by media-level ice-ufrag is allowed.
    const std::string overridden =
        "v=0\r\na=ice-ufrag:sess\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n"
        "a=mid:0\r\na=ice-ufrag:med1\r\na=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\n"
        "a=fingerprint:sha-256 "
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:"
        "10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f\r\n"
        "a=setup:actpass\r\na=sctp-port:5000\r\n";
    const auto parsed_override = parse_offer(overridden);
    ASSERT_TRUE(parsed_override);
    EXPECT_EQ(parsed_override->ufrag, "med1");
}

TEST(WebRtcSignaling, AcceptsRfc8489AttributeAfterIntegrityAndRejectsPostIntegrityUseCandidate) {
    const auto build = [](bool trailing_sha256, bool trailing_use_candidate) {
        Bytes req{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42};
        for (int i = 0; i < 12; ++i) req.push_back(static_cast<std::uint8_t>(i + 1));
        const auto add_attr = [&](std::uint16_t type, const Bytes& val) {
            req.push_back(static_cast<std::uint8_t>(type >> 8));
            req.push_back(static_cast<std::uint8_t>(type));
            req.push_back(static_cast<std::uint8_t>(val.size() >> 8));
            req.push_back(static_cast<std::uint8_t>(val.size()));
            req.insert(req.end(), val.begin(), val.end());
            while (req.size() % 4 != 0) req.push_back(0);
        };
        const auto set_len = [&](std::size_t len) {
            req[2] = static_cast<std::uint8_t>(len >> 8);
            req[3] = static_cast<std::uint8_t>(len);
        };
        const std::string user = "evtj:h6vY";
        const std::string pass = "VOkJxbRl1RmTxUk/WvJxBt";
        add_attr(0x0006, {user.begin(), user.end()});
        set_len(req.size() - 20 + 24);
        std::array<unsigned char, 20> mac{};
        unsigned mac_len = 0;
        HMAC(EVP_sha1(), pass.data(), static_cast<int>(pass.size()), req.data(), req.size(), mac.data(), &mac_len);
        add_attr(0x0008, {mac.begin(), mac.end()});
        if (trailing_sha256) add_attr(0x001c, Bytes(32, 0xaa));
        if (trailing_use_candidate) add_attr(0x0025, {});
        set_len(req.size() - 20 + 8);
        std::uint32_t crc = 0xffffffff;
        for (const auto byte : req) {
            crc ^= byte;
            for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
        crc = ~crc ^ 0x5354554eU;
        add_attr(0x8028, {static_cast<std::uint8_t>(crc >> 24), static_cast<std::uint8_t>(crc >> 16),
                          static_cast<std::uint8_t>(crc >> 8), static_cast<std::uint8_t>(crc)});
        return req;
    };
    const auto with_sha256 = build(true, false);
    const auto parsed = parse_binding(with_sha256);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(parsed->username, "evtj:h6vY");
    EXPECT_TRUE(authenticate(with_sha256, *parsed, "VOkJxbRl1RmTxUk/WvJxBt"));

    const auto with_post_use = build(false, true);
    EXPECT_FALSE(parse_binding(with_post_use));
}
using namespace std::chrono_literals;

Path path(std::uint16_t port, std::uint8_t socket = 0) { return {{0x7f000001, port}, socket}; }

TEST(WebRtcPaths, FirstNominationSelectsAndOnlyTheSelectedPathRefreshesConsent) {
    Paths paths;
    const auto t0 = Clock::time_point{} + 100s;
    auto change = paths.checked(path(1000), false, true, t0);
    EXPECT_TRUE(change.added);
    EXPECT_FALSE(paths.selected());
    change = paths.checked(path(1000), true, true, t0 + 1s);
    EXPECT_FALSE(change.added);
    EXPECT_TRUE(change.selected);
    EXPECT_FALSE(change.moved);
    EXPECT_EQ(paths.selected(), path(1000));
    EXPECT_EQ(paths.selected_at(), t0 + 1s);
    EXPECT_EQ(paths.consent(), t0 + 1s);
    // A check on another path adds it, but neither moves nor refreshes.
    change = paths.checked(path(2000), false, true, t0 + 2s);
    EXPECT_TRUE(change.added);
    EXPECT_FALSE(change.moved);
    EXPECT_EQ(paths.selected(), path(1000));
    EXPECT_EQ(paths.consent(), t0 + 1s);
    paths.checked(path(1000), false, true, t0 + 3s);
    EXPECT_EQ(paths.consent(), t0 + 3s);
}

TEST(WebRtcPaths, FollowsTheBrowserToAnotherCheckedPath) {
    Paths paths;
    const auto t0 = Clock::time_point{} + 100s;
    paths.checked(path(1000), true, true, t0);
    // NAT rebinding: checks come from a new port, then DTLS does.
    paths.checked(path(1001), false, true, t0 + 1s);
    auto moved = paths.received(path(1001), t0 + 2s);
    ASSERT_TRUE(moved);
    EXPECT_TRUE(moved->moved);
    EXPECT_EQ(paths.selected(), path(1001));
    // DTLS never refreshes consent: switching carries over the path's last STUN check.
    EXPECT_EQ(paths.consent(), t0 + 1s);
    // DTLS on the selected path changes nothing; an unchecked path is not ours.
    moved = paths.received(path(1001), t0 + 3s);
    ASSERT_TRUE(moved);
    EXPECT_FALSE(moved->moved);
    EXPECT_EQ(paths.consent(), t0 + 1s);
    EXPECT_FALSE(paths.received(path(1002), t0 + 3s));
    // A renomination (here: our second port) moves it too.
    paths.checked(path(1001, 1), true, true, t0 + 4s);
    EXPECT_EQ(paths.selected(), path(1001, 1));
    EXPECT_NE(path(1001, 1).key(), path(1001, 0).key());
}

TEST(WebRtcPaths, NeverTakesAnotherAssociationsPathAndEvictsTheOldestUnselected) {
    Paths paths;
    const auto t0 = Clock::time_point{} + 100s;
    auto change = paths.checked(path(1000), true, false, t0);
    EXPECT_FALSE(change.added);
    EXPECT_FALSE(paths.selected());
    EXPECT_TRUE(paths.empty());
    paths.checked(path(1000), true, true, t0);
    for (std::uint16_t i = 1; i < Paths::kMax; ++i) paths.checked(path(static_cast<std::uint16_t>(1000 + i)), false, true, t0 + std::chrono::seconds(i));
    paths.checked(path(1000), false, true, t0 + 10s);  // the selected one is the newest
    change = paths.checked(path(2000), false, true, t0 + 11s);
    EXPECT_TRUE(change.added);
    ASSERT_TRUE(change.evicted);
    EXPECT_EQ(*change.evicted, path(1001));
    EXPECT_EQ(paths.all().size(), Paths::kMax);
    EXPECT_EQ(paths.selected(), path(1000));
}

// A client side of ICE: Binding requests signed like a browser's.
class StunClient {
public:
    StunClient() : fd_(::socket(AF_INET, SOCK_DGRAM, 0)) {
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ::bind(fd_, reinterpret_cast<sockaddr*>(&local), sizeof(local));
        socklen_t size = sizeof(local);
        ::getsockname(fd_, reinterpret_cast<sockaddr*>(&local), &size);
        port_ = ntohs(local.sin_port);
    }
    ~StunClient() { ::close(fd_); }
    std::uint16_t port() const { return port_; }

    void check(Udp& server, const std::string& username, const std::string& password, bool nominate) {
        Bytes request{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42};
        for (int i = 0; i < 12; ++i) request.push_back(static_cast<std::uint8_t>(i + port_));
        attribute(request, 0x0006, {username.begin(), username.end()});
        if (nominate) attribute(request, 0x0025, {});
        set_length(request, request.size() - 20 + 24);
        std::array<unsigned char, 20> mac{};
        unsigned size = 0;
        HMAC(EVP_sha1(), password.data(), static_cast<int>(password.size()), request.data(), request.size(),
             mac.data(), &size);
        attribute(request, 0x0008, {mac.begin(), mac.end()});
        set_length(request, request.size() - 20 + 8);
        std::uint32_t crc = 0xffffffff;
        for (const auto byte : request) {
            crc ^= byte;
            for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1U)));
        }
        crc = ~crc ^ 0x5354554eU;
        attribute(request, 0x8028, {static_cast<std::uint8_t>(crc >> 24), static_cast<std::uint8_t>(crc >> 16),
                                    static_cast<std::uint8_t>(crc >> 8), static_cast<std::uint8_t>(crc)});
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        to.sin_port = htons(server.port());
        ::sendto(fd_, request.data(), request.size(), 0, reinterpret_cast<sockaddr*>(&to), sizeof(to));
    }

    // The source port of an answer within 1 s, 0 when none came.
    std::uint16_t answer_from() {
        pollfd poll_fd{fd_, POLLIN, 0};
        if (::poll(&poll_fd, 1, 1000) != 1) return 0;
        std::array<std::uint8_t, 1500> buffer{};
        sockaddr_in from{};
        socklen_t size = sizeof(from);
        const auto count = ::recvfrom(fd_, buffer.data(), buffer.size(), 0, reinterpret_cast<sockaddr*>(&from), &size);
        return count >= 20 && buffer[0] == 0x01 && buffer[1] == 0x01 ? ntohs(from.sin_port) : 0;
    }

private:
    static void attribute(Bytes& out, std::uint16_t type, const Bytes& value) {
        out.push_back(static_cast<std::uint8_t>(type >> 8));
        out.push_back(static_cast<std::uint8_t>(type));
        out.push_back(static_cast<std::uint8_t>(value.size() >> 8));
        out.push_back(static_cast<std::uint8_t>(value.size()));
        out.insert(out.end(), value.begin(), value.end());
        while (out.size() % 4 != 0) out.push_back(0);
    }
    static void set_length(Bytes& out, std::size_t length) {
        out[2] = static_cast<std::uint8_t>(length >> 8);
        out[3] = static_cast<std::uint8_t>(length);
    }

    int fd_;
    std::uint16_t port_{0};
};

// The server's side: one datagram from `socket`, as the gateway hands it on.
Peer::Checked deliver(Peer& peer, Udp& socket, std::uint8_t index, bool may_add, Clock::time_point now) {
    pollfd poll_fd{socket.fd(), POLLIN, 0};
    if (::poll(&poll_fd, 1, 1000) != 1) return {};
    std::array<std::uint8_t, 1500> buffer{};
    Path from{{}, index};
    const auto size = socket.receive(buffer, from.address);
    const auto packet = std::span{buffer}.first(size);
    const auto request = parse_binding(packet);
    if (!request) return {};
    return peer.binding(packet, *request, from, may_add, now);
}

Offer test_offer() {
    auto offer = parse_offer(
        "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:0\r\na=ice-ufrag:cli1\r\n"
        "a=ice-pwd:abcdefghijklmnopqrstuvwxyz\r\na=fingerprint:sha-256 "
        "00:01:02:03:04:05:06:07:08:09:0a:0b:0c:0d:0e:0f:10:11:12:13:14:15:16:17:18:19:1a:1b:1c:1d:1e:1f\r\n"
        "a=setup:actpass\r\na=sctp-port:5000\r\n");
    EXPECT_TRUE(offer);
    return *offer;
}

TEST(WebRtcPeer, AnswersChecksOnEverySocketAndMovesWithARenomination) {
    Context context;
    Udp first("127.0.0.1", 0), second("127.0.0.1", 0);
    const auto t0 = Clock::now();
    Peer peer(context, {&first, &second}, test_offer(), 0, t0);
    const auto username = peer.ufrag() + ":cli1";
    StunClient home, rebound;

    home.check(first, username, "wrong password, ignored by the server", true);
    EXPECT_FALSE(deliver(peer, first, 0, true, t0).answered);
    EXPECT_EQ(home.answer_from(), 0);

    home.check(first, username, peer.password(), true);
    auto checked = deliver(peer, first, 0, true, t0);
    EXPECT_TRUE(checked.answered);
    EXPECT_TRUE(checked.change.selected);
    EXPECT_EQ(home.answer_from(), first.port());

    // The same client behind a new NAT port, on our second socket: answered
    // from that socket; the path is taken when the browser nominates it.
    rebound.check(second, username, peer.password(), false);
    checked = deliver(peer, second, 1, true, t0);
    EXPECT_TRUE(checked.change.added);
    EXPECT_FALSE(checked.change.moved);
    EXPECT_EQ(rebound.answer_from(), second.port());
    rebound.check(second, username, peer.password(), true);
    checked = deliver(peer, second, 1, true, t0);
    EXPECT_TRUE(checked.change.moved);
    ASSERT_TRUE(peer.paths().selected());
    EXPECT_EQ(peer.paths().selected()->socket, 1);
    EXPECT_EQ(peer.paths().selected()->address.port, rebound.port());
    EXPECT_FALSE(peer.failed());
}

TEST(WebRtcPeer, NamesWhyNoPathWasSelected) {
    Context context;
    Udp socket("127.0.0.1", 0);
    const auto t0 = Clock::now();
    Peer silent(context, {&socket}, test_offer(), 0, t0);
    silent.tick(t0 + 16s);
    EXPECT_EQ(silent.failure(), Peer::Failure::no_udp);

    Peer unselected(context, {&socket}, test_offer(), 0, t0);
    StunClient client;
    client.check(socket, unselected.ufrag() + ":cli1", unselected.password(), false);
    EXPECT_TRUE(deliver(unselected, socket, 0, true, t0).answered);
    unselected.tick(t0 + 16s);
    EXPECT_EQ(unselected.failure(), Peer::Failure::ice);
}

TEST(WebRtcUdp, SharedSocketsGetLargerKernelBuffersThanTheDefault) {
    const int plain = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(plain, 0);
    int defaults[2]{};
    socklen_t size = sizeof(int);
    ASSERT_EQ(::getsockopt(plain, SOL_SOCKET, SO_RCVBUF, &defaults[0], &size), 0);
    ASSERT_EQ(::getsockopt(plain, SOL_SOCKET, SO_SNDBUF, &defaults[1], &size), 0);
    ::close(plain);

    Udp socket("127.0.0.1", 0);
    int buffers[2]{};
    ASSERT_EQ(::getsockopt(socket.fd(), SOL_SOCKET, SO_RCVBUF, &buffers[0], &size), 0);
    ASSERT_EQ(::getsockopt(socket.fd(), SOL_SOCKET, SO_SNDBUF, &buffers[1], &size), 0);
    // Even capped by net.core.*mem_max the kernel doubles the request.
    EXPECT_GT(buffers[0], defaults[0]);
    EXPECT_GT(buffers[1], defaults[1]);
}

TEST(WebRtcPeer, UnauthenticatedDatagramDoesNotSwitchPathOrRefreshConsent) {
    Context context;
    Udp first("127.0.0.1", 0), second("127.0.0.1", 0);
    const auto t0 = Clock::now();
    Peer peer(context, {&first, &second}, test_offer(), 0, t0);
    const auto username = peer.ufrag() + ":cli1";
    StunClient home, alt;

    home.check(first, username, peer.password(), true);
    ASSERT_TRUE(deliver(peer, first, 0, true, t0).answered);
    alt.check(second, username, peer.password(), false);
    ASSERT_TRUE(deliver(peer, second, 1, true, t0 + 1s).answered);
    ASSERT_EQ(peer.paths().selected(), (Path{{0x7f000001, home.port()}, 0}));

    // Garbage DTLS record arriving from an alternate checked path must not hijack selected path or refresh consent.
    const Bytes garbage{23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 1, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    const auto change = peer.datagram(garbage, {{0x7f000001, alt.port()}, 1}, t0 + 10s);
    EXPECT_FALSE(change.has_value());
    EXPECT_EQ(peer.paths().selected(), (Path{{0x7f000001, home.port()}, 0}));
    EXPECT_EQ(peer.paths().consent(), t0);
}

TEST(WebRtcPeer, RotatesCertificateAfterFifteenDays) {
    Context context;
    Udp socket("127.0.0.1", 0);
    const auto t0 = Clock::now();
    Peer first(context, {&socket}, test_offer(), 0, t0);
    Peer second(context, {&socket}, test_offer(), 0, t0 + std::chrono::hours(24));
    EXPECT_EQ(first.fingerprint(), second.fingerprint());
    Peer rotated(context, {&socket}, test_offer(), 0, t0 + std::chrono::hours(24 * 16));
    EXPECT_NE(first.fingerprint(), rotated.fingerprint());
    EXPECT_EQ(context.fingerprint(), rotated.fingerprint());
}

TEST(WebRtcUdp, ReceiveBatchReadsMultipleDatagrams) {
    Udp server("127.0.0.1", 0);
    const int client = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    ASSERT_GE(client, 0);
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    to.sin_port = htons(server.port());
    for (std::uint8_t i = 0; i < 5; ++i) {
        const std::array<std::uint8_t, 4> payload{0x10, 0x20, 0x30, i};
        ASSERT_EQ(::sendto(client, payload.data(), payload.size(), 0, reinterpret_cast<const sockaddr*>(&to),
                           sizeof(to)),
                  4);
    }
    ::close(client);
    std::vector<Udp::ReceivedPacket> batch(16);
    std::size_t total = 0;
    for (int tries = 0; tries < 5 && total < 5; ++tries) {
        pollfd pfd{server.fd(), POLLIN, 0};
        if (::poll(&pfd, 1, 200) <= 0) break;
        const auto got = server.receive_batch(batch);
        for (std::size_t i = 0; i < got; ++i) {
            EXPECT_EQ(batch[i].size, 4U);
            EXPECT_EQ(batch[i].data[3], static_cast<std::uint8_t>(total));
            ++total;
        }
    }
    EXPECT_EQ(total, 5U);
}
}
#endif
