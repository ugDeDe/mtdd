#include "../support/runtime_fixture.hpp"
#include "../support/h2_client.hpp"

#include "mtdd/web.hpp"
#include "mtdd/web_gateway.hpp"
#include "mtdd/web_session.hpp"

#include <dirent.h>
#include <netinet/tcp.h>
#include <poll.h>

#include <numeric>
#include <regex>

// ---------------------------------------------------------------------------
// WEB gateway transport (issue #7): the ACK pulse while the uplink waits for
// room, stripes that read again at once, socket options, the last frames
// before an error or hangup, and the HTTP/2 upload window of carriers.
// ---------------------------------------------------------------------------

namespace {

using mtdd::web::FrameType;

constexpr const char* kHost = "proxy.example.com";
constexpr const char* kCapDd = "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA";
// The fixture's helper, unused here (no FakeTLS client in this file).
[[maybe_unused]] const auto kSecretHelper = &secret_bytes;

struct TransportDirectScope {
    explicit TransportDirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~TransportDirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
    TransportDirectScope(const TransportDirectScope&) = delete;
    TransportDirectScope& operator=(const TransportDirectScope&) = delete;
};

struct Reply {
    int status{0};
    std::map<std::string, std::string> headers;
    Bytes body;
};

Bytes bytes_of(std::string_view value) { return Bytes(value.begin(), value.end()); }

bool read_reply(int fd, Reply& out, Bytes& carry, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto fill = [&]() {
        const auto left =
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count();
        if (left <= 0) return false;
        pollfd pfd{fd, POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(left)) <= 0) return false;
        std::array<std::uint8_t, 65536> chunk{};
        const ssize_t got = ::recv(fd, chunk.data(), chunk.size(), 0);
        if (got <= 0) return false;
        carry.insert(carry.end(), chunk.begin(), chunk.begin() + got);
        return true;
    };
    std::size_t end = std::string::npos;
    while ((end = std::string_view(reinterpret_cast<const char*>(carry.data()), carry.size()).find("\r\n\r\n")) ==
           std::string::npos) {
        if (!fill()) return false;
    }
    const std::string head(reinterpret_cast<const char*>(carry.data()), end);
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(end + 4));
    std::istringstream lines(head);
    std::string line;
    std::getline(lines, line);
    out = Reply{};
    out.status = std::stoi(line.substr(9, 3));
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        out.headers[name] = line.substr(colon + 2);
    }
    const std::size_t length = out.headers.count("content-length") ? std::stoul(out.headers["content-length"]) : 0;
    while (carry.size() < length) {
        if (!fill()) return false;
    }
    out.body.assign(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    return true;
}

bool http_request(int fd, Bytes& carry, const std::string& method, const std::string& target,
                  std::vector<std::pair<std::string, std::string>> headers, const Bytes& body, Reply& reply) {
    std::string head = method + " " + target + " HTTP/1.1\r\nHost: " + kHost + "\r\n";
    headers.emplace_back("X-Forwarded-For", "203.0.113.77");
    for (const auto& [name, value] : headers) head += name + ": " + value + "\r\n";
    if (!body.empty() || method == "POST") head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    head += "\r\n";
    Bytes wire = bytes_of(head);
    append(wire, body);
    return send_all(fd, wire) && read_reply(fd, reply, carry);
}

Bytes relay_frame(FrameType type, std::uint32_t stream, const Bytes& payload = {}) {
    Bytes out;
    mtdd::web::append_frame(out, type, stream, payload);
    return out;
}

Bytes masked_frame(std::uint8_t opcode, const Bytes& payload) {
    Bytes out{static_cast<std::uint8_t>(0x80 | opcode)};
    const std::array<std::uint8_t, 4> mask{9, 8, 7, 6};
    if (payload.size() < 126) {
        out.push_back(static_cast<std::uint8_t>(0x80 | payload.size()));
    } else if (payload.size() <= 0xffff) {
        out.push_back(0x80 | 126);
        out.push_back(static_cast<std::uint8_t>(payload.size() >> 8));
        out.push_back(static_cast<std::uint8_t>(payload.size()));
    } else {
        out.push_back(0x80 | 127);
        for (int shift = 56; shift >= 0; shift -= 8)
            out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(payload.size()) >> shift));
    }
    out.insert(out.end(), mask.begin(), mask.end());
    for (std::size_t i = 0; i < payload.size(); ++i) out.push_back(payload[i] ^ mask[i & 3]);
    return out;
}

// One server frame before `deadline`; false on timeout or EOF.
bool next_frame(int fd, Bytes& carry, std::uint8_t& opcode, Bytes& payload,
                std::chrono::steady_clock::time_point deadline) {
    const auto need = [&](std::size_t n) {
        while (carry.size() < n) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                                  deadline - std::chrono::steady_clock::now()).count();
            if (left <= 0) return false;
            pollfd pfd{fd, POLLIN, 0};
            if (::poll(&pfd, 1, static_cast<int>(left)) <= 0) return false;
            std::array<std::uint8_t, 65536> chunk{};
            const ssize_t got = ::recv(fd, chunk.data(), chunk.size(), 0);
            if (got <= 0) return false;
            carry.insert(carry.end(), chunk.begin(), chunk.begin() + got);
        }
        return true;
    };
    if (!need(2)) return false;
    std::size_t length = carry[1] & 0x7f;
    std::size_t header = 2;
    if (length == 126) {
        if (!need(4)) return false;
        length = (static_cast<std::size_t>(carry[2]) << 8) | carry[3];
        header = 4;
    } else if (length == 127) {
        if (!need(10)) return false;
        length = 0;
        for (std::size_t i = 2; i < 10; ++i) length = (length << 8) | carry[i];
        header = 10;
    }
    if (!need(header + length)) return false;
    opcode = carry[0] & 0x0f;
    payload.assign(carry.begin() + static_cast<std::ptrdiff_t>(header),
                   carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    return true;
}

Bytes batch_v2(std::uint64_t seq, const Bytes& frames) {
    Bytes out{0x01};
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(seq >> shift));
    for (int i = 0; i < 8; ++i) out.push_back(0);  // downlink ack
    out.push_back(0);  // no padding
    out.push_back(0);
    append(out, frames);
    return out;
}

// A v2 WebSocket ("suffix" ".s" for a stripe); -1 unless 101.
int open_ws(std::uint16_t port, const std::string& protocol, Bytes& carry) {
    const int fd = connect_loopback(port);
    if (fd < 0) return -1;
    const std::string upgrade = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Protocol: " + protocol + "\r\n\r\n";
    Reply switched;
    carry.clear();
    if (!send_all(fd, bytes_of(upgrade)) || !read_reply(fd, switched, carry) || switched.status != 101) {
        ::close(fd);
        return -1;
    }
    return fd;
}

// Streams of the core that take no client input until resumed: the uplink
// of the session fills up (backpressure) without a DC that stops reading.
struct HeldStreams {
    struct Stream final : mtdd::WebStream {
        Stream(HeldStreams& owner_in, mtdd::WebStreamPort& port_in) : owner(owner_in), port(port_in) {}
        std::size_t input(std::span<const std::uint8_t> data) override {
            if (!owner.resume.load()) {
                refused = true;
                return 0;
            }
            owner.taken.fetch_add(data.size());
            return data.size();
        }
        void input_eof() override {}
        void output_ready() override {
            if (tail_pending) {
                tail_pending = false;
                port.push(Bytes{0x71});
            }
        }
        void close() override { closed = true; }
        HeldStreams& owner;
        mtdd::WebStreamPort& port;
        bool refused{false};
        bool closed{false};
        bool tail_pending{false};
    };

    // On the gateway loop's reactor (deps.open).
    mtdd::WebStream* open(mtdd::WebStreamPort& port) {
        streams.push_back(std::make_unique<Stream>(*this, port));
        if (fill_downlink.load()) {
            // Fill the shared budget, including the interactive reserve.
            // Each backend still has one byte waiting for output_ready().
            while (const auto room = port.room()) port.push(Bytes(room, 0x42));
            streams.back()->tail_pending = true;
        }
        return streams.back().get();
    }
    // On the reactor, after the gateway's tick: a resumed core asks for input.
    void tick() {
        if (!resume.load()) return;
        for (auto& stream : streams) {
            if (stream->closed || !stream->refused) continue;
            stream->refused = false;
            stream->port.want_input();
        }
    }

    std::atomic<bool> resume{false};
    std::atomic<bool> fill_downlink{false};
    std::atomic<std::uint64_t> taken{0};
    std::vector<std::unique_ptr<Stream>> streams;  // reactor thread only
};

struct Gw {
    mtdd::test::FakeDirectDc dc{2};
    TransportDirectScope scope{dc.port()};
    EchoBackend site;
    Daemon daemon;
    HeldStreams held;  // outlives the gateway
    std::unique_ptr<mtdd::web::Gateway> gateway;

    explicit Gw(const std::function<void(mtdd::WebConfig&)>& tweak = {}, bool hold = false)
        : daemon(1, true, [](mtdd::Config& config) {
              config.direct_fallback_enabled = true;
              config.direct_fallback_dcs = {2};
              config.workers = 1;
          }) {
        EXPECT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        EXPECT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
        mtdd::Config config = daemon.services.config;
        config.web.enabled = true;
        config.web.listen_port = 0;
        config.web.hosts = {kHost};
        config.web.decoy_host = "127.0.0.1";
        config.web.decoy_port = site.port();
        config.web.token_key_path = daemon.services.dir.path() / "web-token.key";
        config.web.long_poll = 5s;
        if (tweak) tweak(config.web);
        mtdd::web::GatewayDeps deps;
        daemon.attach_web_gateway(deps);
        if (hold) {
            deps.open = [this](std::size_t, mtdd::WebStreamPort& port, mtdd::io::Endpoint, std::string,
                               mtdd::WebSecretMode) { return held.open(port); };
        }
        deps.users = daemon.services.store.get();
        gateway = std::make_unique<mtdd::web::Gateway>(config, std::move(deps));
        auto driver = gateway->driver();
        if (hold) {
            driver.tick = [inner = driver.tick, this](std::size_t index) {
                inner(index);
                held.tick();
            };
        }
        daemon.set_web_driver(std::move(driver));
    }
    ~Gw() {
        if (gateway) gateway->stop();
        daemon.stop();
    }

    // A session over HTTP/1.1 (bridge page, then POST /session).
    std::string session() {
        const int fd = connect_loopback(gateway->port());
        if (fd < 0) return {};
        Bytes carry;
        Reply page, created;
        std::string token;
        if (http_request(fd, carry, "GET", "/?bridge=" + std::string(kCapDd), {}, {}, page) && page.status == 200) {
            const std::string html(page.body.begin(), page.body.end());
            std::smatch match;
            if (std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\"")) &&
                http_request(fd, carry, "POST", "/api/v1/session", {{"Authorization", "Bearer " + match[1].str()}},
                             relay_frame(FrameType::hello, 0, Bytes{1}), created) &&
                created.status == 200) {
                token = created.headers["x-session-token"];
            }
        }
        ::close(fd);
        return token;
    }
};

// 17 messages of 1 MiB over 6 streams: past the session's 16 MiB uplink
// limit, so the last one waits for room (the gateway stops reading).
std::vector<Bytes> overfill_uplink() {
    std::vector<Bytes> messages;
    const Bytes chunk(32U * 1024U, 0x42);
    for (std::uint64_t i = 0; i < 17; ++i) {
        const auto stream = static_cast<std::uint32_t>(1 + i % 6);
        Bytes frames;
        if (i < 6) append(frames, relay_frame(FrameType::open, stream));
        for (std::size_t k = 0; k < (1U << 20) / chunk.size(); ++k) append(frames, relay_frame(FrameType::data, stream, chunk));
        messages.push_back(batch_v2(i + 1, frames));
    }
    return messages;
}

// ACK messages (kind 2) seen on `fd` until `until`.
std::vector<std::chrono::steady_clock::time_point> acks_until(int fd, Bytes& carry,
                                                              std::chrono::steady_clock::time_point until) {
    std::vector<std::chrono::steady_clock::time_point> seen;
    std::uint8_t opcode = 0;
    Bytes payload;
    while (next_frame(fd, carry, opcode, payload, until)) {
        if (opcode == 0x2 && !payload.empty() && payload[0] == 0x02) seen.push_back(std::chrono::steady_clock::now());
    }
    return seen;
}

// The gateway's end of a TCP connection whose other end is local port
// `peer_port` (the gateway runs in this process).
int own_socket_with_peer(std::uint16_t local_port, std::uint16_t peer_port) {
    DIR* dir = ::opendir("/proc/self/fd");
    if (dir == nullptr) return -1;
    int found = -1;
    while (dirent* entry = ::readdir(dir)) {
        const int fd = std::atoi(entry->d_name);
        if (fd <= 2) continue;
        sockaddr_in local{}, peer{};
        socklen_t local_length = sizeof(local), peer_length = sizeof(peer);
        if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &local_length) != 0 ||
            ::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &peer_length) != 0 || local.sin_family != AF_INET)
            continue;
        if ((local_port == 0 || ntohs(local.sin_port) == local_port) && ntohs(peer.sin_port) == peer_port &&
            ntohs(local.sin_port) != peer_port) {
            found = fd;
            break;
        }
    }
    ::closedir(dir);
    return found;
}

std::uint16_t local_port_of(int fd) {
    sockaddr_in local{};
    socklen_t length = sizeof(local);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &length) != 0) return 0;
    return ntohs(local.sin_port);
}

int nodelay_of(int fd) {
    int value = -1;
    socklen_t length = sizeof(value);
    if (::getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &length) != 0) return -1;
    return value;
}

using End = mtdd::web::SessionEnd;
std::uint64_t ends_of(const mtdd::web::Gateway& gateway, End why) {
    return gateway.counters().session_ends[static_cast<std::size_t>(why)];
}

}  // namespace

TEST(WebGatewayTransport, ParkedCursorPollGetsTheFullGraceAfterDeliveringData) {
    Gw gw([](mtdd::WebConfig& web) { web.reconnect_grace = 1s; }, true);
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    mtdd::io::UniqueFd front(connect_loopback(gw.gateway->port()));
    ASSERT_TRUE(front.valid());
    Bytes carry;
    Bytes up = relay_frame(FrameType::open, 1);
    append(up, relay_frame(FrameType::data, 1, Bytes{0x42}));
    Reply reply;
    ASSERT_TRUE(http_request(front.get(), carry, "POST", "/api/v1/up",
                             {{"Authorization", "Bearer " + token}, {"X-Up-Seq", "1"}}, up, reply));
    ASSERT_EQ(reply.status, 204);
    const auto poll = bytes_of(std::string("POST /api/v1/down HTTP/1.1\r\nHost: ") + kHost +
                               "\r\nAuthorization: Bearer " + token + "\r\nX-Down-Cursor: 0\r\nContent-Length: 0\r\n\r\n");
    ASSERT_TRUE(send_all(front.get(), poll));
    pollfd pending{front.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&pending, 1, 1300), 0) << "the backend still holds the uplink";
    gw.held.resume.store(true);  // the resulting WINDOW completes the parked poll
    ASSERT_TRUE(read_reply(front.get(), reply, carry));
    ASSERT_EQ(reply.status, 200);
    ASSERT_EQ(reply.headers["x-down-cursor"], "1");
    const auto window = reply.body;

    // Let housekeeping sweep between the response and a lost-response retry.
    EXPECT_FALSE(wait_for([&] { return ends_of(*gw.gateway, End::https_idle) != 0; }, 500ms));
    ASSERT_TRUE(send_all(front.get(), poll));
    ASSERT_TRUE(read_reply(front.get(), reply, carry));
    EXPECT_EQ(reply.status, 200);
    EXPECT_EQ(reply.body, window);
}

TEST(WebGatewayTransport, HttpsTakeoverAckWakesWebSocketBackendsBlockedByTheReplayJournal) {
    Gw gw({}, true);
    gw.held.fill_downlink.store(true);
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    Bytes carry;
    mtdd::io::UniqueFd socket(open_ws(gw.gateway->port(), "tproxy-v2." + token + ".0", carry));
    ASSERT_TRUE(socket.valid());
    Bytes opens;
    constexpr auto count = 1 + mtdd::web::kInteractiveReserve / mtdd::web::kInteractiveBytes;
    for (std::uint32_t id = 1; id <= count; ++id) append(opens, relay_frame(FrameType::open, id));
    ASSERT_TRUE(send_all(socket.get(), masked_frame(0x2, batch_v2(1, opens))));

    // Receive the whole journal but leave it unacknowledged until /down.
    std::size_t received = 0;
    std::uint64_t seq = 0;
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (received < mtdd::web::SessionLimits{}.downlink_bytes) {
        std::uint8_t opcode = 0;
        Bytes payload;
        ASSERT_TRUE(next_frame(socket.get(), carry, opcode, payload, deadline));
        if (opcode != 0x2 || payload.empty() || payload[0] != mtdd::web::kMessageBatch) continue;
        ASSERT_GT(payload.size(), mtdd::web::kMessageBatchHeader);
        ++seq;
        received += payload.size() - mtdd::web::kMessageBatchHeader;
    }

    mtdd::io::UniqueFd front(connect_loopback(gw.gateway->port()));
    ASSERT_TRUE(front.valid());
    Bytes http_carry;
    Reply reply;
    ASSERT_TRUE(http_request(front.get(), http_carry, "POST", "/api/v1/down",
                             {{"Authorization", "Bearer " + token}, {"X-Carrier", "v2.1"},
                              {"X-Down-Ack", std::to_string(seq)}}, {}, reply));
    ASSERT_EQ(reply.status, 200);
    ASSERT_EQ(reply.body.size(), 4 + mtdd::web::kMessageBatchHeader + count * (mtdd::web::kFrameHeaderBytes + 1));
    EXPECT_EQ(reply.body[4], mtdd::web::kMessageBatch);
    EXPECT_EQ(reply.body.back(), 0x71);
}

// While the uplink waits for room the gateway reads nothing, so the bridge
// sees no progress; an ACK every max(1 s, web.stall / 2) keeps its stall
// watchdog from leaving a working path. Without held uplink the heartbeat
// stays at web.long_poll.
TEST(WebGatewayTransport, AckPulseWhileTheUplinkWaitsForRoom) {
    Gw gw([](mtdd::WebConfig& web) {
        web.stall = 2s;
        web.long_poll = 30s;
    }, true);
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int fd = open_ws(gw.gateway->port(), "tproxy-v2." + token + ".0", carry);
    ASSERT_GE(fd, 0);
    for (const auto& message : overfill_uplink()) ASSERT_TRUE(send_all(fd, masked_frame(0x2, message)));
    // The owed ACK of what was applied, then only the pulse.
    const auto start = std::chrono::steady_clock::now();
    const auto seen = acks_until(fd, carry, start + 4500ms);
    const auto pulses = std::count_if(seen.begin(), seen.end(), [&](auto at) { return at >= start + 1200ms; });
    EXPECT_GE(pulses, 2) << "an ACK about every second while the uplink is held";
    EXPECT_LE(pulses, 4) << "not more often than every web.stall / 2";
    EXPECT_EQ(gw.held.taken.load(), 0U);

    // An idle WebSocket of another session: the owed ACK at most, then
    // nothing until web.long_poll.
    const auto other = gw.session();
    ASSERT_FALSE(other.empty());
    Bytes idle_carry;
    const int idle = open_ws(gw.gateway->port(), "tproxy-v2." + other + ".0", idle_carry);
    ASSERT_GE(idle, 0);
    const auto idle_start = std::chrono::steady_clock::now();
    const auto quiet = acks_until(idle, idle_carry, idle_start + 3000ms);
    EXPECT_EQ(std::count_if(quiet.begin(), quiet.end(), [&](auto at) { return at >= idle_start + 500ms; }), 0);
    ::close(idle);
    ::close(fd);
}

// A stripe whose uplink waited for room reads again as soon as the core takes
// input, not at its next heartbeat (web.long_poll) as before.
TEST(WebGatewayTransport, StripeReadsAgainAsSoonAsTheUplinkHasRoom) {
    Gw gw([](mtdd::WebConfig& web) {
        web.stripes = 2;
        web.stripe_kib_min = 1U << 20;  // no rotation by volume here
        web.stripe_kib_max = 1U << 20;
        web.stall = 0s;  // no pulse: the heartbeat alone would re-arm it
        web.long_poll = 30s;
    }, true);
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    Bytes carry_a, carry_b;
    const int a = open_ws(gw.gateway->port(), "tproxy-v2." + token + ".0.s", carry_a);
    ASSERT_GE(a, 0);
    const int b = open_ws(gw.gateway->port(), "tproxy-v2." + token + ".0.s", carry_b);
    ASSERT_GE(b, 0);
    const auto messages = overfill_uplink();
    for (const auto& message : messages) ASSERT_TRUE(send_all(a, masked_frame(0x2, message)));
    std::this_thread::sleep_for(300ms);
    // Socket b heard from last: owed ACKs go there, not to a.
    ASSERT_TRUE(send_all(b, masked_frame(0x9, Bytes{1, 2, 3})));
    std::this_thread::sleep_for(300ms);
    // One more batch on a, unread while a waits.
    const Bytes tail(1000, 0x24);
    ASSERT_TRUE(send_all(a, masked_frame(0x2, batch_v2(messages.size() + 1, relay_frame(FrameType::data, 1, tail)))));
    std::uint64_t held_bytes = 0;
    for (std::size_t i = 0; i < messages.size(); ++i) held_bytes += 1U << 20;
    gw.held.resume.store(true);
    EXPECT_TRUE(wait_for([&] { return gw.held.taken.load() >= held_bytes; }, 5000ms));
    EXPECT_TRUE(wait_for([&] { return gw.held.taken.load() == held_bytes + tail.size(); }, 2000ms))
        << "taken " << gw.held.taken.load() << " of " << held_bytes + tail.size();
    ::close(a);
    ::close(b);
}

// WEB sockets get TCP_NODELAY like the main listener's: accepted ones and the
// connection to the site.
TEST(WebGatewayTransport, AcceptedAndSiteSocketsHaveNoDelay) {
    Gw gw;
    const int fd = connect_loopback(gw.gateway->port());
    ASSERT_GE(fd, 0);
    Bytes carry;
    Reply page;
    ASSERT_TRUE(http_request(fd, carry, "GET", "/?bridge=" + std::string(kCapDd), {}, {}, page));
    const int accepted = own_socket_with_peer(gw.gateway->port(), local_port_of(fd));
    ASSERT_GE(accepted, 0);
    EXPECT_EQ(nodelay_of(accepted), 1);

    // A request for the site: the echo site sends it back.
    ASSERT_TRUE(send_all(fd, bytes_of(std::string("GET /robots.txt HTTP/1.1\r\nHost: ") + kHost + "\r\n\r\n")));
    ASSERT_TRUE(wait_for([&] { return gw.site.accepted() >= 1; }, 3000ms));
    int site = -1;
    ASSERT_TRUE(wait_for([&] { return (site = own_socket_with_peer(0, gw.site.port())) >= 0; }, 3000ms));
    EXPECT_EQ(nodelay_of(site), 1);
    ::close(fd);
}

// A close frame followed at once by a reset: the frame still counts (the
// session ends as closed, not with a reset).
TEST(WebGatewayTransport, CloseFrameBeforeAResetEndsAsClosed) {
    Gw gw;
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int fd = open_ws(gw.gateway->port(), "tproxy-v1." + token, carry);
    ASSERT_GE(fd, 0);
    const linger reset{1, 0};
    ASSERT_EQ(::setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)), 0);
    ASSERT_TRUE(send_all(fd, masked_frame(0x8, Bytes{0x03, 0xe8})));
    ::close(fd);
    // (sessions_live follows only at the gateway's tick: wait for the end itself.)
    ASSERT_TRUE(wait_for([&] {
        const auto ends = gw.gateway->counters().session_ends;
        return std::accumulate(ends.begin(), ends.end(), std::uint64_t{0}) == 1;
    }, 3000ms));
    EXPECT_EQ(ends_of(*gw.gateway, End::ws_closed), 1U);
    EXPECT_EQ(ends_of(*gw.gateway, End::ws_error), 0U);
}

namespace {

mtdd::io::UniqueFd adopted_h2(mtdd::web::Gateway& gateway) {
    int sockets[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0 ||
        ::fcntl(sockets[0], F_SETFL, O_NONBLOCK) != 0) throw std::runtime_error("h2 socketpair");
    gateway.adopt(mtdd::io::UniqueFd(sockets[0]), {"127.0.0.1", 443}, true);
    return mtdd::io::UniqueFd(sockets[1]);
}

mtdd::test::H2Client::Headers request_headers(std::string method, std::string path) {
    return {{":method", std::move(method)}, {":scheme", "https"}, {":authority", kHost}, {":path", std::move(path)}};
}

std::int32_t open_h2_ws(mtdd::test::H2Client& client, const std::string& protocol) {
    auto connect = request_headers("CONNECT", "/api/v1/ws");
    connect.emplace_back(":protocol", "websocket");
    connect.emplace_back("sec-websocket-version", "13");
    connect.emplace_back("sec-websocket-protocol", protocol);
    return client.request(std::move(connect), true);
}

}  // namespace

// Over HTTP/2 the close frame of a WebSocket reaches the gateway even when
// the connection goes right after it (EPOLLIN with EPOLLHUP).
TEST(WebGatewayTransport, Http2CloseFrameBeforeTheConnectionEndsCounts) {
    Gw gw;
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    mtdd::test::H2Client client(adopted_h2(*gw.gateway));
    ASSERT_TRUE(client.until([&] { return client.connect_enabled(); }));
    const auto ws = open_h2_ws(client, "tproxy-v1." + token);
    ASSERT_GT(ws, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(ws).status != 0; }));
    ASSERT_EQ(client.stream(ws).status, 200);
    ASSERT_TRUE(client.send(ws, masked_frame(0x8, Bytes{0x03, 0xe8})));
    client.close();
    // (sessions_live follows only at the gateway's tick: wait for the end itself.)
    ASSERT_TRUE(wait_for([&] {
        const auto ends = gw.gateway->counters().session_ends;
        return std::accumulate(ends.begin(), ends.end(), std::uint64_t{0}) == 1;
    }, 3000ms));
    EXPECT_EQ(ends_of(*gw.gateway, End::ws_closed), 1U);
    EXPECT_EQ(ends_of(*gw.gateway, End::ws_error), 0U);
}

// RFC 8441 WebSockets and uploads with an authentic session token get the
// 4 MiB carrier window; the site's streams and forged tokens keep 64 KiB.
TEST(WebGatewayTransport, Http2CarrierStreamsGetTheWideUploadWindow) {
    constexpr std::int32_t kDefault = 64 * 1024;
    constexpr std::int32_t kWide = 4 * 1024 * 1024;
    Gw gw;
    const auto token = gw.session();
    ASSERT_FALSE(token.empty());
    mtdd::test::H2Client client(adopted_h2(*gw.gateway));
    ASSERT_TRUE(client.until([&] { return client.connect_enabled(); }));

    const auto ws = open_h2_ws(client, "tproxy-v2." + token + ".0");
    ASSERT_GT(ws, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(ws).status != 0; }));
    ASSERT_EQ(client.stream(ws).status, 200);
    ASSERT_TRUE(client.until([&] { return client.upload_credit(ws) == kWide; }))
        << "credit " << client.upload_credit(ws);

    // An upload of the session: wide before any answer; 3 MiB go at once.
    auto up_headers = request_headers("POST", "/api/v1/up");
    up_headers.emplace_back("authorization", "Bearer " + token);
    up_headers.emplace_back("x-carrier", "v2.1");
    const auto up = client.request(std::move(up_headers), true);
    ASSERT_GT(up, 0);
    ASSERT_TRUE(client.until([&] { return client.upload_credit(up) == kWide; }))
        << "credit " << client.upload_credit(up);
    ASSERT_TRUE(client.send(up, Bytes(3U << 20, 0)));
    EXPECT_TRUE(client.stream(up).outgoing.empty()) << "3 MiB need no round trip";

    // A forged token and the site: the default window.
    std::string forged = token;
    forged[10] = forged[10] == 'A' ? 'B' : 'A';
    // (The echo site takes one connection at a time: one stream after another.)
    const auto fake_ws = open_h2_ws(client, "tproxy-v2." + forged + ".0");
    ASSERT_GT(fake_ws, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(fake_ws).status != 0; }));
    EXPECT_LE(client.upload_credit(fake_ws), kDefault);
    auto fake_up_headers = request_headers("POST", "/api/v1/up");
    fake_up_headers.emplace_back("authorization", "Bearer " + forged);
    const auto fake_up = client.request(std::move(fake_up_headers), true);
    ASSERT_GT(fake_up, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(fake_up).status != 0; }));
    EXPECT_LE(client.upload_credit(fake_up), kDefault);
    const auto site = client.request(request_headers("POST", "/upload"), true);
    ASSERT_GT(site, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(site).status != 0; }));
    EXPECT_LE(client.upload_credit(site), kDefault);
}
