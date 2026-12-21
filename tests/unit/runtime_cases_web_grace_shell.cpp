#include "../support/runtime_fixture.hpp"
#include "mtdd/web.hpp"
#include "mtdd/web_gateway.hpp"

#include <poll.h>

#include <map>
#include <regex>
#include <set>

// ---------------------------------------------------------------------------
// The idle phase of a WEB session end to end (web.idle_grace_seconds): after
// web.reconnect_grace without a carrier a resumable session drops its
// streams and buffers and waits as a shell; a bridge that comes back over a
// WebSocket or HTTPS v2 gets the batches it misses (empty) and CLOSE for the
// old streams, and opens new ones in the same session. The test plays the
// TLS front (plain HTTP) and the bridge; streams reach a fake Direct DC.
// ---------------------------------------------------------------------------

namespace {

using mtdd::web::FrameType;
using mtdd::web::SessionEnd;

constexpr const char* kHost = "proxy.example.com";
constexpr const char* kCapDd = "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA";

struct ShDirectScope {
    explicit ShDirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~ShDirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
    ShDirectScope(const ShDirectScope&) = delete;
    ShDirectScope& operator=(const ShDirectScope&) = delete;
};

struct Response {
    int status{0};
    std::map<std::string, std::string> headers;  // lowercase names
    Bytes body;
};

Bytes text_of(std::string_view value) { return Bytes(value.begin(), value.end()); }

bool fill(int fd, Bytes& carry, std::chrono::steady_clock::time_point deadline) {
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
}

// One response; bodies by Content-Length (none for 101).
bool read_response(int fd, Response& out, Bytes& carry, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    std::size_t end = std::string::npos;
    while ((end = std::string_view(reinterpret_cast<const char*>(carry.data()), carry.size()).find("\r\n\r\n")) ==
           std::string::npos) {
        if (!fill(fd, carry, deadline)) return false;
    }
    const std::string head(reinterpret_cast<const char*>(carry.data()), end);
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(end + 4));
    std::istringstream lines(head);
    std::string line;
    std::getline(lines, line);
    out = Response{};
    out.status = std::stoi(line.substr(9, 3));
    while (std::getline(lines, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string name = line.substr(0, colon);
        for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        out.headers[name] = line.substr(colon + 2);
    }
    std::size_t length = 0;
    if (out.headers.count("content-length")) length = std::stoul(out.headers["content-length"]);
    while (carry.size() < length) {
        if (!fill(fd, carry, deadline)) return false;
    }
    out.body.assign(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    return true;
}

// One server frame.
bool read_ws_frame(int fd, Bytes& carry, std::uint8_t& opcode, Bytes& payload) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    const auto need = [&](std::size_t n) {
        while (carry.size() < n) {
            if (!fill(fd, carry, deadline)) return false;
        }
        return true;
    };
    if (!need(2)) return false;
    opcode = carry[0] & 0x0f;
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
    payload.assign(carry.begin() + static_cast<std::ptrdiff_t>(header),
                   carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    return true;
}

class Front {
public:
    explicit Front(std::uint16_t port) : fd_(connect_loopback(port)) {}
    ~Front() {
        if (fd_ >= 0) ::close(fd_);
    }
    Front(const Front&) = delete;
    Front& operator=(const Front&) = delete;

    bool request(const std::string& method, const std::string& target,
                 std::vector<std::pair<std::string, std::string>> headers, const Bytes& body, Response& response,
                 int timeout_ms = 5000) {
        std::string head = method + " " + target + " HTTP/1.1\r\nHost: " + kHost + "\r\n";
        headers.emplace_back("X-Forwarded-For", "203.0.113.77");
        for (const auto& [name, value] : headers) head += name + ": " + value + "\r\n";
        if (!body.empty() || method == "POST") head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        head += "\r\n";
        Bytes wire = text_of(head);
        append(wire, body);
        if (!send_all(fd_, wire)) return false;
        return read_response(fd_, response, carry_, timeout_ms);
    }

private:
    int fd_{-1};
    Bytes carry_;
};

Bytes frame_bytes(FrameType type, std::uint32_t stream, const Bytes& payload = {}) {
    Bytes out;
    mtdd::web::append_frame(out, type, stream, payload);
    return out;
}

struct Harness {
    mtdd::test::FakeDirectDc dc{2};
    ShDirectScope scope{dc.port()};
    EchoBackend site;
    Daemon daemon;
    std::filesystem::path key_path;
    std::unique_ptr<mtdd::web::Gateway> gateway;

    explicit Harness(const std::function<void(mtdd::WebConfig&)>& tweak = {})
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
        config.web.long_poll = 1s;
        config.web.reconnect_grace = 5s;
        if (tweak) tweak(config.web);
        key_path = config.web.token_key_path;
        mtdd::web::GatewayDeps deps;
        daemon.attach_web_gateway(deps);
        deps.users = daemon.services.store.get();
        gateway = std::make_unique<mtdd::web::Gateway>(config, std::move(deps));
        daemon.set_web_driver(gateway->driver());
    }
    ~Harness() {
        if (gateway) gateway->stop();
        daemon.stop();
    }

    std::string session(Front& front) {
        Response page;
        if (!front.request("GET", std::string("/?bridge=") + kCapDd, {}, {}, page) || page.status != 200) return {};
        const std::string html(page.body.begin(), page.body.end());
        std::smatch match;
        if (!std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\""))) return {};
        Response created;
        if (!front.request("POST", "/api/v1/session", {{"Authorization", "Bearer " + match[1].str()}},
                           frame_bytes(FrameType::hello, 0, Bytes{1}), created)) {
            return {};
        }
        return created.status == 200 ? created.headers["x-session-token"] : std::string{};
    }
};


class StreamCrypto {
public:
    explicit StreamCrypto(std::uint8_t salt) {
        Bytes raw(64);
        for (std::size_t i = 0; i < raw.size(); ++i) raw[i] = static_cast<std::uint8_t>(i + salt);
        for (std::size_t i = 56; i < 60; ++i) raw[i] = 0xdd;
        raw[60] = 2;
        raw[61] = 0;
        const auto secret = secret_bytes();
        Bytes key_input(raw.begin() + 8, raw.begin() + 40);
        append(key_input, secret);
        A16 iv{};
        std::copy_n(raw.begin() + 40, 16, iv.begin());
        c2s_.emplace(mtdd::protocol::crypto::sha256(key_input), iv);
        Bytes reversed;
        for (int i = 55; i >= 8; --i) reversed.push_back(raw[static_cast<std::size_t>(i)]);
        Bytes enc_input(reversed.begin(), reversed.begin() + 32);
        append(enc_input, secret);
        A16 s2c_iv{};
        std::copy_n(reversed.begin() + 32, 16, s2c_iv.begin());
        s2c_.emplace(mtdd::protocol::crypto::sha256(enc_input), s2c_iv);
        Bytes encrypted = raw;
        c2s_->apply(encrypted);
        init_.assign(raw.begin(), raw.begin() + 56);
        init_.insert(init_.end(), encrypted.begin() + 56, encrypted.end());
    }
    // The init plus one transport message, as the app would send them.
    Bytes first_bytes(const Bytes& payload) {
        Bytes out = init_;
        Bytes frame;
        put32(frame, static_cast<std::uint32_t>(payload.size()));
        append(frame, payload);
        c2s_->apply(frame);
        append(out, frame);
        return out;
    }
    // One more transport message after the first.
    Bytes next_bytes(const Bytes& payload) {
        Bytes frame;
        put32(frame, static_cast<std::uint32_t>(payload.size()));
        append(frame, payload);
        c2s_->apply(frame);
        return frame;
    }
    // Feeds relay DATA; true once one whole message is decoded into `payload`.
    bool feed(const Bytes& data, Bytes& payload) {
        Bytes plain = data;
        s2c_->apply(plain);
        append(plain_, plain);
        if (plain_.size() < 4) return false;
        const std::uint32_t length = rd32(plain_, 0);
        if (plain_.size() < 4 + length) return false;
        payload.assign(plain_.begin() + 4, plain_.begin() + 4 + static_cast<std::ptrdiff_t>(length));
        plain_.erase(plain_.begin(), plain_.begin() + 4 + static_cast<std::ptrdiff_t>(length));
        return true;
    }

private:
    Bytes init_;
    Bytes plain_;
    std::optional<mtdd::protocol::crypto::AesCtr> c2s_;
    std::optional<mtdd::protocol::crypto::AesCtr> s2c_;
};

struct Frame {
    FrameType type;
    std::uint32_t stream;
    Bytes payload;
};

std::vector<Frame> frames_of(const Bytes& batch) {
    std::vector<Frame> out;
    std::size_t pos = 0;
    while (pos < batch.size()) {
        mtdd::web::FrameView view;
        std::size_t used = 0;
        if (mtdd::web::parse_frame(std::span<const std::uint8_t>(batch).subspan(pos), view, used) !=
            mtdd::web::FrameStatus::ok) {
            ADD_FAILURE() << "malformed relay batch";
            break;
        }
        out.push_back({view.type, view.stream, Bytes(view.payload.begin(), view.payload.end())});
        pos += used;
    }
    return out;
}

Bytes ws_client_frame(std::uint8_t opcode, const Bytes& payload) {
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
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(payload.size()) >> shift));
        }
    }
    out.insert(out.end(), mask.begin(), mask.end());
    for (std::size_t i = 0; i < payload.size(); ++i) out.push_back(payload[i] ^ mask[i & 3]);
    return out;
}

// Reads one server frame: opcode and payload.

mtdd::control::UserMetricsSnapshot alice_stats(Daemon& daemon) {
    const auto snapshot = daemon.services.stats.snapshot();
    const auto found = snapshot.users.find("alice");
    return found == snapshot.users.end() ? mtdd::control::UserMetricsSnapshot{} : found->second;
}

struct V2Message {
    std::uint8_t kind{0};
    std::uint64_t seq{0};
    std::uint64_t ack{0};
    Bytes frames;
    std::size_t padding{0};
    std::size_t size{0};  // the whole message
};

std::uint64_t rd64(const Bytes& b, std::size_t at) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | b[at + i];
    return v;
}

void put64(Bytes& out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(v >> shift));
}

Bytes v2_batch(std::uint64_t seq, std::uint64_t ack, const Bytes& frames) {
    Bytes out{0x01};
    put64(out, seq);
    put64(out, ack);
    out.push_back(0);  // no padding
    out.push_back(0);
    append(out, frames);
    return out;
}

// Opens a v2 WebSocket naming the last downlink batch received; -1 unless 101.
int open_v2(std::uint16_t port, const std::string& token, std::uint64_t ack, Bytes& carry, int* status = nullptr,
            const std::string& suffix = "", bool gone_aware = true) {
    const int fd = connect_loopback(port);
    if (fd < 0) return -1;
    const std::string protocol = "tproxy-v2." + token + "." + std::to_string(ack) + suffix;
    const std::string offered = protocol + (gone_aware ? ", tproxy-gone" : "");
    const std::string upgrade = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Protocol: " + offered + "\r\n\r\n";
    Response switched;
    carry.clear();
    if (!send_all(fd, text_of(upgrade)) || !read_response(fd, switched, carry)) {
        ::close(fd);
        return -1;
    }
    if (status) *status = switched.status;
    if (switched.status != 101 || switched.headers["sec-websocket-protocol"] != protocol) {
        ::close(fd);
        return -1;
    }
    return fd;
}

bool parse_v2(const Bytes& payload, V2Message& out);

// The next carrier message (pings are skipped).
bool read_v2(int fd, Bytes& carry, V2Message& out) {
    for (;;) {
        std::uint8_t opcode = 0;
        Bytes payload;
        if (!read_ws_frame(fd, carry, opcode, payload)) return false;
        if (opcode != 0x2) continue;
        return parse_v2(payload, out);
    }
}

// v2 over HTTPS: messages behind their length (u32, big-endian).
Bytes v2_framed(const std::vector<Bytes>& messages) {
    Bytes out;
    for (const auto& message : messages) {
        const auto n = static_cast<std::uint32_t>(message.size());
        out.insert(out.end(), {static_cast<std::uint8_t>(n >> 24), static_cast<std::uint8_t>(n >> 16),
                               static_cast<std::uint8_t>(n >> 8), static_cast<std::uint8_t>(n)});
        append(out, message);
    }
    return out;
}

bool v2_unframed(const Bytes& body, std::vector<V2Message>& out) {
    out.clear();
    for (std::size_t pos = 0; pos < body.size();) {
        if (body.size() - pos < 4) return false;
        const std::size_t n = (std::size_t{body[pos]} << 24) | (std::size_t{body[pos + 1]} << 16) |
                              (std::size_t{body[pos + 2]} << 8) | body[pos + 3];
        if (n == 0 || n > body.size() - pos - 4) return false;
        V2Message message;
        if (!parse_v2(Bytes(body.begin() + static_cast<std::ptrdiff_t>(pos + 4),
                            body.begin() + static_cast<std::ptrdiff_t>(pos + 4 + n)),
                      message)) {
            return false;
        }
        out.push_back(std::move(message));
        pos += 4 + n;
    }
    return true;
}

bool parse_v2(const Bytes& payload, V2Message& out) {
    if (payload.empty()) return false;
    out = V2Message{};
    out.kind = payload[0];
    if (out.kind == 0x02 && payload.size() >= 11) {
        out.ack = rd64(payload, 1);
        out.padding = (static_cast<std::size_t>(payload[9]) << 8) | payload[10];
        return payload.size() == 11 + out.padding;
    }
    if (out.kind != 0x01 || payload.size() < 19) return false;
    out.seq = rd64(payload, 1);
    out.ack = rd64(payload, 9);
    out.padding = (static_cast<std::size_t>(payload[17]) << 8) | payload[18];
    if (payload.size() < 19 + out.padding) return false;
    out.frames.assign(payload.begin() + 19, payload.end() - static_cast<std::ptrdiff_t>(out.padding));
    out.size = payload.size();
    return true;
}


constexpr std::size_t idx(auto value) { return static_cast<std::size_t>(value); }
constexpr std::size_t kExpired = 0, kEvicted = 1, kRefused = 2, kOther = 3;  // kShellEndNames

// A v2 session over a WebSocket with stream 5 echoed once through the DC;
// the socket stays open (fd), `last_seq` is the last downlink batch read.
struct Live {
    std::string token;
    int fd{-1};
    Bytes carry;
    std::uint64_t last_seq{0};
    Bytes batch1;  // the client's first batch (OPEN 5 + DATA)
};

bool echo_stream(int fd, Bytes& carry, StreamCrypto& stream, std::uint32_t id, std::uint64_t& last_seq,
                 Bytes& echoed) {
    V2Message message;
    for (bool done = false; !done;) {
        if (!read_v2(fd, carry, message)) return false;
        if (message.kind != 0x01) continue;
        if (message.seq != last_seq + 1) return false;
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == id) done = stream.feed(frame.payload, echoed);
        }
    }
    return true;
}

bool start_live(Harness& h, Front& front, Live& live, std::uint8_t salt = 2) {
    live.token = h.session(front);
    if (live.token.empty()) {
        ADD_FAILURE() << "no session";
        return false;
    }
    int status = 0;
    live.fd = open_v2(h.gateway->port(), live.token, 0, live.carry, &status);
    if (live.fd < 0) {
        ADD_FAILURE() << "no socket: " << status;
        return false;
    }
    StreamCrypto stream(salt);  // a fresh init each: the core refuses replays
    const Bytes first(1000, 0x6b);
    Bytes frames = frame_bytes(FrameType::open, 5);
    append(frames, frame_bytes(FrameType::data, 5, stream.first_bytes(first)));
    live.batch1 = v2_batch(1, 0, frames);
    if (!send_all(live.fd, ws_client_frame(0x2, live.batch1))) return false;
    Bytes echoed;
    return echo_stream(live.fd, live.carry, stream, 5, live.last_seq, echoed) && echoed == first;
}

// A v2 WebSocket for an ended session: 101, then close 4404.
bool gone_over_ws(std::uint16_t port, const std::string& token) {
    Bytes carry;
    const int fd = open_v2(port, token, 0, carry);
    if (fd < 0) return false;
    std::uint8_t opcode = 0;
    Bytes payload;
    const bool gone = read_ws_frame(fd, carry, opcode, payload) && opcode == 0x8 && payload == Bytes{0x11, 0x34};
    ::close(fd);
    return gone;
}

}  // namespace

TEST(WebGraceShell, OtherCarriersCannotStealASingleSocketReplayDuringReconnect) {
    Harness h([](mtdd::WebConfig& web) { web.stripes = 2; });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    // Wait for the close reply: the gateway has detached the socket, but
    // its unacknowledged batches still belong to the single-socket journal.
    ASSERT_TRUE(send_all(live.fd, ws_client_frame(0x8, {})));
    std::uint8_t opcode = 0;
    Bytes payload;
    do {
        ASSERT_TRUE(read_ws_frame(live.fd, live.carry, opcode, payload));
    } while (opcode != 0x8);
    ::close(live.fd);

    const auto auth = "Bearer " + live.token;
    Response up, down;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", auth}, {"X-Up-Seq", "2"}}, {}, up));
    EXPECT_EQ(up.status, 404);
    EXPECT_FALSE(up.headers.contains("x-session-gone"));
    ASSERT_TRUE(front.request("POST", "/api/v1/down", {{"Authorization", auth}, {"X-Down-Cursor", "0"}}, {}, down));
    EXPECT_EQ(down.status, 404);
    Bytes carry;
    int status = 0;
    mtdd::io::UniqueFd stripe(open_v2(h.gateway->port(), live.token, 0, carry, &status, ".s"));
    EXPECT_EQ(status, 404);
    EXPECT_EQ(h.gateway->counters().misses[idx(mtdd::web::Miss::ws_taken)], 3U);

    mtdd::io::UniqueFd resumed(open_v2(h.gateway->port(), live.token, 0, carry));
    ASSERT_TRUE(resumed.valid());
    V2Message message;
    for (std::uint64_t seq = 1; seq <= live.last_seq; ++seq) {
        ASSERT_TRUE(read_v2(resumed.get(), carry, message));
        EXPECT_EQ(message.seq, seq);
        EXPECT_FALSE(message.frames.empty());
    }
    ASSERT_TRUE(read_v2(resumed.get(), carry, message));
    EXPECT_EQ(message.kind, 0x02);
    EXPECT_EQ(message.ack, 1U);
    EXPECT_EQ(h.gateway->counters().ws_resumes, 1U);
}

TEST(WebGraceShell, AnHttpsCursorSessionKeepsItsSequenceAcrossRejectedV2Upgrades) {
    Harness h([](mtdd::WebConfig& web) { web.stripes = 2; });
    Front front(h.gateway->port());
    const auto token = h.session(front);
    ASSERT_FALSE(token.empty());
    const auto auth = "Bearer " + token;
    Response up;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", auth}, {"X-Up-Seq", "1"}}, {}, up));
    ASSERT_EQ(up.status, 204);
    for (const auto* suffix : {"", ".s"}) {
        Bytes carry;
        int status = 0;
        mtdd::io::UniqueFd socket(open_v2(h.gateway->port(), token, 0, carry, &status, suffix));
        EXPECT_EQ(status, 404) << suffix;
    }
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", auth}, {"X-Up-Seq", "2"}}, {}, up));
    EXPECT_EQ(up.status, 204);
    EXPECT_EQ(up.headers["x-up-ack"], "2");
    EXPECT_EQ(h.gateway->counters().misses[idx(mtdd::web::Miss::ws_taken)], 2U);
}

TEST(WebGraceShell, LegacyRequestsCannotUseAnIdleV2SessionWithoutReacquiringItsSlot) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
    });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 1; }, 5000ms));
    const auto auth = "Bearer " + live.token;
    Response up, down;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", auth}, {"X-Up-Seq", "2"}}, {}, up));
    EXPECT_EQ(up.status, 404);
    ASSERT_TRUE(front.request("POST", "/api/v1/down", {{"Authorization", auth}, {"X-Down-Cursor", "0"}}, {}, down));
    EXPECT_EQ(down.status, 404);
    Bytes carry;
    const int fd = open_v2(h.gateway->port(), live.token, live.last_seq, carry);
    ASSERT_GE(fd, 0);
    EXPECT_EQ(h.gateway->counters().shell_returns[0], 1U);
    ::close(fd);
}

TEST(WebGraceShell, AWebSocketBackAfterTheGraceGetsEmptyBatchesAndCloseThenNewStreamsWork) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
    });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ASSERT_GE(live.last_seq, 1U);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);

    // Gone in the background without a close: phase 1, then the shell.
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 1; }, 5000ms));
    auto c = h.gateway->counters();
    EXPECT_EQ(c.shells_entered, 1U);
    EXPECT_EQ(c.streams_live, 0U) << "the backends are released";
    EXPECT_EQ(c.sessions_live, 0U) << "a shell is not a live session";
    EXPECT_TRUE(wait_for([&] { return alice_stats(h.daemon).active_connections == 0; }, 3000ms));
    std::uint64_t ended = 0;
    for (const auto n : c.session_ends) ended += n;
    EXPECT_EQ(ended, 0U);

    // Back with nothing acknowledged: every batch again, in order, without
    // relay frames, then CLOSE for stream 5, then the uplink position.
    Bytes carry;
    const int fd = open_v2(h.gateway->port(), live.token, 0, carry);
    ASSERT_GE(fd, 0);
    V2Message message;
    for (std::uint64_t seq = 1; seq <= live.last_seq; ++seq) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        ASSERT_EQ(message.kind, 0x01);
        EXPECT_EQ(message.seq, seq);
        EXPECT_TRUE(message.frames.empty()) << seq;
    }
    ASSERT_TRUE(read_v2(fd, carry, message));
    ASSERT_EQ(message.kind, 0x01);
    EXPECT_EQ(message.seq, live.last_seq + 1);
    const auto closes = frames_of(message.frames);
    ASSERT_EQ(closes.size(), 1U);
    EXPECT_EQ(closes[0].type, FrameType::close);
    EXPECT_EQ(closes[0].stream, 5U);
    std::uint64_t last_seq = message.seq;
    ASSERT_TRUE(read_v2(fd, carry, message));
    EXPECT_EQ(message.kind, 0x02);
    EXPECT_EQ(message.ack, 1U);
    c = h.gateway->counters();
    EXPECT_EQ(c.shell_returns[0], 1U);
    EXPECT_EQ(c.shell_returns[1], 0U);
    EXPECT_EQ(c.ws_resumes, 1U);

    // The bridge resends its batch (applied: skipped), late DATA of the old
    // stream (ignored), and opens a new stream that works.
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, live.batch1)));
    StreamCrypto fresh(9);
    const Bytes again(600, 0x5a);
    Bytes frames = frame_bytes(FrameType::data, 5, Bytes(16, 1));
    append(frames, frame_bytes(FrameType::open, 7));
    append(frames, frame_bytes(FrameType::data, 7, fresh.first_bytes(again)));
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, v2_batch(2, last_seq, frames))));
    Bytes echoed;
    ASSERT_TRUE(echo_stream(fd, carry, fresh, 7, last_seq, echoed));
    EXPECT_EQ(echoed, again);
    EXPECT_TRUE(wait_for([&] {
        const auto now = h.gateway->counters();
        return now.shells_live == 0 && now.sessions_live == 1 && now.streams_live == 1;
    }, 3000ms));
    EXPECT_EQ(h.gateway->counters().session_ends[idx(SessionEnd::protocol_error)], 0U);
    ::close(fd);
}

TEST(WebGraceShell, AnHttpsRunBackAfterTheGraceGetsCloseThenNewStreamsWork) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
    });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 1; }, 5000ms));

    const auto poll = [&](std::uint64_t ack, Response& down) {
        return front.request("POST", "/api/v1/down",
                             {{"Authorization", "Bearer " + live.token},
                              {"X-Carrier", "v2.1"},
                              {"X-Down-Ack", std::to_string(ack)},
                              {"X-Resume-Why", "visible.300"}},
                             {}, down, 8000);
    };
    // The bridge had everything: only the CLOSE batch is new.
    Response down;
    ASSERT_TRUE(poll(live.last_seq, down));
    ASSERT_EQ(down.status, 200);
    std::vector<V2Message> messages;
    ASSERT_TRUE(v2_unframed(down.body, messages));
    ASSERT_FALSE(messages.empty());
    ASSERT_EQ(messages[0].kind, 0x01);
    EXPECT_EQ(messages[0].seq, live.last_seq + 1);
    const auto closes = frames_of(messages[0].frames);
    ASSERT_EQ(closes.size(), 1U);
    EXPECT_EQ(closes[0].type, FrameType::close);
    EXPECT_EQ(closes[0].stream, 5U);
    std::uint64_t last_seq = messages[0].seq;
    auto c = h.gateway->counters();
    EXPECT_EQ(c.shell_returns[1], 1U);
    EXPECT_EQ(c.https_resumes, 1U);

    StreamCrypto fresh(9);
    const Bytes again(600, 0x5a);
    Bytes frames = frame_bytes(FrameType::open, 7);
    append(frames, frame_bytes(FrameType::data, 7, fresh.first_bytes(again)));
    Response up;
    ASSERT_TRUE(front.request("POST", "/api/v1/up",
                              {{"Authorization", "Bearer " + live.token}, {"X-Carrier", "v2.1"},
                               {"Content-Type", "application/octet-stream"}},
                              v2_framed({v2_batch(2, last_seq, frames)}), up));
    ASSERT_EQ(up.status, 200);
    Bytes echoed;
    bool done = false;
    for (int i = 0; i < 10 && !done; ++i) {
        ASSERT_TRUE(poll(last_seq, down));
        ASSERT_EQ(down.status, 200);
        ASSERT_TRUE(v2_unframed(down.body, messages));
        for (const auto& m : messages) {
            if (m.kind != 0x01) continue;
            ASSERT_EQ(m.seq, last_seq + 1) << "downlink numbering is monotonic";
            last_seq = m.seq;
            for (const auto& frame : frames_of(m.frames)) {
                if (frame.type == FrameType::data && frame.stream == 7) done = fresh.feed(frame.payload, echoed);
            }
        }
    }
    ASSERT_TRUE(done);
    EXPECT_EQ(echoed, again);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);
}

TEST(WebGraceShell, AShellEndsAfterTheIdleGraceAsTheSessionWouldHave) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 2s;
    });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_entered == 1; }, 5000ms));
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().session_ends[idx(SessionEnd::ws_closed)] == 1; },
                         5000ms));
    const auto c = h.gateway->counters();
    EXPECT_EQ(c.shell_ends[kExpired], 1U);
    EXPECT_EQ(c.shell_returns[0] + c.shell_returns[1], 0U);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 0; }, 2000ms));
    EXPECT_TRUE(gone_over_ws(h.gateway->port(), live.token));
}

TEST(WebGraceShell, WithoutTheOptionTheSessionEndsAfterTheGraceAsBefore) {
    Harness h([](mtdd::WebConfig& web) { web.reconnect_grace = 1s; });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().session_ends[idx(SessionEnd::ws_closed)] == 1; },
                         5000ms));
    EXPECT_EQ(h.gateway->counters().shells_entered, 0U);
    EXPECT_TRUE(gone_over_ws(h.gateway->port(), live.token));
}

TEST(WebGraceShell, RevokingTheUserEndsItsShell) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
    });
    Front front(h.gateway->port());
    Live live;
    ASSERT_TRUE(start_live(h, front, live));
    ::close(live.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 1; }, 5000ms));
    mtdd::control::UpdateUserRequest update;
    update.name = "alice";
    update.enabled = false;
    ASSERT_TRUE(h.daemon.services.store->update_user(update).ok());
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().session_ends[idx(SessionEnd::revoked)] == 1; },
                         3000ms));
    EXPECT_EQ(h.gateway->counters().shell_ends[kOther], 1U);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 0; }, 2000ms));
}

// Shells hold no session slot: a new session is never refused for them,
// the oldest shell goes first past web.max_sessions, and a return that finds
// no free slot ends the shell (the bridge learns the session is gone).
TEST(WebGraceShell, ShellsGiveWayToLiveSessionsOldestFirst) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
        web.max_sessions = 1;
    });
    Front front(h.gateway->port());
    Live a;
    ASSERT_TRUE(start_live(h, front, a));
    ::close(a.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_live == 1; }, 5000ms));
    Live b;
    ASSERT_TRUE(start_live(h, front, b, 3)) << "the shell left its slot";
    ::close(b.fd);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().shells_entered == 2; }, 5000ms));
    auto c = h.gateway->counters();
    EXPECT_EQ(c.shell_ends[kEvicted], 1U) << "one shell at most: the older one went";
    EXPECT_TRUE(gone_over_ws(h.gateway->port(), a.token));

    // B's slot is taken by a live session C: B's return is refused.
    Live live_c;
    ASSERT_TRUE(start_live(h, front, live_c, 4));
    EXPECT_TRUE(gone_over_ws(h.gateway->port(), b.token));
    c = h.gateway->counters();
    EXPECT_EQ(c.shell_ends[kRefused], 1U);
    EXPECT_EQ(c.shell_returns[0], 0U);
    EXPECT_EQ(c.streams_live, 1U) << "C is untouched";
    ::close(live_c.fd);
}

// v1 sessions (HTTPS cursor carrier) and striped ones end as before.
TEST(WebGraceShell, V1AndStripedSessionsNeverBecomeShells) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 1s;
        web.idle_grace = 60s;
        web.stripes = 2;
    });
    Front front(h.gateway->port());
    const auto v1 = h.session(front);
    ASSERT_FALSE(v1.empty());
    Response up;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", "Bearer " + v1}, {"X-Up-Seq", "1"}}, {}, up));
    ASSERT_EQ(up.status, 204);

    const auto striped = h.session(front);
    ASSERT_FALSE(striped.empty());
    Bytes carry;
    int status = 0;
    const int fd = open_v2(h.gateway->port(), striped, 0, carry, &status, ".s");
    ASSERT_GE(fd, 0) << status;
    ::close(fd);

    ASSERT_TRUE(wait_for([&] {
        const auto c = h.gateway->counters();
        return c.session_ends[idx(SessionEnd::https_idle)] == 1 && c.session_ends[idx(SessionEnd::ws_closed)] +
                                                                           c.session_ends[idx(SessionEnd::ws_error)] ==
                                                                       1;
    }, 6000ms));
    EXPECT_EQ(h.gateway->counters().shells_entered, 0U);
}
