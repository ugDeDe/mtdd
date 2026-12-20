#include "../support/runtime_fixture.hpp"
#include "mtdd/web.hpp"
#include "mtdd/web_gateway.hpp"

#include <poll.h>

#include <fstream>
#include <map>
#include <numeric>
#include <regex>

// ---------------------------------------------------------------------------
// WEB telemetry end to end: tokens of another node (web.node_id), tombstones
// of ended sessions, the bridge's resume reasons and the session histograms.
// The test plays the TLS front (plain HTTP) and the bridge.
// ---------------------------------------------------------------------------

namespace {

using mtdd::web::FrameType;
using mtdd::web::GoneRequest;
using mtdd::web::SessionEnd;

constexpr const char* kHost = "proxy.example.com";
constexpr const char* kCapDd = "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA";
constexpr std::uint16_t kNode = 100;
[[maybe_unused]] const auto kFixtureSecret = &secret_bytes;  // the fixture's helper, unused here

struct TmDirectScope {
    explicit TmDirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~TmDirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
    TmDirectScope(const TmDirectScope&) = delete;
    TmDirectScope& operator=(const TmDirectScope&) = delete;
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
    TmDirectScope scope{dc.port()};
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
        config.web.node_id = kNode;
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

    // A token under this gateway's key, as another node (or an older one)
    // would issue it.
    std::string mint(std::uint16_t node, std::uint8_t owner,
                     mtdd::web::TokenKind kind = mtdd::web::TokenKind::session) const {
        std::array<std::uint8_t, 32> key{};
        std::ifstream file(key_path, std::ios::binary);
        file.read(reinterpret_cast<char*>(key.data()), key.size());
        EXPECT_TRUE(file.good());
        const mtdd::web::TokenSigner signer(key);
        std::uint8_t counter = 0x40;
        return mtdd::web::base64url(signer.issue(
            kind, owner, [&counter](std::span<std::uint8_t> out) {
                for (auto& b : out) b = ++counter;
            },
            node));
    }
};

// Opens a v2 WebSocket with `extra` subprotocol items; the status of the
// answer and, for a 101, the echoed item.
int open_ws(std::uint16_t port, const std::string& token, const std::string& extra, Bytes& carry, int& status,
            std::string& echoed, bool gone_aware = true) {
    const int fd = connect_loopback(port);
    if (fd < 0) return -1;
    std::string offered = "tproxy-v2." + token + ".0";
    if (gone_aware) offered += ", tproxy-gone";
    if (!extra.empty()) offered += ", " + extra;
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
    status = switched.status;
    echoed = switched.headers["sec-websocket-protocol"];
    if (status != 101) {
        ::close(fd);
        return -1;
    }
    return fd;
}

std::uint64_t total(const mtdd::web::RtcHistogram& h) {
    return std::accumulate(h.counts.begin(), h.counts.end(), std::uint64_t{0});
}

constexpr std::size_t idx(auto value) { return static_cast<std::size_t>(value); }

std::uint64_t gone(const mtdd::web::GatewayCounters& c, GoneRequest kind, std::size_t origin, std::size_t tomb) {
    return c.session_gone_origin[idx(kind)][origin][tomb];
}

// WebSockets that left their session for a reason (not replaced).
std::uint64_t carriers_lost(const mtdd::web::GatewayCounters& c) {
    std::uint64_t n = 0;
    for (std::size_t i = 0; i < mtdd::web::kCarrierReplaced; ++i) n += total(c.ws_carrier_ms[i]);
    return n;
}

std::size_t why_index(std::string_view name) {
    for (std::size_t i = 0; i < mtdd::web::kResumeWhyNames.size(); ++i) {
        if (name == mtdd::web::kResumeWhyNames[i]) return i;
    }
    ADD_FAILURE() << name;
    return 0;
}

}  // namespace

// A balancer moved a client to a node that never had its session: with one
// token key in the cluster the token is authentic but another node's. It is
// told the session is gone (4404 / X-Session-Gone), whatever its owner byte,
// and nothing reaches the site.
TEST(WebTelemetry, AnotherNodesTokenIsAGoneSessionNeverTheSite) {
    Harness h;
    const auto before = h.gateway->counters();
    const auto foreign = h.mint(kNode + 1, 0);
    const auto foreign_owner = h.mint(kNode + 1, 9);  // the other node runs more loops

    Bytes carry;
    int status = 0;
    std::string echoed;
    const int fd = open_ws(h.gateway->port(), foreign, "", carry, status, echoed);
    ASSERT_GE(fd, 0) << status;
    std::uint8_t opcode = 0;
    Bytes payload;
    ASSERT_TRUE(read_ws_frame(fd, carry, opcode, payload));
    EXPECT_EQ(opcode, 0x8);
    EXPECT_EQ(payload, (Bytes{0x11, 0x34})) << "close code 4404";
    ::close(fd);

    Front front(h.gateway->port());
    for (const auto& token : {foreign, foreign_owner}) {
        Response down;
        ASSERT_TRUE(front.request("POST", "/api/v1/down",
                                  {{"Authorization", "Bearer " + token}, {"X-Carrier", "v2.1"}, {"X-Down-Ack", "0"}},
                                  {}, down));
        EXPECT_EQ(down.status, 404);
        EXPECT_EQ(down.headers["x-session-gone"], "1");
    }
    // An older bridge (no tproxy-gone) gets the plain 404.
    EXPECT_LT(open_ws(h.gateway->port(), foreign_owner, "", carry, status, echoed, false), 0);
    EXPECT_EQ(status, 404);

    const auto c = h.gateway->counters();
    EXPECT_EQ(gone(c, GoneRequest::ws_4404, 1, 1), 1U);
    EXPECT_EQ(gone(c, GoneRequest::down, 1, 1), 2U);
    EXPECT_EQ(gone(c, GoneRequest::ws_404, 1, 1), 1U);
    EXPECT_EQ(c.session_gone[idx(GoneRequest::down)], 2U) << "the old series counts them too";
    EXPECT_EQ(c.misses[idx(mtdd::web::Miss::bad_request)], before.misses[idx(mtdd::web::Miss::bad_request)]);
    EXPECT_EQ(c.decoy_requests, before.decoy_requests);
    EXPECT_EQ(h.site.accepted(), 0U);
}

// A token without a node id (an older node, these bytes were zero) is this
// node's own; one of this node whose owner loop does not exist here (a run
// with more loops) is an ended session, not a bad request.
TEST(WebTelemetry, OldTokensAreLocalAndUnknownOwnersAreGone) {
    Harness h;
    Front front(h.gateway->port());
    for (const auto& token : {h.mint(0, 0), h.mint(kNode, 9), h.mint(0, 9)}) {
        Response up;
        ASSERT_TRUE(front.request("POST", "/api/v1/up",
                                  {{"Authorization", "Bearer " + token}, {"X-Carrier", "v2.1"}, {"X-Up-Seq", "1"}},
                                  {}, up));
        EXPECT_EQ(up.status, 404);
        EXPECT_EQ(up.headers["x-session-gone"], "1");
    }
    const auto c = h.gateway->counters();
    EXPECT_EQ(gone(c, GoneRequest::up, 0, 1), 3U);
    EXPECT_EQ(gone(c, GoneRequest::up, 1, 1), 0U);
    EXPECT_EQ(c.misses[idx(mtdd::web::Miss::bad_request)], 0U);
    EXPECT_EQ(h.site.accepted(), 0U);

    // A session of this node works as before (its tokens carry the node).
    const auto token = h.session(front);
    ASSERT_FALSE(token.empty());
    const auto raw = mtdd::web::base64url_decode(token);
    ASSERT_TRUE(raw && raw->size() == 32);
    EXPECT_EQ(((*raw)[2] << 8) | (*raw)[3], kNode);
    Bytes carry;
    int status = 0;
    std::string echoed;
    const int fd = open_ws(h.gateway->port(), token, "", carry, status, echoed);
    ASSERT_GE(fd, 0) << status;
    EXPECT_EQ(echoed, "tproxy-v2." + token + ".0");
    ::close(fd);
}

// An ended session leaves a tombstone: gone requests for it are "found", and
// the first one tells how long after the end it came.
TEST(WebTelemetry, TombstonesTellEndedSessionsFromUnknownOnes) {
    Harness h;
    Front front(h.gateway->port());
    const auto token = h.session(front);
    ASSERT_FALSE(token.empty());
    Response deleted;
    ASSERT_TRUE(front.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + token}}, {}, deleted));
    EXPECT_EQ(deleted.status, 204);
    auto c = h.gateway->counters();
    EXPECT_EQ(total(c.session_ms[idx(SessionEnd::deleted)]), 1U);
    EXPECT_EQ(total(c.gone_age_ms[idx(SessionEnd::deleted)]), 0U);

    for (int i = 0; i < 2; ++i) {
        Response up;
        ASSERT_TRUE(front.request("POST", "/api/v1/up",
                                  {{"Authorization", "Bearer " + token}, {"X-Carrier", "v2.1"}, {"X-Up-Seq", "1"}},
                                  {}, up));
        EXPECT_EQ(up.status, 404);
    }
    Response again;
    ASSERT_TRUE(front.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + token}}, {}, again));
    EXPECT_EQ(again.status, 404);
    // Never issued here: unknown.
    Response never;
    ASSERT_TRUE(front.request("POST", "/api/v1/up",
                              {{"Authorization", "Bearer " + h.mint(kNode, 0)}, {"X-Up-Seq", "1"}}, {}, never));
    EXPECT_EQ(never.status, 404);

    c = h.gateway->counters();
    EXPECT_EQ(gone(c, GoneRequest::up, 0, 0), 2U);
    EXPECT_EQ(gone(c, GoneRequest::delete_session, 0, 0), 1U);
    EXPECT_EQ(gone(c, GoneRequest::up, 0, 1), 1U);
    const auto& age = c.gone_age_ms[idx(SessionEnd::deleted)];
    EXPECT_EQ(total(age), 1U) << "once per ended session";
    EXPECT_EQ(age.counts[0], 1U) << "within the first bucket";
}

// A resuming bridge says why it left its last carrier ("tproxy-re.<why>.<s>"
// on a WebSocket, X-Resume-Why on HTTPS); the server never echoes it, takes
// an unknown reason for "other" and ignores a malformed one.
TEST(WebTelemetry, ResumeReasonsAreCountedAndNeverEchoed) {
    Harness h;
    Front front(h.gateway->port());
    const auto token = h.session(front);
    ASSERT_FALSE(token.empty());
    const std::string protocol = "tproxy-v2." + token + ".0";

    Bytes carry;
    int status = 0;
    std::string echoed;
    // The first socket is no resume, whatever it says.
    int fd = open_ws(h.gateway->port(), token, "tproxy-re.stall.3", carry, status, echoed);
    ASSERT_GE(fd, 0) << status;
    EXPECT_EQ(echoed, protocol);
    const std::vector<std::string> items{"tproxy-re.stall.12", "tproxy-re.later.4", "tproxy-re.silence.1000",
                                         "tproxy-re.error.x", "tproxy-re..5", "", "tproxy-re.visible.0"};
    for (std::size_t i = 0; i < items.size(); ++i) {
        const auto& item = items[i];
        ::close(fd);
        // Lost here first: the gap is measured from then.
        ASSERT_TRUE(wait_for([&] { return carriers_lost(h.gateway->counters()) == i + 1; }, 3000ms));
        fd = open_ws(h.gateway->port(), token, item, carry, status, echoed);
        ASSERT_GE(fd, 0) << item << " " << status;
        EXPECT_EQ(echoed, protocol) << item;
    }
    auto c = h.gateway->counters();
    EXPECT_EQ(c.ws_resumes, items.size());
    const auto& ws = c.resumes[0];
    EXPECT_EQ(ws[why_index("stall")], 1U);
    EXPECT_EQ(ws[why_index("other")], 1U);
    EXPECT_EQ(ws[why_index("visible")], 1U);
    EXPECT_EQ(ws[why_index("none")], 4U) << "malformed or not said";
    EXPECT_EQ(std::accumulate(ws.begin(), ws.end(), std::uint64_t{0}), c.ws_resumes);
    EXPECT_EQ(total(c.resume_silence_ms[why_index("stall")]), 1U);
    EXPECT_EQ(c.resume_silence_ms[why_index("stall")].sum, 12'000U);
    EXPECT_EQ(total(c.resume_gap_ms[0]), items.size());
    EXPECT_EQ(carriers_lost(c), items.size());

    // HTTPS takes over from the live socket: the bridge says why.
    Response down;
    ASSERT_TRUE(front.request("POST", "/api/v1/down",
                              {{"Authorization", "Bearer " + token},
                               {"X-Carrier", "v2.1"},
                               {"X-Down-Ack", "0"},
                               {"X-Resume-Why", "silence.40"}},
                              {}, down, 8000));
    EXPECT_EQ(down.status, 200);
    ::close(fd);
    c = h.gateway->counters();
    EXPECT_EQ(c.https_resumes, 1U);
    EXPECT_EQ(c.resumes[1][why_index("silence")], 1U);
    EXPECT_EQ(c.resume_silence_ms[why_index("silence")].sum, 40'000U);
    EXPECT_EQ(c.resume_gap_ms[1].counts[0], 1U) << "the server still held the socket";
    EXPECT_EQ(total(c.ws_carrier_ms[mtdd::web::kCarrierReplaced]), 1U);
}
