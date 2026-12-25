#include "../support/runtime_fixture.hpp"
#include "../support/h2_client.hpp"
#include "../../src/web/send_buffer.hpp"

#include "mtdd/web.hpp"
#include "mtdd/web_gateway.hpp"

#include <random>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/resource.h>

#include <regex>

// ---------------------------------------------------------------------------
// WEB proxy gateway end to end: the test plays the TLS front (plain HTTP with
// X-Forwarded-For) and the bridge page; streams reach a fake Direct DC
// through the real core.
// ---------------------------------------------------------------------------

namespace {

using mtdd::web::FrameType;

constexpr const char* kHost = "proxy.example.com";
// PROTOCOL.md vectors for secret 000102..0f on proxy.example.com.
constexpr const char* kCapPlain = "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk";
constexpr const char* kCapDd = "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA";

struct GwDirectScope {
    explicit GwDirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(
            mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~GwDirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
    GwDirectScope(const GwDirectScope&) = delete;
    GwDirectScope& operator=(const GwDirectScope&) = delete;
};

struct Response {
    int status{0};
    std::map<std::string, std::string> headers;  // lowercase names
    Bytes body;
};

Bytes text_of(std::string_view value) { return Bytes(value.begin(), value.end()); }

// Reads one response; bodies by Content-Length (none for 101/204).
bool read_response(int fd, Response& out, Bytes& carry, int timeout_ms = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto fill = [&]() {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                              deadline - std::chrono::steady_clock::now())
                              .count();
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
    while (true) {
        const std::string_view view(reinterpret_cast<const char*>(carry.data()), carry.size());
        end = view.find("\r\n\r\n");
        if (end != std::string::npos) break;
        if (!fill()) return false;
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
        if (!fill()) return false;
    }
    out.body.assign(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(length));
    return true;
}

// One front connection (keep-alive).
class Front {
public:
    explicit Front(std::uint16_t port) : fd_(connect_loopback(port)) {}
    ~Front() {
        if (fd_ >= 0) ::close(fd_);
    }
    Front(const Front&) = delete;
    Front& operator=(const Front&) = delete;
    int fd() const { return fd_; }
    Bytes& carry() { return carry_; }

    bool request(const std::string& method, const std::string& target,
                 std::vector<std::pair<std::string, std::string>> headers, const Bytes& body,
                 Response& response, const std::string& host = kHost, int timeout_ms = 5000) {
        std::string head = method + " " + target + " HTTP/1.1\r\nHost: " + host + "\r\n";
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

// Client side of one logical stream: obfuscated2 (secure, DC 2) over DATA.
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

Bytes frame_bytes(FrameType type, std::uint32_t stream, const Bytes& payload = {}) {
    Bytes out;
    mtdd::web::append_frame(out, type, stream, payload);
    return out;
}

struct Harness {
    mtdd::test::FakeDirectDc dc{2};
    GwDirectScope scope{dc.port()};
    EchoBackend site;
    Daemon daemon;
    std::unique_ptr<mtdd::web::Gateway> gateway;

    explicit Harness(const std::function<void(mtdd::WebConfig&)>& tweak = {}, std::size_t loops = 1,
                     std::size_t global_buffer_bytes = 0)
        : daemon(1, true, [loops, global_buffer_bytes](mtdd::Config& config) {
              config.direct_fallback_enabled = true;
              config.direct_fallback_dcs = {2};
              config.workers = static_cast<std::uint32_t>(loops);  // one gateway loop per reactor
              if (global_buffer_bytes != 0) config.global_buffer_bytes = global_buffer_bytes;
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
        deps.users = daemon.services.store.get();
        gateway = std::make_unique<mtdd::web::Gateway>(config, std::move(deps));
        daemon.set_web_driver(gateway->driver());
    }
    ~Harness() {
        if (gateway) gateway->stop();
        daemon.stop();  // the reactors run the gateway's loops
    }

    std::string bridge(Front& front, const std::string& cap = kCapDd) {
        Response page;
        if (!front.request("GET", "/?bridge=" + cap, {}, {}, page) || page.status != 200) return {};
        const std::string html(page.body.begin(), page.body.end());
        std::smatch match;
        if (!std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\""))) return {};
        return match[1];
    }

    std::string create(Front& front, const std::string& bootstrap, Response& response) {
        if (!front.request("POST", "/api/v1/session", {{"Authorization", "Bearer " + bootstrap}},
                           frame_bytes(FrameType::hello, 0, Bytes{1}), response)) {
            return {};
        }
        return response.status == 200 ? response.headers["x-session-token"] : std::string{};
    }
};

mtdd::control::UserMetricsSnapshot alice_stats(Daemon& daemon) {
    const auto snapshot = daemon.services.stats.snapshot();
    const auto found = snapshot.users.find("alice");
    return found == snapshot.users.end() ? mtdd::control::UserMetricsSnapshot{} : found->second;
}

} // namespace

TEST(WebGateway, BridgePageForAnAuthenticCapabilityOnly) {
    Harness h;
    Front front(h.gateway->port());
    Response page;
    ASSERT_TRUE(front.request("GET", std::string("/?bridge=") + kCapPlain, {}, {}, page));
    EXPECT_EQ(page.status, 200);
    EXPECT_NE(page.headers["content-security-policy"].find("script-src 'nonce-"), std::string::npos);
    EXPECT_NE(page.headers["content-security-policy"].find("connect-src 'self' wss://proxy.example.com"),
              std::string::npos);
    EXPECT_EQ(page.headers["cache-control"], "no-store");
    const std::string html(page.body.begin(), page.body.end());
    EXPECT_NE(html.find("TelegramWebProxy"), std::string::npos);
    EXPECT_EQ(h.site.accepted(), 0U);
    EXPECT_EQ(h.gateway->counters().bridge_pages, 1U);
}

TEST(WebGateway, MissingClientWatchIsRestoredForPartialWrite) {
    Daemon daemon(1, true);
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    auto config = daemon.services.config;
    config.web.enabled = true;
    config.web.listen_port = 0;
    config.web.hosts = {kHost};
    config.web.token_key_path = daemon.services.dir.path() / "web-token.key";

    int sockets[2];
    ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sockets), 0);
    mtdd::io::UniqueFd server(sockets[0]), client(sockets[1]);
    const int small = 1024;
    ASSERT_EQ(::setsockopt(server.get(), SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)), 0);

    // Drive the loop synchronously. Bootstrap generation runs after EPOLLIN
    // dispatch but before the partial response needs EPOLLOUT.
    int epoll_fd = -1;
    bool removed = false;
    mtdd::web::GatewayDeps deps;
    deps.loops = 1;
    deps.users = daemon.services.store.get();
    deps.random = [&](std::span<std::uint8_t> bytes) {
        std::fill(bytes.begin(), bytes.end(), 1);
        if (epoll_fd >= 0 && !removed) {
            removed = ::epoll_ctl(epoll_fd, EPOLL_CTL_DEL, sockets[0], nullptr) == 0;
        }
    };
    mtdd::web::Gateway gateway(config, std::move(deps));
    const auto driver = gateway.driver();
    epoll_fd = driver.fd(0);
    gateway.adopt(std::move(server), {"127.0.0.1", 443}, false);
    driver.ready(0);
    ASSERT_TRUE(send_all(client.get(), text_of(std::string("GET /?bridge=") + kCapPlain +
                                               " HTTP/1.1\r\nHost: " + kHost + "\r\n\r\n")));
    driver.ready(0);
    driver.flush(0);
    ASSERT_TRUE(removed);
    std::array<char, 65536> chunk{};
    ASSERT_GT(::recv(client.get(), chunk.data(), chunk.size(), 0), 0);
    driver.ready(0);
    EXPECT_GT(::recv(client.get(), chunk.data(), chunk.size(), 0), 0);
    driver.stop(0);
}

TEST(WebGateway, PartialWritesKeepOnlyABoundedSentPrefix) {
    Bytes bytes(4096, 0);
    std::size_t offset = 0;
    for (unsigned i = 1; i <= 256; ++i) {
        bytes.insert(bytes.end(), 128, static_cast<std::uint8_t>(i));
        offset += 128;
        mtdd::web::detail::compact_sent(bytes, offset);
        ASSERT_EQ(bytes.size() - offset, 4096U);
        EXPECT_LT(offset, 4096U);
        EXPECT_EQ(bytes[offset], static_cast<std::uint8_t>(i > 31 ? i - 31 : 0));
        if (i == 1) {
            EXPECT_EQ(offset, 128U);
        }
    }
}

TEST(WebGateway, DecoyResponseFinStillAllowsUploadUntilClientFin) {
    auto listener = mtdd::io::listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto local = mtdd::io::local_endpoint(listener.fd.get());
    ASSERT_TRUE(local);
    Harness h([&](mtdd::WebConfig& web) { web.decoy_port = local->port; });
    mtdd::io::UniqueFd client(connect_loopback(h.gateway->port()));
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(send_all(client.get(), text_of("POST / HTTP/1.1\r\nHost: proxy.example.com\r\nContent-Length: 4\r\n\r\n")));
    pollfd ready{listener.fd.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&ready, 1, 3000), 1);
    mtdd::io::UniqueFd site(::accept(listener.fd.get(), nullptr, nullptr));
    ASSERT_TRUE(site.valid());
    const auto head = text_of("POST / HTTP/1.1\r\nHost: proxy.example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\n");
    Bytes received(head.size());
    ASSERT_TRUE(recv_exact(site.get(), received.data(), received.size(), 3000));
    ASSERT_EQ(received, head);
    ASSERT_EQ(::shutdown(site.get(), SHUT_WR), 0);
    const auto eof = [](int fd) {
        pollfd pfd{fd, POLLIN, 0};
        char byte{};
        return ::poll(&pfd, 1, 3000) == 1 && ::recv(fd, &byte, 1, 0) == 0;
    };
    ASSERT_TRUE(eof(client.get()));
    ASSERT_TRUE(send_all(client.get(), text_of("tail")));
    ASSERT_EQ(::shutdown(client.get(), SHUT_WR), 0);
    received.resize(4);
    ASSERT_TRUE(recv_exact(site.get(), received.data(), received.size(), 3000));
    EXPECT_EQ(received, text_of("tail"));
    EXPECT_TRUE(eof(site.get()));
}

TEST(WebGateway, RequestSplitAcrossShortReadsIsStillServed) {
    // read_conn stops after a short read instead of probing for EAGAIN; the
    // level-triggered socket must still deliver the bytes that arrive later.
    Harness h;
    const int fd = connect_loopback(h.gateway->port());
    ASSERT_GE(fd, 0);
    const std::string request = std::string("GET /about.html HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nAccept: */*\r\n\r\n";
    const std::size_t cuts[] = {7, 23, request.size() - 3};
    std::size_t sent = 0;
    for (const std::size_t cut : cuts) {
        ASSERT_TRUE(send_all(fd, text_of(std::string_view(request).substr(sent, cut - sent))));
        sent = cut;
        std::this_thread::sleep_for(30ms);
    }
    ASSERT_TRUE(send_all(fd, text_of(std::string_view(request).substr(sent))));
    const std::string expected = std::string("GET /about.html HTTP/1.1\r\nHost: ") + kHost +
                                 "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
    Bytes echoed(expected.size());
    ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000));
    EXPECT_EQ(std::string(echoed.begin(), echoed.end()), expected);
    ::close(fd);
}

TEST(WebGateway, EverythingElseGoesToTheSiteVerbatim) {
    Harness h;
    const std::vector<std::pair<std::string, std::string>> cases = {
        {"/", kHost},
        {"/?bridge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", kHost},  // wrong capability
        {"/?bridge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "other.example.org"},  // foreign host
        {"/about.html?x=1", kHost},
    };
    for (const auto& [target, host] : cases) {
        const int fd = connect_loopback(h.gateway->port());
        ASSERT_GE(fd, 0);
        const std::string request = "GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\nAccept: */*\r\n\r\n";
        ASSERT_TRUE(send_all(fd, text_of(request)));
        // The echo site returns what it got: the request with "Connection: close" added.
        const std::string expected = "GET " + target + " HTTP/1.1\r\nHost: " + host +
                                     "\r\nAccept: */*\r\nConnection: close\r\n\r\n";
        Bytes echoed(expected.size());
        ASSERT_TRUE(recv_exact(fd, echoed.data(), echoed.size(), 3000)) << target;
        EXPECT_EQ(std::string(echoed.begin(), echoed.end()), expected);
        ::close(fd);
    }
    // A random token on a carrier endpoint is just another site request.
    const int fd = connect_loopback(h.gateway->port());
    const std::string api = std::string("POST /api/v1/up HTTP/1.1\r\nHost: ") + kHost +
                            "\r\nAuthorization: Bearer AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\r\n"
                            "Content-Length: 0\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(api)));
    std::array<std::uint8_t, 16> start{};
    EXPECT_TRUE(recv_exact(fd, start.data(), start.size(), 3000));
    EXPECT_EQ(std::string(start.begin(), start.end()), "POST /api/v1/up ");
    ::close(fd);
    EXPECT_TRUE(wait_for([&] { return h.site.accepted() == cases.size() + 1; }, 2000ms));
    EXPECT_EQ(h.gateway->counters().bridge_pages, 0U);
}

TEST(WebGateway, AuthenticCredentialNeverReachesTheSite) {
    Harness h;
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    ASSERT_FALSE(bootstrap.empty());
    const std::vector<std::vector<std::pair<std::string, std::string>>> leaks = {
        {{"Cookie", std::string("a=") + kCapDd}},
        {{"Referer", "https://x/?t=" + bootstrap}},
    };
    for (const auto& headers : leaks) {
        Response response;
        ASSERT_TRUE(front.request("GET", "/page", headers, {}, response));
        EXPECT_EQ(response.status, 404);
        EXPECT_EQ(response.headers["cache-control"], "no-store");
    }
    // Percent-encoded and in a non-canonical query.
    Response response;
    ASSERT_TRUE(front.request("GET", std::string("/?x=1&bridge=") + kCapDd, {}, {}, response));
    EXPECT_EQ(response.status, 404);
    // Even on a host that is not ours: the capability must not leak to a site.
    ASSERT_TRUE(front.request("GET", std::string("/?bridge=") + kCapDd, {}, {}, response,
                              "other.example.org"));
    EXPECT_EQ(response.status, 404);
    std::string encoded(kCapPlain);
    encoded.replace(0, 1, "%4D");  // 'M'
    ASSERT_TRUE(front.request("GET", "/p?c=" + encoded, {}, {}, response));
    EXPECT_EQ(response.status, 404);
    EXPECT_EQ(h.site.accepted(), 0U);
}

TEST(WebGateway, HttpsCarrierRelaysAStreamToTheDc) {
    Harness h([](mtdd::WebConfig& web) { web.carrier = "https"; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    ASSERT_FALSE(bootstrap.empty());
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty()) << created.status;
    EXPECT_EQ(created.headers["x-carrier-mode"], "https");
    EXPECT_EQ(created.body, frame_bytes(FrameType::welcome, 0));
    // A retried create returns the same session.
    Response again;
    EXPECT_EQ(h.create(front, bootstrap, again), token);

    StreamCrypto stream(1);
    const Bytes payload(200, 0x5a);
    Bytes up = frame_bytes(FrameType::open, 1);
    append(up, frame_bytes(FrameType::data, 1, stream.first_bytes(payload)));
    Response ack;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", "Bearer " + token}, {"X-Up-Seq", "1"}},
                              up, ack));
    EXPECT_EQ(ack.status, 204);
    EXPECT_EQ(ack.headers["x-up-ack"], "1");

    Front poller(h.gateway->port());
    std::uint64_t cursor = 0;
    Bytes echoed;
    bool done = false;
    bool saw_window = false;
    for (int i = 0; i < 20 && !done; ++i) {
        Response down;
        ASSERT_TRUE(poller.request("POST", "/api/v1/down",
                                   {{"Authorization", "Bearer " + token},
                                    {"X-Down-Cursor", std::to_string(cursor)}},
                                   {}, down, kHost, 8000));
        ASSERT_TRUE(down.status == 200 || down.status == 204) << down.status;
        cursor = std::stoull(down.headers["x-down-cursor"]);
        for (const auto& frame : frames_of(down.body)) {
            if (frame.type == FrameType::window) saw_window = true;
            if (frame.type == FrameType::data && frame.stream == 1) done = stream.feed(frame.payload, echoed);
        }
    }
    ASSERT_TRUE(done) << "no answer from the DC through the HTTPS carrier";
    EXPECT_EQ(echoed, payload);
    EXPECT_TRUE(saw_window) << "uplink credit must come back as WINDOW";
    EXPECT_TRUE(h.dc.header_ok());
    // The client address is the front's X-Forwarded-For.
    EXPECT_EQ(alice_stats(h.daemon).unique_ips_active, 1U);
    EXPECT_EQ(alice_stats(h.daemon).active_connections, 1U);

    // The token used the wrong way gets a local 404, not the site.
    Response wrong;
    ASSERT_TRUE(front.request("GET", "/api/v1/up", {{"Authorization", "Bearer " + token}}, {}, wrong));
    EXPECT_EQ(wrong.status, 404);
    EXPECT_EQ(h.site.accepted(), 0U);

    // DELETE ends the session and its streams.
    Response gone;
    ASSERT_TRUE(front.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + token}}, {}, gone));
    EXPECT_EQ(gone.status, 204);
    EXPECT_TRUE(wait_for([&] { return alice_stats(h.daemon).active_connections == 0; }, 3000ms));
}

namespace {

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
bool read_ws_frame(int fd, Bytes& carry, std::uint8_t& opcode, Bytes& payload) {
    const auto need = [&](std::size_t n) {
        while (carry.size() < n) {
            pollfd pfd{fd, POLLIN, 0};
            if (::poll(&pfd, 1, 5000) <= 0) return false;
            std::array<std::uint8_t, 65536> chunk{};
            const ssize_t got = ::recv(fd, chunk.data(), chunk.size(), 0);
            if (got <= 0) return false;
            carry.insert(carry.end(), chunk.begin(), chunk.begin() + got);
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
        for (int i = 2; i < 10; ++i) length = (length << 8) | carry[static_cast<std::size_t>(i)];
        header = 10;
    }
    if (!need(header + length)) return false;
    payload.assign(carry.begin() + static_cast<std::ptrdiff_t>(header),
                   carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    return true;
}

} // namespace

// Public checkers read the page the way the reference tproxy-server writes it
// (they run no JS): the bootstrap they find there must open a session, and
// carrierMode must name the carrier that session gets.
TEST(WebGateway, ThePageDeclaresTheReferenceBootstrapAndCarrierMode) {
    for (const std::string carrier : {"websocket", "https"}) {
        Harness h([&](mtdd::WebConfig& web) { web.carrier = carrier; web.carriers = {carrier}; });
        Front front(h.gateway->port());
        Response page;
        ASSERT_TRUE(front.request("GET", std::string("/?bridge=") + kCapDd, {}, {}, page));
        ASSERT_EQ(page.status, 200);
        const std::string html(page.body.begin(), page.body.end());
        std::smatch match;
        ASSERT_TRUE(std::regex_search(
            html, match,
            std::regex("const relayBase=\"([^\"]*)\",bootstrap=\"([A-Za-z0-9_-]{43})\",carrierMode=\"([a-z-]+)\";")))
            << carrier;
        EXPECT_EQ(match[1].str(), std::string("https://") + kHost + "/");
        EXPECT_EQ(match[3].str(), carrier);
        Response created;
        EXPECT_FALSE(h.create(front, match[2].str(), created).empty()) << carrier;
        EXPECT_EQ(created.headers["x-carrier-mode"], carrier);
    }
}

TEST(WebGateway, WebSocketCarrierRelaysAStreamAndEndsWithTheSocket) {
    Harness h;
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    ASSERT_FALSE(bootstrap.empty());
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    EXPECT_EQ(created.headers["x-carrier-mode"], "websocket");

    const int fd = connect_loopback(h.gateway->port());
    ASSERT_GE(fd, 0);
    const std::string upgrade = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Protocol: tproxy-v1." + token + "\r\nX-Forwarded-For: 198.51.100.4\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(upgrade)));
    Bytes carry;
    Response switched;
    ASSERT_TRUE(read_response(fd, switched, carry));
    ASSERT_EQ(switched.status, 101);
    EXPECT_EQ(switched.headers["sec-websocket-accept"], "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    EXPECT_EQ(switched.headers["sec-websocket-protocol"], "tproxy-v1." + token);

    StreamCrypto stream(2);
    const Bytes payload(1000, 0x6b);
    Bytes batch = frame_bytes(FrameType::open, 5);
    append(batch, frame_bytes(FrameType::data, 5, stream.first_bytes(payload)));
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch)));
    Bytes echoed;
    bool done = false;
    for (int i = 0; i < 20 && !done; ++i) {
        std::uint8_t opcode = 0;
        Bytes message;
        ASSERT_TRUE(read_ws_frame(fd, carry, opcode, message));
        ASSERT_EQ(opcode, 0x2);
        for (const auto& frame : frames_of(message)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
        }
    }
    ASSERT_TRUE(done);
    EXPECT_EQ(echoed, payload);
    EXPECT_EQ(alice_stats(h.daemon).active_connections, 1U);

    // Losing the WebSocket ends the session and its streams.
    ::close(fd);
    EXPECT_TRUE(wait_for([&] { return alice_stats(h.daemon).active_connections == 0; }, 3000ms));
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().streams_live == 0; }, 3000ms));
    Response dead;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", "Bearer " + token}, {"X-Up-Seq", "1"}},
                              frame_bytes(FrameType::open, 6), dead));
    EXPECT_EQ(dead.status, 404) << "an ended session's token is authentic but unusable";
    EXPECT_EQ(h.site.accepted(), 0U);
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::ws_closed)], 1U);
    EXPECT_EQ(counters.misses[static_cast<std::size_t>(mtdd::web::Miss::session_gone)], 1U);
    EXPECT_EQ(counters.session_gone[static_cast<std::size_t>(mtdd::web::GoneRequest::up)], 1U);
}

namespace {

// A connection adopted as if ALPN had chosen h2 at the native TLS front.
mtdd::io::UniqueFd h2_socket(mtdd::web::Gateway& gateway) {
    int sockets[2]{};
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sockets) != 0 ||
        ::fcntl(sockets[0], F_SETFL, O_NONBLOCK) != 0) throw std::runtime_error("h2 socketpair");
    gateway.adopt(mtdd::io::UniqueFd(sockets[0]), {"127.0.0.1", 443}, true);
    return mtdd::io::UniqueFd(sockets[1]);
}

mtdd::test::H2Client::Headers h2_headers(std::string method, std::string path) {
    return {{":method", std::move(method)}, {":scheme", "https"},
            {":authority", kHost}, {":path", std::move(path)}};
}

// One unmasked server WebSocket message (no 64-bit lengths) from an h2 stream.
std::optional<Bytes> read_h2_ws_message(mtdd::test::H2Client& client, std::int32_t id, std::uint8_t& opcode) {
    auto& input = client.stream(id).incoming;
    std::size_t offset = 0;
    std::size_t length = 0;
    if (!client.until([&] {
            if (input.size() < 2) return false;
            offset = 2;
            length = input[1] & 0x7f;
            if (length == 126) {
                if (input.size() < 4) return false;
                offset = 4;
                length = (static_cast<std::size_t>(input[2]) << 8) | input[3];
            }
            return input.size() >= offset + length;
        })) return std::nullopt;
    opcode = input[0] & 0x0f;
    using Difference = Bytes::difference_type;
    Bytes message(input.begin() + static_cast<Difference>(offset),
                  input.begin() + static_cast<Difference>(offset + length));
    input.erase(input.begin(), input.begin() + static_cast<Difference>(offset + length));
    return message;
}

}  // namespace

TEST(WebGateway, Http2CarriesTheSiteAndAWebSocketSessionOverOneConnection) {
    Harness h;
    Front front(h.gateway->port());
    mtdd::test::H2Client client(h2_socket(*h.gateway));
    // The bridge page comes over h2; the session is created over HTTP/1.1.
    const auto page = client.request(h2_headers("GET", "/?bridge=" + std::string(kCapDd)), false);
    ASSERT_GT(page, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(page).response_done; }));
    EXPECT_EQ(client.stream(page).status, 200);
    const std::string html(client.stream(page).incoming.begin(), client.stream(page).incoming.end());
    std::smatch match;
    ASSERT_TRUE(std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\""))) << html;
    Response created;
    const auto token = h.create(front, match[1], created);
    ASSERT_FALSE(token.empty());

    // RFC 8441: the bridge's WebSocket is a stream of the same connection.
    ASSERT_TRUE(client.until([&] { return client.connect_enabled(); }));
    auto connect = h2_headers("CONNECT", "/api/v1/ws");
    connect.emplace_back(":protocol", "websocket");
    connect.emplace_back("sec-websocket-version", "13");
    connect.emplace_back("sec-websocket-protocol", "tproxy-v1." + token);
    const auto ws = client.request(std::move(connect), true);
    ASSERT_GT(ws, 0);
    ASSERT_TRUE(client.until([&] { return client.stream(ws).status != 0; }));
    ASSERT_EQ(client.stream(ws).status, 200);
    EXPECT_EQ(client.stream(ws).headers["sec-websocket-protocol"], "tproxy-v1." + token);
    EXPECT_FALSE(client.stream(ws).headers.contains("sec-websocket-accept"));

    StreamCrypto stream(2);
    const Bytes payload(1000, 0x6b);
    Bytes batch = frame_bytes(FrameType::open, 5);
    append(batch, frame_bytes(FrameType::data, 5, stream.first_bytes(payload)));
    ASSERT_TRUE(client.send(ws, ws_client_frame(0x2, batch)));
    Bytes relayed;
    bool done = false;
    for (int i = 0; i < 20 && !done; ++i) {
        std::uint8_t opcode = 0;
        const auto message = read_h2_ws_message(client, ws, opcode);
        ASSERT_TRUE(message);
        ASSERT_EQ(opcode, 0x2);
        for (const auto& frame : frames_of(*message)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, relayed);
        }
    }
    ASSERT_TRUE(done);
    EXPECT_EQ(relayed, payload);
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.h2_connections, 1U);
    EXPECT_EQ(counters.h2_live, 1U);
    EXPECT_EQ(counters.websockets_h2, 1U);
    EXPECT_EQ(counters.websockets_h2_live, 1U);
    EXPECT_EQ(counters.websockets_h1, 0U);
    EXPECT_EQ(counters.bridge_pages, 1U);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().sessions_live == 1; }, 3000ms));
    EXPECT_EQ(h.site.accepted(), 0U);
    // Both gauges fall with the one TCP connection.
    client.close();
    EXPECT_TRUE(wait_for(
        [&] {
            const auto now = h.gateway->counters();
            return now.h2_live == 0 && now.websockets_h2_live == 0;
        },
        3000ms));
}

TEST(WebGateway, DisablingTheUserEndsItsSession) {
    Harness h([](mtdd::WebConfig& web) { web.carrier = "https"; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    mtdd::control::UpdateUserRequest update;
    update.name = "alice";
    update.enabled = false;
    ASSERT_TRUE(h.daemon.services.store->update_user(update).ok());
    // sessions_live is refreshed on the loop's tick, so wait for the end itself.
    EXPECT_TRUE(wait_for(
        [&] {
            return h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::revoked)] == 1;
        },
        3000ms));
    // A disabled user's capability is no longer authentic: the request is
    // an ordinary site request (the echo site returns it).
    const int fd = connect_loopback(h.gateway->port());
    const std::string request = std::string("GET /?bridge=") + kCapDd + " HTTP/1.1\r\nHost: " + kHost + "\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(request)));
    std::array<std::uint8_t, 14> start{};
    EXPECT_TRUE(recv_exact(fd, start.data(), start.size(), 3000));
    EXPECT_EQ(std::string(start.begin(), start.end()), "GET /?bridge=I");
    ::close(fd);
    EXPECT_EQ(h.gateway->counters().bridge_pages, 1U);
}

namespace {

// Carrier protocol v2 over a raw socket.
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

} // namespace

TEST(WebGateway, WebSocketV2SessionOutlivesItsSocketAndResumes) {
    Harness h([](mtdd::WebConfig& web) { web.reconnect_grace = 2s; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());

    Bytes carry;
    int fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(fd, 0);
    V2Message message;
    ASSERT_TRUE(read_v2(fd, carry, message));
    EXPECT_EQ(message.kind, 0x02) << "the uplink position follows the upgrade";
    EXPECT_EQ(message.ack, 0U);

    StreamCrypto stream(2);
    const Bytes first(1000, 0x6b);
    Bytes frames = frame_bytes(FrameType::open, 5);
    append(frames, frame_bytes(FrameType::data, 5, stream.first_bytes(first)));
    const Bytes batch1 = v2_batch(1, 0, frames);
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch1)));
    Bytes echoed;
    std::uint64_t last_seq = 0;
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        if (message.kind != 0x01) continue;
        EXPECT_EQ(message.seq, last_seq + 1);
        EXPECT_EQ(message.ack, 1U);
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, first);

    // The socket dies without acknowledging anything: the session and its
    // stream stay.
    ::close(fd);
    std::this_thread::sleep_for(600ms);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);
    EXPECT_EQ(alice_stats(h.daemon).active_connections, 1U);

    // A new socket that received nothing gets every batch again, in order.
    fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(fd, 0);
    for (std::uint64_t seq = 1; seq <= last_seq; ++seq) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        EXPECT_EQ(message.kind, 0x01);
        EXPECT_EQ(message.seq, seq);
    }
    ASSERT_TRUE(read_v2(fd, carry, message));
    EXPECT_EQ(message.kind, 0x02);
    EXPECT_EQ(message.ack, 1U);
    EXPECT_EQ(h.gateway->counters().ws_resumes, 1U);

    // The bridge resends its unacknowledged batch: applied already, skipped
    // (a second OPEN of stream 5 would end the session).
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch1)));
    const Bytes second(700, 0x3c);
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, v2_batch(2, last_seq, frame_bytes(FrameType::data, 5,
                                                                                    stream.next_bytes(second))))));
    echoed.clear();
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        if (message.kind != 0x01) continue;
        EXPECT_EQ(message.seq, last_seq + 1);
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, second);

    // A v1 socket never joins a v2 session.
    Bytes other;
    int status = 0;
    const std::string v1 = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                           "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                           "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                           "Sec-WebSocket-Protocol: tproxy-v1." + token + "\r\n\r\n";
    const int v1fd = connect_loopback(h.gateway->port());
    ASSERT_TRUE(send_all(v1fd, text_of(v1)));
    Response refused;
    ASSERT_TRUE(read_response(v1fd, refused, other));
    EXPECT_EQ(refused.status, 404);
    ::close(v1fd);
    // An acknowledgment of batches never sent ends the session.
    EXPECT_LT(open_v2(h.gateway->port(), token, last_seq + 5, other, &status), 0);
    EXPECT_EQ(status, 404);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().streams_live == 0; }, 3000ms));
    EXPECT_EQ(h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::protocol_error)],
              1U);
    ::close(fd);
}

// A bridge whose WebSockets keep failing goes on over HTTPS in the same
// session: the server drops the socket it still holds, replays what the
// client has not acknowledged, skips what it already applied, and keeps the
// session alive through long polls longer than the grace.
TEST(WebGateway, WebSocketV2SessionGoesOnOverHttps) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 2s;
        web.long_poll = 3s;
    });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());

    Bytes carry;
    const int fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(fd, 0);
    V2Message message;
    ASSERT_TRUE(read_v2(fd, carry, message));
    StreamCrypto stream(2);
    const Bytes first(1000, 0x6b);
    Bytes frames = frame_bytes(FrameType::open, 5);
    append(frames, frame_bytes(FrameType::data, 5, stream.first_bytes(first)));
    const Bytes batch1 = v2_batch(1, 0, frames);
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch1)));
    std::uint64_t last_seq = 0;
    Bytes echoed;
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        if (message.kind != 0x01) continue;
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, first);

    // The socket froze on the bridge's side (still open here) and nothing
    // was acknowledged: the first poll takes the session over and gets every
    // batch again.
    const std::vector<std::pair<std::string, std::string>> v2{{"Authorization", "Bearer " + token},
                                                              {"X-Carrier", "v2.1"}};
    const auto poll = [&](std::uint64_t ack, Response& down, int timeout_ms = 8000) {
        auto headers = v2;
        headers.emplace_back("X-Down-Ack", std::to_string(ack));
        Front poller(h.gateway->port());
        return poller.request("POST", "/api/v1/down", headers, {}, down, kHost, timeout_ms);
    };
    Response down;
    ASSERT_TRUE(poll(0, down));
    ASSERT_EQ(down.status, 200);
    std::vector<V2Message> messages;
    ASSERT_TRUE(v2_unframed(down.body, messages));
    ASSERT_EQ(messages.size(), last_seq);
    for (std::uint64_t i = 0; i < last_seq; ++i) {
        EXPECT_EQ(messages[i].kind, 0x01);
        EXPECT_EQ(messages[i].seq, i + 1);
    }
    EXPECT_EQ(h.gateway->counters().https_resumes, 1U);
    bool eof = false;
    for (int i = 0; i < 50 && !eof; ++i) {
        pollfd pfd{fd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        std::array<std::uint8_t, 4096> chunk{};
        eof = ::recv(fd, chunk.data(), chunk.size(), 0) <= 0;
    }
    EXPECT_TRUE(eof) << "the old socket is dropped";
    ::close(fd);

    // The bridge resends its unacknowledged batch with the next one: the
    // first is skipped (a second OPEN of stream 5 would end the session).
    const Bytes second(700, 0x3c);
    auto up_headers = v2;
    up_headers.emplace_back("Content-Type", "application/octet-stream");
    Response up;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", up_headers,
                              v2_framed({batch1, v2_batch(2, last_seq, frame_bytes(FrameType::data, 5,
                                                                                  stream.next_bytes(second)))}),
                              up));
    ASSERT_EQ(up.status, 200);
    ASSERT_TRUE(v2_unframed(up.body, messages));
    ASSERT_EQ(messages.size(), 1U);
    EXPECT_EQ(messages[0].kind, 0x02);
    EXPECT_EQ(messages[0].ack, 2U);

    echoed.clear();
    for (bool done = false; !done;) {
        ASSERT_TRUE(poll(last_seq, down));
        ASSERT_EQ(down.status, 200);
        ASSERT_TRUE(v2_unframed(down.body, messages));
        for (const auto& got : messages) {
            if (got.kind != 0x01) continue;
            EXPECT_EQ(got.seq, last_seq + 1);
            EXPECT_EQ(got.ack, 2U);
            last_seq = got.seq;
            for (const auto& frame : frames_of(got.frames)) {
                if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
            }
        }
    }
    EXPECT_EQ(echoed, second);

    // Nothing to send: the poll waits web.long_poll (past the grace) and
    // gets an ACK alone; the session and its stream stay.
    const auto started = std::chrono::steady_clock::now();
    ASSERT_TRUE(poll(last_seq, down));
    EXPECT_GE(std::chrono::steady_clock::now() - started, 2500ms);
    ASSERT_EQ(down.status, 200);
    ASSERT_TRUE(v2_unframed(down.body, messages));
    ASSERT_EQ(messages.size(), 1U);
    EXPECT_EQ(messages[0].kind, 0x02);
    EXPECT_EQ(messages[0].ack, 2U);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);

    // v1 requests never join it.
    Response v1;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", "Bearer " + token}, {"X-Up-Seq", "1"}},
                              Bytes(8, 0), v1));
    EXPECT_EQ(v1.status, 404);

    // An acknowledgment of batches never sent ends the session.
    ASSERT_TRUE(poll(last_seq + 5, down));
    EXPECT_EQ(down.status, 404);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().streams_live == 0; }, 3000ms));
    EXPECT_EQ(h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::protocol_error)],
              1U);
}

// Back from HTTPS: a new v2 WebSocket takes the session over and ends the
// HTTPS run; a late request of that run is refused and leaves the socket
// alone; a new run takes the session again.
TEST(WebGateway, WebSocketV2SessionReturnsFromHttps) {
    Harness h([](mtdd::WebConfig& web) {
        web.reconnect_grace = 2s;
        web.long_poll = 3s;
    });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    StreamCrypto stream(2);
    std::uint64_t last_seq = 0;
    Bytes echoed;
    // Reads the stream's echo of `expected` from a v2 socket.
    const auto echo_over = [&](int fd, Bytes& carry, const Bytes& expected) {
        echoed.clear();
        V2Message message;
        for (bool done = false; !done;) {
            if (!read_v2(fd, carry, message)) return false;
            if (message.kind != 0x01 || message.seq <= last_seq) continue;
            last_seq = message.seq;
            for (const auto& frame : frames_of(message.frames)) {
                if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
            }
        }
        return echoed == expected;
    };

    Bytes carry;
    const int first_fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(first_fd, 0);
    const Bytes first(1000, 0x6b);
    Bytes frames = frame_bytes(FrameType::open, 5);
    append(frames, frame_bytes(FrameType::data, 5, stream.first_bytes(first)));
    ASSERT_TRUE(send_all(first_fd, ws_client_frame(0x2, v2_batch(1, 0, frames))));
    ASSERT_TRUE(echo_over(first_fd, carry, first));

    // HTTPS run 1 takes the session over with a poll that waits.
    const auto v2_head = [&](const std::string& path, std::uint64_t run, std::uint64_t ack, std::size_t body) {
        return std::string("POST /api/v1/") + path + " HTTP/1.1\r\nHost: " + kHost + "\r\nAuthorization: Bearer " +
               token + "\r\nX-Carrier: v2." + std::to_string(run) + "\r\nX-Down-Ack: " + std::to_string(ack) +
               "\r\nX-Forwarded-For: 203.0.113.77\r\nContent-Length: " + std::to_string(body) + "\r\n\r\n";
    };
    const auto up_wire = [&](std::uint64_t run, const Bytes& message) {
        const Bytes body = v2_framed({message});
        Bytes wire = text_of(v2_head("up", run, 0, body.size()));
        append(wire, body);
        return wire;
    };
    Front poller(h.gateway->port());
    ASSERT_TRUE(send_all(poller.fd(), text_of(v2_head("down", 1, last_seq, 0))));
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().https_resumes == 1; }, 3000ms));
    ::close(first_fd);

    // A WebSocket comes back: the run ends, its parked poll with an ACK.
    int back_fd = open_v2(h.gateway->port(), token, last_seq, carry);
    ASSERT_GE(back_fd, 0);
    Response parked;
    ASSERT_TRUE(read_response(poller.fd(), parked, poller.carry()));
    ASSERT_EQ(parked.status, 200);
    std::vector<V2Message> messages;
    ASSERT_TRUE(v2_unframed(parked.body, messages));
    ASSERT_EQ(messages.size(), 1U);
    EXPECT_EQ(messages[0].kind, 0x02);
    EXPECT_EQ(h.gateway->counters().https_returns, 1U);
    EXPECT_EQ(h.gateway->counters().ws_resumes, 0U);
    const Bytes second(700, 0x3c);
    const Bytes batch2 = v2_batch(2, last_seq, frame_bytes(FrameType::data, 5, stream.next_bytes(second)));
    ASSERT_TRUE(send_all(back_fd, ws_client_frame(0x2, batch2)));
    ASSERT_TRUE(echo_over(back_fd, carry, second));

    // A late request of run 1 is refused and the socket stays.
    Response late;
    ASSERT_TRUE(send_all(front.fd(), up_wire(1, batch2)));
    ASSERT_TRUE(read_response(front.fd(), late, front.carry()));
    EXPECT_EQ(late.status, 404);
    EXPECT_FALSE(late.headers.contains("x-session-gone"));
    const Bytes third(300, 0x21);
    ASSERT_TRUE(send_all(back_fd, ws_client_frame(0x2, v2_batch(3, last_seq, frame_bytes(FrameType::data, 5,
                                                                                         stream.next_bytes(third))))));
    ASSERT_TRUE(echo_over(back_fd, carry, third));

    // Run 2 takes the session over again and drops the socket (a refused
    // request with a body closes its connection: a new one).
    const Bytes fourth(500, 0x44);
    Front second_run(h.gateway->port());
    Response up;
    ASSERT_TRUE(send_all(second_run.fd(), up_wire(2, v2_batch(4, last_seq, frame_bytes(FrameType::data, 5,
                                                                                       stream.next_bytes(fourth))))));
    ASSERT_TRUE(read_response(second_run.fd(), up, second_run.carry()));
    ASSERT_EQ(up.status, 200);
    EXPECT_EQ(h.gateway->counters().https_resumes, 2U);
    bool eof = false;
    for (int i = 0; i < 50 && !eof; ++i) {
        pollfd pfd{back_fd, POLLIN, 0};
        if (::poll(&pfd, 1, 100) <= 0) continue;
        std::array<std::uint8_t, 4096> chunk{};
        eof = ::recv(back_fd, chunk.data(), chunk.size(), 0) <= 0;
    }
    EXPECT_TRUE(eof) << "run 2 drops the socket";
    ::close(back_fd);

    // Its echo goes out in a poll response that the bridge never reads (it
    // went back to a WebSocket meanwhile): the socket gets it again.
    Front lost(h.gateway->port());
    Response down;
    ASSERT_TRUE(send_all(lost.fd(), text_of(v2_head("down", 2, last_seq, 0))));
    ASSERT_TRUE(read_response(lost.fd(), down, lost.carry(), 8000));
    ASSERT_EQ(down.status, 200);
    ASSERT_TRUE(v2_unframed(down.body, messages));
    ASSERT_FALSE(messages.empty());
    EXPECT_EQ(messages[0].kind, 0x01);
    back_fd = open_v2(h.gateway->port(), token, last_seq, carry);
    ASSERT_GE(back_fd, 0);
    ASSERT_TRUE(echo_over(back_fd, carry, fourth));
    EXPECT_EQ(h.gateway->counters().https_returns, 2U);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);
    ::close(back_fd);
}

TEST(WebGateway, WebSocketV2RotationReplacesALiveSocket) {
    Harness h;
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int old_fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(old_fd, 0);
    V2Message message;
    ASSERT_TRUE(read_v2(old_fd, carry, message));

    StreamCrypto stream(2);
    const Bytes first(500, 0x11);
    Bytes frames = frame_bytes(FrameType::open, 7);
    append(frames, frame_bytes(FrameType::data, 7, stream.first_bytes(first)));
    ASSERT_TRUE(send_all(old_fd, ws_client_frame(0x2, v2_batch(1, 0, frames))));
    Bytes echoed;
    std::uint64_t last_seq = 0;
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(old_fd, carry, message));
        if (message.kind != 0x01) continue;
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 7) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, first);

    // The replacement opens while the old socket is alive and takes over.
    Bytes next_carry;
    int status = 0;
    const int fd = open_v2(h.gateway->port(), token, last_seq, next_carry, &status, ".r");
    ASSERT_GE(fd, 0) << status;
    ASSERT_TRUE(read_v2(fd, next_carry, message));
    EXPECT_EQ(message.kind, 0x02) << "nothing to replay: everything was received";
    EXPECT_EQ(message.ack, 1U);
    pollfd pfd{old_fd, POLLIN, 0};
    ASSERT_EQ(::poll(&pfd, 1, 3000), 1);
    std::array<std::uint8_t, 64> sink{};
    EXPECT_EQ(::recv(old_fd, sink.data(), sink.size(), 0), 0) << "the server closed the replaced socket";
    ::close(old_fd);

    const Bytes second(300, 0x22);
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, v2_batch(2, last_seq, frame_bytes(FrameType::data, 7,
                                                                                   stream.next_bytes(second))))));
    echoed.clear();
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(fd, next_carry, message));
        if (message.kind != 0x01) continue;
        EXPECT_EQ(message.seq, last_seq + 1);
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 7) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, second);
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.ws_rotations, 1U);
    EXPECT_EQ(counters.ws_resumes, 0U);
    EXPECT_EQ(counters.streams_live, 1U);
    ::close(fd);
}

TEST(WebGateway, WebSocketV2PadsToBucketsAndCoalesces) {
    Harness h([](mtdd::WebConfig& web) {
        web.pad_bucket_max = 4096;
        web.coalesce = 20ms;
    });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(fd, 0);
    V2Message message;
    ASSERT_TRUE(read_v2(fd, carry, message));
    EXPECT_EQ(message.kind, 0x02);
    EXPECT_EQ(message.padding, 128U - 11U) << "even the first ACK is a bucket";

    StreamCrypto stream(2);
    const Bytes payload(600, 0x6b);
    Bytes frames = frame_bytes(FrameType::open, 5);
    append(frames, frame_bytes(FrameType::data, 5, stream.first_bytes(payload)));
    const auto sent = std::chrono::steady_clock::now();
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, v2_batch(1, 0, frames))));
    Bytes echoed;
    bool first = true;
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(fd, carry, message));
        if (message.kind != 0x01) continue;
        if (first) {
            EXPECT_GE(std::chrono::steady_clock::now() - sent, 18ms) << "a small downlink waits web.coalesce";
            first = false;
        }
        if (message.size < 4096) {
            EXPECT_EQ(message.size & (message.size - 1), 0U) << message.size << " is not a bucket";
        }
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 5) done = stream.feed(frame.payload, echoed);
        }
    }
    EXPECT_EQ(echoed, payload);
    ::close(fd);
}

TEST(WebGateway, WebSocketV2RotationWithAStaleAckKeepsTheSession) {
    Harness h;
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int old_fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(old_fd, 0);
    V2Message message;
    ASSERT_TRUE(read_v2(old_fd, carry, message));
    StreamCrypto stream(2);
    Bytes frames = frame_bytes(FrameType::open, 3);
    append(frames, frame_bytes(FrameType::data, 3, stream.first_bytes(Bytes(100, 1))));
    ASSERT_TRUE(send_all(old_fd, ws_client_frame(0x2, v2_batch(1, 0, frames))));
    Bytes echoed;
    std::uint64_t last_seq = 0;
    for (bool done = false; !done;) {
        ASSERT_TRUE(read_v2(old_fd, carry, message));
        if (message.kind != 0x01) continue;
        last_seq = message.seq;
        for (const auto& frame : frames_of(message.frames)) {
            if (frame.type == FrameType::data && frame.stream == 3) done = stream.feed(frame.payload, echoed);
        }
    }
    // The bridge acknowledges on the old socket after it named position 0
    // for the replacement (seen live: the race of a rotation).
    Bytes ack{0x02};
    put64(ack, last_seq);
    ack.push_back(0);
    ack.push_back(0);
    ASSERT_TRUE(send_all(old_fd, ws_client_frame(0x2, ack)));
    std::this_thread::sleep_for(100ms);
    Bytes next_carry;
    int status = 0;
    const int fd = open_v2(h.gateway->port(), token, 0, next_carry, &status, ".r");
    ASSERT_GE(fd, 0) << "status " << status;
    ASSERT_TRUE(read_v2(fd, next_carry, message));
    EXPECT_EQ(message.kind, 0x02) << "nothing to replay: the old socket's ack stands";
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);
    EXPECT_EQ(h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::protocol_error)],
              0U);
    ::close(old_fd);
    ::close(fd);
}

TEST(WebGateway, IdleHttpsTakeoverDoesNotInheritWebSocketError) {
    Harness h([](mtdd::WebConfig& web) { web.reconnect_grace = 1s; });
    Front front(h.gateway->port());
    Response created;
    const auto token = h.create(front, h.bridge(front), created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    mtdd::io::UniqueFd fd(open_v2(h.gateway->port(), token, 0, carry));
    ASSERT_TRUE(fd.valid());
    Response up;
    ASSERT_TRUE(front.request("POST", "/api/v1/up",
                              {{"Authorization", "Bearer " + token}, {"X-Carrier", "v2.1"},
                               {"Content-Type", "application/octet-stream"}},
                              v2_framed({v2_batch(1, 0, frame_bytes(FrameType::open, 5))}), up));
    ASSERT_EQ(up.status, 200);
    ASSERT_EQ(h.gateway->counters().https_resumes, 1U);
    ASSERT_TRUE(wait_for([&] {
        return h.gateway->counters().session_ends[static_cast<std::size_t>(
                   mtdd::web::SessionEnd::https_idle)] == 1;
    }, 5000ms));
    EXPECT_EQ(h.gateway->counters().session_ends[static_cast<std::size_t>(
                  mtdd::web::SessionEnd::ws_error)], 0U);
}

TEST(WebGateway, AbortedWebSocketCountsOneTerminalReset) {
    Harness h([](mtdd::WebConfig& web) { web.reconnect_grace = 1s; });
    Front front(h.gateway->port());
    Response created;
    const auto token = h.create(front, h.bridge(front), created);
    Bytes carry;
    mtdd::io::UniqueFd fd(open_v2(h.gateway->port(), token, 0, carry));
    ASSERT_TRUE(fd.valid());
    const linger abortive{1, 0};
    ASSERT_EQ(::setsockopt(fd.get(), SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive)), 0);
    fd.close();
    ASSERT_TRUE(wait_for([&] {
        return h.gateway->counters().session_ends[static_cast<std::size_t>(
                   mtdd::web::SessionEnd::ws_error)] == 1;
    }, 5000ms));
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.ws_errors[static_cast<std::size_t>(mtdd::web::WsError::reset)], 1U);
}

TEST(WebGateway, WebSocketV2SessionEndsWhenNoSocketReturns) {
    Harness h([](mtdd::WebConfig& web) { web.reconnect_grace = 1s; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    const int fd = open_v2(h.gateway->port(), token, 0, carry);
    ASSERT_GE(fd, 0);
    ::close(fd);
    EXPECT_TRUE(wait_for(
        [&] {
            return h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::ws_closed)] ==
                   1;
        },
        5000ms))
        << "the session ends after the grace, counted as its socket's end";
    // A browser cannot see a refused upgrade: the bridge learns of the end
    // from close code 4404 and stops retrying.
    Bytes other;
    const int gone = open_v2(h.gateway->port(), token, 0, other);
    ASSERT_GE(gone, 0);
    std::uint8_t opcode = 0;
    Bytes payload;
    ASSERT_TRUE(read_ws_frame(gone, other, opcode, payload));
    EXPECT_EQ(opcode, 0x8);
    EXPECT_EQ(payload, (Bytes{0x11, 0x34}));
    ::close(gone);
    EXPECT_EQ(h.gateway->counters().misses[static_cast<std::size_t>(mtdd::web::Miss::session_gone)], 1U);
    EXPECT_EQ(h.gateway->counters().session_gone[static_cast<std::size_t>(
                  mtdd::web::GoneRequest::ws_4404)], 1U);
    Response expired;
    ASSERT_TRUE(front.request("POST", "/api/v1/down", {{"Authorization", "Bearer " + token},
                              {"X-Carrier", "v2.1"}, {"X-Down-Ack", "0"}}, {}, expired));
    EXPECT_EQ(expired.status, 404);
    EXPECT_EQ(expired.headers["x-session-gone"], "1");
    // An older bridge (no "tproxy-gone") gets the plain 404: a 101 would
    // look like a working socket to it and it would retry at once.
    int status = 0;
    EXPECT_LT(open_v2(h.gateway->port(), token, 0, other, &status, "", false), 0);
    EXPECT_EQ(status, 404);
}

namespace {

// A whole server frame (unmasked) from `carry`, if one is there.
bool take_ws_frame(Bytes& carry, std::uint8_t& opcode, Bytes& payload) {
    if (carry.size() < 2) return false;
    std::size_t length = carry[1] & 0x7f;
    std::size_t header = 2;
    if (length == 126) {
        if (carry.size() < 4) return false;
        length = (static_cast<std::size_t>(carry[2]) << 8) | carry[3];
        header = 4;
    } else if (length == 127) {
        if (carry.size() < 10) return false;
        length = 0;
        for (std::size_t i = 2; i < 10; ++i) length = (length << 8) | carry[i];
        header = 10;
    }
    if (carry.size() < header + length) return false;
    opcode = carry[0] & 0x0f;
    payload.assign(carry.begin() + static_cast<std::ptrdiff_t>(header),
                   carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    carry.erase(carry.begin(), carry.begin() + static_cast<std::ptrdiff_t>(header + length));
    return true;
}

// The bridge side of a striped session over raw sockets: keeps sockets
// open, puts downlink batches back in order and acknowledges on the socket
// they came by. A frozen socket is neither read nor acknowledged.
struct StripeClient {
    struct Sock {
        int fd{-1};
        Bytes carry;
        bool frozen{false};
    };
    std::uint16_t port;
    std::string token;
    std::vector<Sock> socks;
    std::uint64_t down_seq{0};
    std::map<std::uint64_t, Bytes> early;
    std::vector<int> close_codes;
    std::function<void(const Bytes&)> on_frames;

    StripeClient(std::uint16_t port_in, std::string token_in) : port(port_in), token(std::move(token_in)) {}
    ~StripeClient() {
        for (auto& s : socks) {
            if (s.fd >= 0) ::close(s.fd);
        }
    }
    StripeClient(const StripeClient&) = delete;
    StripeClient& operator=(const StripeClient&) = delete;

    bool open() {
        Sock s;
        s.fd = open_v2(port, token, down_seq, s.carry, nullptr, ".s");
        if (s.fd < 0) return false;
        socks.push_back(std::move(s));
        return true;
    }
    std::size_t live() const {
        return static_cast<std::size_t>(
            std::count_if(socks.begin(), socks.end(), [](const Sock& s) { return s.fd >= 0 && !s.frozen; }));
    }
    Sock* any_live() {
        for (auto& s : socks) {
            if (s.fd >= 0 && !s.frozen) return &s;
        }
        return nullptr;
    }
    void deliver(std::uint64_t seq, Bytes frames) {
        if (seq <= down_seq) return;
        early[seq] = std::move(frames);
        while (!early.empty() && early.begin()->first == down_seq + 1) {
            down_seq = early.begin()->first;
            if (on_frames) on_frames(early.begin()->second);
            early.erase(early.begin());
        }
    }
    // Keeps `want` sockets, reads what came within 100 ms, acknowledges.
    void round(std::size_t want) {
        while (live() < want && open()) {
        }
        std::vector<pollfd> pfds;
        for (const auto& s : socks) {
            if (s.fd >= 0 && !s.frozen) pfds.push_back({s.fd, POLLIN, 0});
        }
        (void)::poll(pfds.data(), pfds.size(), 100);
        for (auto& s : socks) {
            if (s.fd < 0 || s.frozen) continue;
            bool eof = false;
            for (pollfd p{s.fd, POLLIN, 0}; ::poll(&p, 1, 0) > 0;) {
                std::array<std::uint8_t, 65536> chunk{};
                const ssize_t got = ::recv(s.fd, chunk.data(), chunk.size(), 0);
                if (got <= 0) {
                    eof = true;
                    break;
                }
                s.carry.insert(s.carry.end(), chunk.begin(), chunk.begin() + got);
            }
            std::uint8_t opcode = 0;
            Bytes payload;
            bool batches = false;
            while (take_ws_frame(s.carry, opcode, payload)) {
                if (opcode == 0x8) {
                    close_codes.push_back(payload.size() >= 2 ? (payload[0] << 8) | payload[1] : 0);
                    eof = true;
                    break;
                }
                if (opcode != 0x2 || payload.size() < 19 || payload[0] != 0x01) continue;  // ACK, ping
                const std::size_t pad = (static_cast<std::size_t>(payload[17]) << 8) | payload[18];
                deliver(rd64(payload, 1), Bytes(payload.begin() + 19, payload.end() - static_cast<std::ptrdiff_t>(pad)));
                batches = true;
            }
            if (batches && !eof) {
                Bytes ack{0x02};
                put64(ack, down_seq);
                ack.push_back(0);
                ack.push_back(0);
                (void)send_all(s.fd, ws_client_frame(0x2, ack));
            }
            if (eof) {
                ::close(s.fd);
                s.fd = -1;
            }
        }
    }
};

}  // namespace

TEST(WebGateway, StripedSessionSpreadsReordersAndRoutesAroundAFrozenSocket) {
    Harness h([](mtdd::WebConfig& web) {
        web.stripes = 2;
        web.stripe_kib_min = 8;
        web.stripe_kib_max = 8;
        web.stripe_resend = 300ms;
    });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    StripeClient client(h.gateway->port(), token);
    ASSERT_TRUE(client.open());
    ASSERT_TRUE(client.open());
    {
        // A single-socket v2 WebSocket never joins a striped session.
        Bytes other;
        int status = 0;
        EXPECT_LT(open_v2(h.gateway->port(), token, 0, other, &status), 0);
        EXPECT_EQ(status, 404);
    }

    StreamCrypto stream(2);
    std::vector<Bytes> echoed;
    client.on_frames = [&](const Bytes& frames) {
        for (const auto& frame : frames_of(frames)) {
            if (frame.type != FrameType::data || frame.stream != 5) continue;
            EXPECT_LE(frame.payload.size(), 4096U) << "striped downlink uses small frames";
            Bytes message;
            if (stream.feed(frame.payload, message)) echoed.push_back(message);
        }
    };
    const auto run_until = [&](std::size_t messages) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (echoed.size() < messages && std::chrono::steady_clock::now() < deadline) client.round(2);
        return echoed.size() >= messages;
    };

    // Batch 2 overtakes batch 1 on the other socket: the server waits for
    // the gap, then applies both in order.
    const Bytes first(6000, 0x31);
    const Bytes second(3000, 0x32);
    Bytes opening = frame_bytes(FrameType::open, 5);
    append(opening, frame_bytes(FrameType::data, 5, stream.first_bytes(first)));
    const Bytes following = frame_bytes(FrameType::data, 5, stream.next_bytes(second));
    ASSERT_TRUE(send_all(client.socks[1].fd, ws_client_frame(0x2, v2_batch(2, 0, following))));
    std::this_thread::sleep_for(50ms);
    ASSERT_TRUE(send_all(client.socks[0].fd, ws_client_frame(0x2, v2_batch(1, 0, opening))));
    ASSERT_TRUE(run_until(2)) << "echoes: " << echoed.size();
    EXPECT_EQ(echoed[0], first);
    EXPECT_EQ(echoed[1], second);
    // 8 KiB per socket: sockets are retired, closed with 4001 once drained,
    // and replaced.
    EXPECT_GE(h.gateway->counters().stripe_retired, 1U);
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (std::find(client.close_codes.begin(), client.close_codes.end(), 4001) == client.close_codes.end() &&
           std::chrono::steady_clock::now() < deadline) {
        client.round(2);
    }
    EXPECT_NE(std::find(client.close_codes.begin(), client.close_codes.end(), 4001), client.close_codes.end());
    client.round(2);  // the replacement
    EXPECT_GE(h.gateway->counters().stripe_sockets, 3U);

    // A fresh socket freezes: it is the least loaded, so the server puts a
    // batch on it, gets no ack, leaves it and sends the batch again. (The
    // batch goes up on another fresh socket: one the server is about to
    // close would lose it, and this client does not resend.)
    ASSERT_TRUE(client.open());
    const int sender = client.socks.back().fd;
    ASSERT_TRUE(client.open());
    client.socks.back().frozen = true;
    const Bytes third(12000, 0x33);
    ASSERT_TRUE(send_all(sender, ws_client_frame(0x2, v2_batch(3, client.down_seq,
                                                              frame_bytes(FrameType::data, 5,
                                                                          stream.next_bytes(third))))));
    const bool third_back = run_until(3);
    std::string state = "down_seq " + std::to_string(client.down_seq) + ", early " +
                        std::to_string(client.early.size()) + ", live " + std::to_string(client.live()) +
                        ", sockets " + std::to_string(client.socks.size()) + ", frozen " +
                        std::to_string(h.gateway->counters().stripe_frozen) + ", retired " +
                        std::to_string(h.gateway->counters().stripe_retired) + ", joined " +
                        std::to_string(h.gateway->counters().stripe_sockets) + ", 404 " +
                        std::to_string(h.gateway->counters().local_404);
    ASSERT_TRUE(third_back) << state;
    EXPECT_EQ(echoed[2], third);
    EXPECT_GE(h.gateway->counters().stripe_frozen, 1U);
    EXPECT_EQ(h.gateway->counters().streams_live, 1U);
    EXPECT_EQ(h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::protocol_error)],
              0U);
}

TEST(WebGateway, UserModesWithoutWebEndTheSessionAndTheBridge) {
    Harness h([](mtdd::WebConfig& web) { web.carrier = "https"; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    ASSERT_FALSE(h.create(front, bootstrap, created).empty());
    mtdd::control::UpdateUserRequest update;
    update.name = "alice";
    update.policy.modes = mtdd::kModeEe;
    ASSERT_TRUE(h.daemon.services.store->update_user(update).ok());
    EXPECT_TRUE(wait_for(
        [&] {
            return h.gateway->counters().session_ends[static_cast<std::size_t>(mtdd::web::SessionEnd::revoked)] == 1;
        },
        3000ms));
    // The capability is no longer authentic: an ordinary site request.
    const int fd = connect_loopback(h.gateway->port());
    const std::string request = std::string("GET /?bridge=") + kCapDd + " HTTP/1.1\r\nHost: " + kHost + "\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(request)));
    std::array<std::uint8_t, 14> start{};
    EXPECT_TRUE(recv_exact(fd, start.data(), start.size(), 3000));
    EXPECT_EQ(std::string(start.begin(), start.end()), "GET /?bridge=I");
    ::close(fd);
}

namespace {

std::string run_command(const std::string& command, int& status) {
    std::string output;
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) {
        status = -1;
        return output;
    }
    std::array<char, 4096> chunk{};
    while (std::fgets(chunk.data(), static_cast<int>(chunk.size()), pipe) != nullptr) output += chunk.data();
    status = ::pclose(pipe);
    return output;
}

// Below the range outgoing connections take their ports from: one of those
// could occupy the port before the gateway binds it.
std::uint16_t free_port() {
    std::random_device random;
    for (int attempt = 0; attempt < 100; ++attempt) {
        const auto port = static_cast<std::uint16_t>(16384U + random() % 16384U);
        if (mtdd::io::listen_tcp("127.0.0.1", port).ok()) return port;
    }
    return 0;
}

void run_bridge_under_node(const std::string& carrier, const std::string& boundary = "webview",
                           const std::string& scenario = "") {
    const bool rotate = scenario == "rotate";
    int status = 0;
    (void)run_command("node --version", status);
    if (status != 0) GTEST_SKIP() << "node is not installed";
    const std::uint16_t port = free_port();
    ASSERT_NE(port, 0);
    const std::string host = "127.0.0.1:" + std::to_string(port);
    Harness h([&](mtdd::WebConfig& web) {
        web.listen_port = port;
        web.hosts = {host};
        web.carrier = carrier;
        if (rotate) {
            web.rotate_seconds_min = 1s;
            web.rotate_seconds_max = 1s;
        }
        if (scenario == "shape") {
            web.pad_bucket_max = 1024;
            web.coalesce = 10ms;
        }
        if (scenario == "freeze") {
            web.stall = 3s;
            web.stall_rotate_seconds_min = 1s;
            web.stall_rotate_seconds_max = 1s;
        }
        if (scenario == "stripes" || scenario == "stripes-freeze") {
            web.stripes = 3;
            web.stripe_kib_min = 8;
            web.stripe_kib_max = 12;
            web.stripe_resend = 500ms;
        }
#ifdef MTDD_WEBRTC
        if (scenario == "rtc-unavailable" || scenario.starts_with("rtc-")) {
            web.rtc_listen = {{"127.0.0.1", 0}};
            web.rtc_public_ip = "127.0.0.1";
            web.rtc_delay = 0s;
            web.rtc_fallback = scenario.starts_with("rtc-fallback");
        }
        if (scenario == "rtc-fallback-freeze") web.stall = 3s;
#endif
    });
    Bytes dd{0xdd};
    const auto secret = secret_bytes();
    dd.insert(dd.end(), secret.begin(), secret.end());
    const auto capability = mtdd::web::base64url(mtdd::web::derive_capability(dd, host, ""));
    const auto harness =
        std::filesystem::path(__FILE__).parent_path().parent_path() / "support" / "web_bridge_harness.mjs";
    const std::string output = run_command(
        "node " + harness.string() + " " + std::to_string(port) + " " + capability + " " +
            std::string(kSecretHex) + " 70000 " + boundary + " " + scenario + " 2>&1",
        status);
    EXPECT_EQ(status, 0) << output;
    EXPECT_NE(output.find("OK " + carrier), std::string::npos) << output;
    EXPECT_TRUE(h.dc.header_ok());
    if (scenario == "resume") {
        EXPECT_EQ(h.gateway->counters().ws_resumes, 1U);
    }
    if (scenario.starts_with("https-after-ws") || scenario == "lost-first-upgrade") {
        EXPECT_EQ(h.gateway->counters().ws_resumes, 0U);
        EXPECT_EQ(h.gateway->counters().https_resumes, 1U);
    }
    if (scenario == "rtc-unavailable") {
        // The bridge said its document has no RTCPeerConnection, and never offered.
        // The "port" boundary is Desktop's loopback page: absent.loopback.
        const auto counters = h.gateway->counters();
        EXPECT_EQ(counters.rtc_bridges, (std::array<std::uint64_t, 4>{0, 0, 1, 0}));
        EXPECT_EQ(counters.rtc_bridges_live[2], 0U);  // the session has ended
        EXPECT_EQ(h.gateway->counters().rtc_offers, 0U);
    }
    if (scenario == "freeze") {
        EXPECT_EQ(h.gateway->counters().ws_resumes, 1U);
        EXPECT_GE(h.gateway->counters().ws_rotations, 1U);
    }
    if (rotate) {
        EXPECT_GE(h.gateway->counters().ws_rotations, 1U);
        EXPECT_EQ(h.gateway->counters().ws_resumes, 0U);
    }
    if (scenario == "stripes" || scenario == "stripes-freeze") {
        EXPECT_GE(h.gateway->counters().stripe_sockets, 6U);
        EXPECT_GE(h.gateway->counters().stripe_retired, 1U);
        EXPECT_EQ(h.gateway->counters().ws_rotations, 0U) << "striping replaces rotation";
    }
    // {"t":"close"} from the app deletes the session.
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().sessions_live == 0; }, 3000ms));
    EXPECT_EQ(h.site.accepted(), 0U);
}

} // namespace

TEST(WebGateway, BridgeScriptRunsEndToEndOverWebSocket) { run_bridge_under_node("websocket"); }

#ifdef MTDD_WEBRTC
TEST(WebGateway, WebRtcBridgeKeepsWebSocketWhenTheApiIsAbsent) {
    run_bridge_under_node("websocket", "port", "rtc-unavailable");
}

TEST(WebGateway, PreferredWebRtcIsOfferedAtOnce) { run_bridge_under_node("websocket", "webview", "rtc-preferred"); }

TEST(WebGateway, FallbackWebRtcWaitsWhileTheWebSocketWorks) {
    run_bridge_under_node("websocket", "webview", "rtc-fallback");
}

TEST(WebGateway, FallbackWebRtcIsOfferedAfterAFrozenWebSocket) {
    run_bridge_under_node("websocket", "webview", "rtc-fallback-freeze");
}

TEST(WebGateway, FragmentedWebSocketPayloadDefersRtcAdmission) {
    Harness h([](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.queue_high_water_bytes = 512;
    });
    Front front(h.gateway->port());
    Response created;
    const auto token = h.create(front, h.bridge(front), created);
    ASSERT_FALSE(token.empty());
    Bytes carry;
    mtdd::io::UniqueFd ws(open_v2(h.gateway->port(), token, 0, carry));
    ASSERT_TRUE(ws);
    auto fragment = ws_client_frame(0x2, Bytes(512, 0x11));
    fragment.front() = 0x02;  // FIN clear: WsReader owns the incomplete message.
    ASSERT_TRUE(send_all(ws.get(), fragment));
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().queue_bytes >= 512; }, 3s));
    Response busy;
    ASSERT_TRUE(front.request("POST", "/api/v1/rtc", {{"Authorization", "Bearer " + token},
                              {"Content-Type", "application/sdp"}}, text_of("offer"), busy));
    EXPECT_EQ(busy.status, 429);
    EXPECT_EQ(busy.headers["retry-after"], "1");
    ws.close();
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().queue_bytes == 0; }, 3s));
}

TEST(WebGateway, WebRtcOfferRequiresAV2WebSocketAndRateLimitsRetries) {
    Harness h([](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
    });
    Front front(h.gateway->port());
    Response response;
    const auto token = h.create(front, h.bridge(front), response);
    ASSERT_FALSE(token.empty());
    const std::vector<std::pair<std::string, std::string>> auth{
        {"Authorization", "Bearer " + token}, {"Content-Type", "application/sdp"}};
    EXPECT_TRUE(front.request("POST", "/api/v1/rtc", auth, text_of("invalid SDP"), response));
    EXPECT_EQ(response.status, 404);
    Bytes carry;
    mtdd::io::UniqueFd ws(open_v2(h.gateway->port(), token, 0, carry));
    ASSERT_TRUE(ws);
    Front signaling(h.gateway->port());
    EXPECT_TRUE(signaling.request("POST", "/api/v1/rtc", auth, text_of("invalid SDP"), response));
    EXPECT_EQ(response.status, 404);
    Front retry(h.gateway->port());
    EXPECT_TRUE(retry.request("POST", "/api/v1/rtc", auth, text_of("invalid SDP"), response));
    EXPECT_EQ(response.status, 429);
    // A failed attempt waits web.rtc_retry; the bridge is told how long.
    ASSERT_TRUE(response.headers.contains("retry-after"));
    EXPECT_GE(std::stoi(response.headers["retry-after"]), 299);
    EXPECT_LE(std::stoi(response.headers["retry-after"]), 300);
}

namespace {

// Runs web_rtc_peer.py in `mode` against a session of `h`.
std::string run_rtc_peer(Harness& h, const char* python, const std::string& mode, int& status) {
    Front front(h.gateway->port());
    Response created;
    const auto token = h.create(front, h.bridge(front), created);
    EXPECT_FALSE(token.empty());
    const auto script = std::filesystem::path(__FILE__).parent_path().parent_path() / "support" /
                        "web_rtc_peer.py";
    return run_command(std::string("\"") + python + "\" \"" + script.string() + "\" " +
                           std::to_string(h.gateway->port()) + " " + token + " " + mode + " 2>&1",
                       status);
}

std::uint64_t sum(const auto& values) {
    std::uint64_t total = 0;
    for (const auto value : values) total += value;
    return total;
}

}  // namespace

TEST(WebGateway, WebRtcCarrierPromotesResumesAndReturnsToAChannel) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !*python) GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON to a Python with aiortc and aiohttp";
    Harness h([](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}, {"127.0.0.1", 0}};  // two host candidates
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_standby = 0s;
        web.rtc_return = 5s;
    }, 2);
    int status = 0;
    const auto output = run_rtc_peer(h, python, "return", status);
    EXPECT_EQ(status, 0) << output;
    EXPECT_NE(output.find("OK return"), std::string::npos) << output;
    EXPECT_TRUE(h.dc.header_ok());
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.ws_resumes, 1U);
    EXPECT_EQ(counters.rtc_bridges[1], 1U);  // available.app
    EXPECT_EQ(counters.rtc_bridges_live[1], 1U);
    EXPECT_EQ(counters.rtc_channels_live[1], counters.sessions_webrtc);
    EXPECT_EQ(counters.rtc_offers, 2U);
    EXPECT_EQ(counters.rtc_established, 2U);
    EXPECT_EQ(counters.rtc_returns, 1U);
    // The first channel ended (the peer closed it) and the session went on
    // over the WebSocket: one fallback, with its reason.
    EXPECT_EQ(counters.rtc_fallbacks, 1U);
    EXPECT_EQ(sum(counters.rtc_ends), 1U);
    EXPECT_EQ(sum(counters.rtc_setup_failures), 0U);
    EXPECT_EQ(counters.rtc_paths[0] + counters.rtc_paths[1], 2U);
    EXPECT_NE(counters.rtc_ports[0], counters.rtc_ports[1]);
    // The first channel's shape is filed under its own reason.
    std::uint64_t shaped = 0, down = 0;
    for (const auto& shape : counters.rtc_channel_ends) {
        shaped += sum(shape.lifetime_ms.counts);
        EXPECT_EQ(sum(shape.lifetime_ms.counts), sum(shape.silence_ms.counts));
        down += shape.down_bytes.sum;
    }
    EXPECT_GE(shaped, 1U);
    EXPECT_GE(down, 40000U);
}

// A session on HTTPS (its WebSocket gone) offers a channel: the channel takes
// over and ends the HTTPS run; once it goes, a new run carries on and says
// why the bridge left it.
TEST(WebGateway, WebRtcChannelFromAnHttpsRunAndBack) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !*python) GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON to a Python with aiortc and aiohttp";
    Harness h([](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_standby = 0s;
    }, 2);
    int status = 0;
    const auto output = run_rtc_peer(h, python, "https", status);
    EXPECT_EQ(status, 0) << output;
    EXPECT_NE(output.find("OK https"), std::string::npos) << output;
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.https_resumes, 1U);
    EXPECT_EQ(counters.https_returns, 0U);
    EXPECT_EQ(counters.rtc_offers, 1U);
    EXPECT_EQ(counters.rtc_established, 1U);
    EXPECT_EQ(counters.rtc_fallbacks, 1U);
    std::uint64_t told = 0;
    for (const auto& row : counters.rtc_bridge_ends) told += sum(row);
    EXPECT_EQ(told, 1U) << "X-Rtc-End is counted once";
    EXPECT_EQ(counters.streams_live, 1U);
}

// Manual: MTDD_WEBRTC_BENCH=<rtc_buffer_kib> prints the rate over a 120 ms RTT.
TEST(WebGateway, BenchmarkWebRtcRateOverARoundTripOf120Ms) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    const char* buffer = std::getenv("MTDD_WEBRTC_BENCH");
    if (!python || !*python || !buffer || !*buffer) GTEST_SKIP() << "set MTDD_WEBRTC_BENCH and MTDD_WEBRTC_TEST_PYTHON";
    const auto kib = static_cast<std::size_t>(std::stoul(buffer));
    Harness h([kib](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_standby = 0s;
        web.rtc_buffer_kib = kib;
    }, 2);
    int status = 0;
    const auto output = run_rtc_peer(h, python, "speed", status);
    EXPECT_EQ(status, 0) << output;
    std::printf("rtc_buffer_kib=%zu: %s\n", kib, output.c_str());
}

TEST(WebGateway, WebRtcChannelFollowsTheBrowserToANewNatPort) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !*python) GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON to a Python with aiortc and aiohttp";
    Harness h([](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_standby = 0s;
    }, 2);
    int status = 0;
    const auto output = run_rtc_peer(h, python, "rebind", status);
    EXPECT_EQ(status, 0) << output;
    EXPECT_NE(output.find("OK rebind"), std::string::npos) << output;
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.rtc_established, 1U);
    EXPECT_EQ(counters.rtc_path_moves, 1U);
    EXPECT_EQ(counters.rtc_fallbacks, 0U);
    EXPECT_EQ(counters.ws_resumes, 0U);
}

// Runs the real bridge in Chromium (tests/support/web_rtc_browser.py <mode>)
// and returns the gateway's counters; WebRTC is a fallback when asked.
static mtdd::web::GatewayCounters run_bridge_in_desktop_iframe(const char* python, const char* mode,
                                                              bool rtc_fallback) {
    const auto tls_port = free_port();
    EXPECT_NE(tls_port, 0);
    const auto host = "127.0.0.1:" + std::to_string(tls_port);
    Harness h([&](mtdd::WebConfig& web) {
        web.hosts = {host};
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_delay = 0s;
        web.rtc_standby = 0s;
        web.rtc_fallback = rtc_fallback;
    }, 2);
    Bytes dd{0xdd};
    append(dd, secret_bytes());
    const auto capability = mtdd::web::base64url(mtdd::web::derive_capability(dd, host, ""));
    const auto script = std::filesystem::path(__FILE__).parent_path().parent_path() / "support" /
                        "web_rtc_browser.py";
    int status = 0;
    const auto output = run_command(std::string("\"") + python + "\" \"" + script.string() + "\" " +
                                    std::to_string(h.gateway->port()) + " " + std::to_string(tls_port) + " " +
                                    capability + " " + mode + " 2>&1", status);
    EXPECT_EQ(status, 0) << output;
    EXPECT_TRUE(h.dc.header_ok());
    return h.gateway->counters();
}

TEST(WebGateway, WebRtcBridgeRunsInDesktopIframe) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !std::getenv("MTDD_WEBRTC_TEST_CHROMIUM"))
        GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON and MTDD_WEBRTC_TEST_CHROMIUM for Chromium smoke";
    const auto counters = run_bridge_in_desktop_iframe(python, "iframe", false);
    EXPECT_EQ(counters.rtc_established, 1U);
    EXPECT_EQ(counters.ws_resumes, 1U);
    EXPECT_EQ(counters.rtc_bridges[3], 1U);  // available.loopback
    // The real bridge said why it left the channel (the test closes it).
    std::uint64_t told = 0;
    for (const auto& by_server : counters.rtc_bridge_ends) told += sum(by_server);
    EXPECT_EQ(told, 1U);
    EXPECT_EQ(sum(counters.rtc_bridge_ends[7]), 0U) << "a reason the server does not know";
}

// WebSockets stop working after the first one: the real bridge goes on over
// HTTPS, sets up a channel from there (TCP trouble), and when the channel
// ends starts a new HTTPS run that says why.
TEST(WebGateway, WebRtcBridgeGoesFromHttpsToAChannelInDesktopIframe) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !std::getenv("MTDD_WEBRTC_TEST_CHROMIUM"))
        GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON and MTDD_WEBRTC_TEST_CHROMIUM for Chromium smoke";
    const auto counters = run_bridge_in_desktop_iframe(python, "https", true);
    EXPECT_EQ(counters.https_resumes, 1U);
    EXPECT_EQ(counters.https_returns, 0U);
    EXPECT_EQ(counters.ws_resumes, 0U);
    EXPECT_EQ(counters.rtc_offers, 1U);
    EXPECT_EQ(counters.rtc_established, 1U);
    EXPECT_EQ(counters.rtc_fallbacks, 1U);
    std::uint64_t told = 0;
    for (const auto& by_server : counters.rtc_bridge_ends) told += sum(by_server);
    EXPECT_EQ(told, 1U) << "X-Rtc-End is counted once";
    EXPECT_EQ(sum(counters.rtc_bridge_ends[7]), 0U) << "a reason the server does not know";
}

namespace {

struct IdleRtcRun {
    bool ready{false};
    std::string output;
    double cpu_seconds{0};          // whole process, over the window
    std::uint64_t visits{0};        // channel visits by the tick, over the window
    mtdd::web::GatewayCounters at_end;  // before the channels close
};

// Opens `channels` WebRTC carriers (tools/bench_rtc_idle.py), lets them
// settle, then measures `window` of silence.
IdleRtcRun run_idle_rtc(const char* python, std::size_t channels, std::chrono::seconds window,
                        const std::function<void(mtdd::WebConfig&)>& tweak = {}) {
    Harness h([&](mtdd::WebConfig& web) {
        web.rtc_listen = {{"127.0.0.1", 0}};
        web.rtc_public_ip = "127.0.0.1";
        web.rtc_standby = 0s;
        web.long_poll = 25s;
        web.max_rtc_associations = channels + 16;
        web.max_rtc_associations_per_user = channels + 16;
        if (tweak) tweak(web);
    }, 2);
    IdleRtcRun run;
    std::string tokens;
    for (std::size_t i = 0; i < channels; ++i) {
        Front front(h.gateway->port());
        Response created;
        const auto token = h.create(front, h.bridge(front), created);
        if (token.empty()) return run;
        tokens += token + "\n";
    }
    const auto file = h.daemon.services.dir.path() / "tokens.txt";
    std::ofstream(file) << tokens;
    const auto script = std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() / "tools" /
                        "bench_rtc_idle.py";
    constexpr auto kSettle = 2s;
    const std::string command = std::string("\"") + python + "\" \"" + script.string() + "\" " +
                                std::to_string(h.gateway->port()) + " " + file.string() + " " +
                                std::to_string((kSettle + window).count() + 4) + " 2>&1";
    FILE* pipe = ::popen(command.c_str(), "r");
    if (pipe == nullptr) return run;
    std::array<char, 512> line{};
    while (std::fgets(line.data(), static_cast<int>(line.size()), pipe)) {
        run.output += line.data();
        if (std::string_view(line.data()).starts_with("READY")) {
            run.ready = true;
            break;
        }
    }
    const auto cpu = [] {
        rusage usage{};
        ::getrusage(RUSAGE_SELF, &usage);
        return static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
               static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
    };
    if (run.ready) {
        std::this_thread::sleep_for(kSettle);
        const double start = cpu();
        const auto visits = h.gateway->counters().rtc_visits;
        std::this_thread::sleep_for(window);
        run.cpu_seconds = cpu() - start;
        run.at_end = h.gateway->counters();
        run.visits = run.at_end.rtc_visits - visits;
    }
    while (std::fgets(line.data(), static_cast<int>(line.size()), pipe)) run.output += line.data();
    ::pclose(pipe);
    return run;
}

}  // namespace

// A silent channel is not visited at every 20 ms tick, yet its keepalive
// ACKs (web.long_poll) and SCTP heartbeats keep it alive.
TEST(WebGateway, WebRtcIdleChannelsAreNotVisitedEveryTick) {
    const char* python = std::getenv("MTDD_WEBRTC_TEST_PYTHON");
    if (!python || !*python) GTEST_SKIP() << "set MTDD_WEBRTC_TEST_PYTHON to a Python with aiortc and aiohttp";
    const auto run = run_idle_rtc(python, 4, 5s, [](mtdd::WebConfig& web) { web.long_poll = 2s; });
    ASSERT_TRUE(run.ready) << run.output;
    EXPECT_EQ(run.at_end.sessions_webrtc, 4U);
    EXPECT_EQ(sum(run.at_end.rtc_ends), 0U);
    EXPECT_EQ(sum(run.at_end.rtc_setup_failures), 0U);
    // Every tick would be 4 channels * 50/s * 5 s = 1000 visits.
    EXPECT_LT(run.visits, 200U) << "idle channels visited " << run.visits << " times in 5 s";
}

// Manual benchmark: the gateway's CPU while many WebRTC channels stay silent
// (tools/bench_rtc_idle.py). MTDD_WEBRTC_BENCH_CHANNELS sets the count.
TEST(WebGateway, BenchRtcIdleChannels) {
    const char* python = std::getenv("MTDD_WEBRTC_BENCH_PYTHON");
    if (!python || !*python) GTEST_SKIP() << "set MTDD_WEBRTC_BENCH_PYTHON to a Python with aiortc and aiohttp";
    const char* count_env = std::getenv("MTDD_WEBRTC_BENCH_CHANNELS");
    const std::size_t channels = count_env ? std::strtoull(count_env, nullptr, 10) : 200;
    constexpr auto kWindow = 18s;
    const auto run = run_idle_rtc(python, channels, kWindow);
    ASSERT_TRUE(run.ready) << run.output;
    std::printf("rtc idle: %zu channels (%llu live), process CPU %.3f s over %lld s = %.2f ms/s, %.0f visits/s\n",
                channels, static_cast<unsigned long long>(run.at_end.sessions_webrtc), run.cpu_seconds,
                static_cast<long long>(kWindow.count()), run.cpu_seconds * 1000.0 / static_cast<double>(kWindow.count()),
                static_cast<double>(run.visits) / static_cast<double>(kWindow.count()));
    EXPECT_EQ(run.at_end.sessions_webrtc, channels);
    EXPECT_EQ(sum(run.at_end.rtc_ends), 0U);
}
#endif

TEST(WebGateway, BridgeScriptRunsEndToEndOverHttps) { run_bridge_under_node("https"); }

TEST(WebGateway, BridgeScriptPadsAndCoalesces) { run_bridge_under_node("websocket", "webview", "shape"); }

TEST(WebGateway, BridgeScriptGoesOnOverHttpsWhenWebSocketsFail) {
    run_bridge_under_node("websocket", "webview", "https-after-ws");
}

TEST(WebGateway, BridgeScriptRecoversWhenTheFirstUpgradeResponseIsLost) {
    run_bridge_under_node("websocket", "webview", "lost-first-upgrade");
}

TEST(WebGateway, BridgeScriptGoesOnOverHttpsWhenFailedSocketsReportOnlyAnError) {
    run_bridge_under_node("websocket", "webview", "https-after-ws-noclose");
}

TEST(WebGateway, BridgeScriptRotatesItsWebSocket) { run_bridge_under_node("websocket", "webview", "rotate"); }

TEST(WebGateway, BridgeScriptResumesALostWebSocket) {
    run_bridge_under_node("websocket", "webview", "resume");
}

TEST(WebGateway, BridgeScriptLeavesAFrozenWebSocketAndRotatesAfterwards) {
    run_bridge_under_node("websocket", "webview", "freeze");
}

TEST(WebGateway, BridgeScriptStripesOverShortLivedSockets) { run_bridge_under_node("websocket", "webview", "stripes"); }

TEST(WebGateway, BridgeScriptStripesAroundFrozenSockets) {
    run_bridge_under_node("websocket", "webview", "stripes-freeze");
}

TEST(WebGateway, BridgeScriptStripesThroughTheLoopbackParent) {
    run_bridge_under_node("websocket", "port", "stripes");
}

TEST(WebGateway, StallNeedsBackoffWithoutAcksForTheWholePeriod) {
    using mtdd::web::TcpProgress;
    const auto t0 = std::chrono::steady_clock::now();
    std::chrono::steady_clock::time_point since{};
    // Retransmitting data or probing a zero window: both back off.
    const TcpProgress frozen{2, 5000};
    // The first frozen sample starts the clock; the stall counts from there.
    EXPECT_FALSE(mtdd::web::stall_step(frozen, t0, since, 10s));
    EXPECT_EQ(since, t0);
    EXPECT_FALSE(mtdd::web::stall_step(frozen, t0 + 9s, since, 10s));
    EXPECT_TRUE(mtdd::web::stall_step(frozen, t0 + 10s, since, 10s));
    // Any sign of life clears it: no backoff, or an ACK within the last
    // second (a live peer answers window probes too).
    for (const TcpProgress alive : {TcpProgress{0, 5000}, TcpProgress{2, 400}}) {
        std::chrono::steady_clock::time_point started = t0;
        EXPECT_FALSE(mtdd::web::stall_step(alive, t0 + 20s, started, 10s));
        EXPECT_EQ(started, std::chrono::steady_clock::time_point{});
    }
}

TEST(WebGateway, StallCheckSettlesOnlyWithNothingInFlightOrQueued) {
    using mtdd::web::TcpProgress;
    const std::chrono::steady_clock::time_point none{};
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_TRUE(mtdd::web::stall_settled(TcpProgress{0, 5000, 0, 0, true}, none));
    // Data unacknowledged or not yet sent, a backoff, a running stall clock,
    // or a kernel that cannot say what is queued: keep checking.
    EXPECT_FALSE(mtdd::web::stall_settled(TcpProgress{0, 5000, 1, 0, true}, none));
    EXPECT_FALSE(mtdd::web::stall_settled(TcpProgress{0, 5000, 0, 10, true}, none));
    EXPECT_FALSE(mtdd::web::stall_settled(TcpProgress{1, 5000, 0, 0, true}, none));
    EXPECT_FALSE(mtdd::web::stall_settled(TcpProgress{0, 5000, 0, 0, true}, t0));
    EXPECT_FALSE(mtdd::web::stall_settled(TcpProgress{0, 5000, 0, 0, false}, none));
}

// An idle carrier socket whose bytes were all acknowledged is read once by
// the 1 Hz stall check, then skipped until the gateway writes to it again.
TEST(WebGateway, StallCheckSkipsSettledSocketsUntilTheNextWrite) {
    Harness h([](mtdd::WebConfig& web) { web.stall = 30s; });
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    ASSERT_FALSE(bootstrap.empty());
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    const int fd = connect_loopback(h.gateway->port());
    ASSERT_GE(fd, 0);
    const std::string upgrade = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Protocol: tproxy-v1." + token + "\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(upgrade)));
    Bytes carry;
    Response switched;
    ASSERT_TRUE(read_response(fd, switched, carry));
    ASSERT_EQ(switched.status, 101);
    // Two sockets (the front's and the WebSocket), idle: a first read each,
    // then none. Without the skip it is two per second.
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().stall_probes >= 2; }, 3000ms));
    std::this_thread::sleep_for(500ms);
    const auto settled = h.gateway->counters().stall_probes;
    std::this_thread::sleep_for(3200ms);
    EXPECT_EQ(h.gateway->counters().stall_probes, settled);

    // A write unsettles the socket: the next check reads it again.
    StreamCrypto stream(2);
    const Bytes payload(100, 0x6b);
    Bytes batch = frame_bytes(FrameType::open, 5);
    append(batch, frame_bytes(FrameType::data, 5, stream.first_bytes(payload)));
    ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch)));
    std::uint8_t opcode = 0;
    Bytes message;
    ASSERT_TRUE(read_ws_frame(fd, carry, opcode, message));
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().stall_probes > settled; }, 2500ms));
    EXPECT_EQ(h.gateway->counters().stalled, 0U);
    ::close(fd);
}

TEST(WebGateway, BridgeScriptServesTheLoopbackParentBoundary) {
    run_bridge_under_node("websocket", "port");
}

TEST(WebGateway, QueuePressureRejectsNewSessionsUntilTheBacklogDrains) {
    Harness h([](mtdd::WebConfig& web) {
        web.carrier = "https";
        web.queue_high_water_bytes = 128;
    }, 2);
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    Response created;
    const auto token = h.create(front, bootstrap, created);
    ASSERT_FALSE(token.empty());
    StreamCrypto stream(1);
    Bytes up = frame_bytes(FrameType::open, 1);
    append(up, frame_bytes(FrameType::data, 1, stream.first_bytes(Bytes(512, 0x5a))));
    Response ack;
    ASSERT_TRUE(front.request("POST", "/api/v1/up", {{"Authorization", "Bearer " + token},
                              {"X-Up-Seq", "1"}}, up, ack));
    ASSERT_EQ(ack.status, 204);
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().queue_bytes >= 128; }, 3s));
    Response retry;
    EXPECT_EQ(h.create(front, bootstrap, retry), token);
    Front other(h.gateway->port());
    const auto next = h.bridge(other);
    Response refused;
    EXPECT_TRUE(h.create(other, next, refused).empty());
    EXPECT_EQ(refused.status, 503);
    EXPECT_EQ(refused.headers["retry-after"], "1");
    Response gone;
    ASSERT_TRUE(front.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + token}}, {}, gone));
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().queue_bytes == 0; }, 3s));
    Response accepted;
    EXPECT_FALSE(h.create(other, next, accepted).empty());
}

TEST(WebGateway, WebQueuesCountAgainstTheReactorBufferBudget) {
    // Declared before the daemon: its reactor calls the driver until it stops.
    std::atomic<std::uint64_t> queued{0};
    const int loop_fd = ::epoll_create1(EPOLL_CLOEXEC);
    ASSERT_GE(loop_fd, 0);
    {
        Daemon daemon(1, false);
        ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        mtdd::WebLoopDriver driver;
        driver.fd = [loop_fd](std::size_t) { return loop_fd; };
        driver.ready = [](std::size_t) {};
        driver.tick = [](std::size_t) {};
        driver.flush = [](std::size_t) {};
        driver.stop = [](std::size_t) {};
        driver.queued = [&queued](std::size_t) { return queued.load(); };
        daemon.set_web_driver(std::move(driver));
        const auto snapshot = [&] { return daemon.services.stats.snapshot(); };
        std::uint8_t variant = 0;
        const auto fake_tls_works = [&] {
            TestClient client(daemon.port(), secret_bytes());
            return client.valid() && client.send_hello(0, ++variant);
        };
        ASSERT_TRUE(wait_for([&] { return snapshot().buffer_budget_used > 0; }, 3s));
        const auto base = snapshot().buffer_budget_used;
        queued = 3U << 20;
        EXPECT_TRUE(wait_for([&] { return snapshot().buffer_budget_used >= base + (3U << 20); }, 3s));
        EXPECT_TRUE(fake_tls_works());
        // A WEB backlog the size of the budget leaves no room for anyone.
        queued = daemon.services.config.global_buffer_bytes;
        EXPECT_TRUE(wait_for([&] { return snapshot().budget_refusals["accept"] >= 1; }, 3s));
        EXPECT_FALSE(fake_tls_works());
        // As it drains, FakeTLS clients are admitted again.
        queued = 0;
        EXPECT_TRUE(wait_for(fake_tls_works, 5s));
    }
    ::close(loop_fd);
}

TEST(WebGateway, FullBufferBudgetRefusesNewSessions) {
    // A reactor without budget left gives a new WEB session no stream: it is
    // refused up front like one over web.max_sessions.
    Harness h({}, 1, 64U * 1024U);
    Front front(h.gateway->port());
    const auto bootstrap = h.bridge(front);
    ASSERT_FALSE(bootstrap.empty());
    Response refused;
    EXPECT_TRUE(h.create(front, bootstrap, refused).empty());
    EXPECT_EQ(refused.status, 503);
    EXPECT_EQ(refused.headers["retry-after"], "1");
    EXPECT_GE(h.daemon.services.stats.snapshot().budget_refusals["web_session"], 1U);
}

TEST(WebGateway, SessionLimitsApplyOnlyWhenConfigured) {
    Harness h([](mtdd::WebConfig& web) {
        web.carrier = "https";
        web.max_sessions_per_user = 2;
    });
    Front front(h.gateway->port());
    std::vector<std::string> tokens;
    for (int i = 0; i < 2; ++i) {
        Response created;
        tokens.push_back(h.create(front, h.bridge(front), created));
        ASSERT_FALSE(tokens.back().empty());
    }
    Response refused;
    EXPECT_TRUE(h.create(front, h.bridge(front), refused).empty());
    EXPECT_EQ(refused.status, 503);
    EXPECT_EQ(refused.headers["retry-after"], "1");
    // Ending one session frees its slot.
    Response gone;
    ASSERT_TRUE(front.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + tokens[0]}}, {}, gone));
    Response again;
    EXPECT_FALSE(h.create(front, h.bridge(front), again).empty());
}

TEST(WebGateway, ManySessionsOfOneUserByDefault) {
    Harness h([](mtdd::WebConfig& web) { web.carrier = "https"; });
    Front front(h.gateway->port());
    for (int i = 0; i < 40; ++i) {
        Response created;
        ASSERT_FALSE(h.create(front, h.bridge(front), created).empty()) << "session " << i;
    }
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().sessions_live == 40; }, 2000ms));
}

// Several event loops: every request on a fresh connection lands on some loop
// (SO_REUSEPORT); a token of another loop moves the connection to its owner.
TEST(WebGateway, SessionsWorkAcrossEventLoops) {
    Harness h([](mtdd::WebConfig& web) { web.carrier = "https"; }, 4);
    std::string bootstrap;
    {
        Front front(h.gateway->port());
        bootstrap = h.bridge(front);
    }
    ASSERT_FALSE(bootstrap.empty());
    std::string token;
    {
        Front front(h.gateway->port());
        Response created;
        token = h.create(front, bootstrap, created);
    }
    ASSERT_FALSE(token.empty());
    StreamCrypto stream(7);
    const Bytes payload(3000, 0x3c);
    Bytes up = frame_bytes(FrameType::open, 1);
    append(up, frame_bytes(FrameType::data, 1, stream.first_bytes(payload)));
    {
        Front front(h.gateway->port());
        Response ack;
        ASSERT_TRUE(front.request("POST", "/api/v1/up",
                                  {{"Authorization", "Bearer " + token}, {"X-Up-Seq", "1"}}, up, ack));
        ASSERT_EQ(ack.status, 204);
    }
    std::uint64_t cursor = 0;
    Bytes echoed;
    bool done = false;
    for (int i = 0; i < 20 && !done; ++i) {
        Front front(h.gateway->port());  // a new connection, maybe another loop, every time
        Response down;
        ASSERT_TRUE(front.request("POST", "/api/v1/down",
                                  {{"Authorization", "Bearer " + token},
                                   {"X-Down-Cursor", std::to_string(cursor)}},
                                  {}, down, kHost, 8000));
        ASSERT_TRUE(down.status == 200 || down.status == 204) << down.status;
        cursor = std::stoull(down.headers["x-down-cursor"]);
        for (const auto& frame : frames_of(down.body)) {
            if (frame.type == FrameType::data && frame.stream == 1) done = stream.feed(frame.payload, echoed);
        }
    }
    ASSERT_TRUE(done);
    EXPECT_EQ(echoed, payload);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().sessions_live == 1; }, 2000ms));
    EXPECT_EQ(h.site.accepted(), 0U) << "no authenticated request may reach the site";
    // Many sessions spread over the loops, all usable.
    for (int i = 0; i < 12; ++i) {
        Front front(h.gateway->port());
        Response created;
        EXPECT_FALSE(h.create(front, h.bridge(front), created).empty()) << i;
    }
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().sessions_live == 13; }, 2000ms));
    EXPECT_GT(h.gateway->counters().handoffs, 0U) << "no request crossed loops: the test proved nothing";
}


namespace {

// Echoes `total` bytes over one WebSocket stream through the fake Direct DC,
// keeping the client's credit and WINDOW grants honest. `fd_out` is the
// WebSocket, left open.
void ws_echo(Harness& h, std::size_t total, int& fd_out) {
    constexpr std::size_t kChunk = 64 * 1024;
    const std::size_t kTotal = total;
    Front front(h.gateway->port());
    Response created;
    const auto token = h.create(front, h.bridge(front), created);
    ASSERT_FALSE(token.empty());
    const int fd = connect_loopback(h.gateway->port());
    fd_out = fd;
    const int nodelay = 1;  // as browsers do for WebSockets
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    const std::string upgrade = std::string("GET /api/v1/ws HTTP/1.1\r\nHost: ") + kHost +
                                "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                                "Sec-WebSocket-Protocol: tproxy-v1." + token + "\r\n\r\n";
    ASSERT_TRUE(send_all(fd, text_of(upgrade)));
    Bytes carry;
    Response switched;
    ASSERT_TRUE(read_response(fd, switched, carry));
    ASSERT_EQ(switched.status, 101);

    StreamCrypto stream(9);
    const Bytes payload(kChunk, 0x5a);
    std::uint64_t credit = mtdd::web::kInitialCredit;
    std::size_t sent = 0, received = 0, window_due = 0;
    bool first = true;
    while (received < kTotal) {
        while (sent < kTotal && credit >= kChunk + 4 + (first ? 64 : 0)) {
            Bytes batch;
            if (first) append(batch, frame_bytes(FrameType::open, 1));
            const Bytes data = first ? stream.first_bytes(payload) : stream.next_bytes(payload);
            append(batch, frame_bytes(FrameType::data, 1, data));
            ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, batch)));
            credit -= data.size();
            sent += kChunk;
            first = false;
        }
        std::uint8_t opcode = 0;
        Bytes message;
        ASSERT_TRUE(read_ws_frame(fd, carry, opcode, message));
        for (const auto& frame : frames_of(message)) {
            if (frame.type == FrameType::window) {
                credit += (static_cast<std::uint32_t>(frame.payload[0]) << 24) |
                          (static_cast<std::uint32_t>(frame.payload[1]) << 16) |
                          (static_cast<std::uint32_t>(frame.payload[2]) << 8) | frame.payload[3];
            } else if (frame.type == FrameType::data) {
                received += frame.payload.size();
                window_due += frame.payload.size();
            }
        }
        if (window_due >= 512 * 1024) {
            Bytes grant;
            mtdd::web::append_window(grant, 1, static_cast<std::uint32_t>(window_due));
            ASSERT_TRUE(send_all(fd, ws_client_frame(0x2, grant)));
            window_due = 0;
        }
    }
    EXPECT_GE(received, kTotal);  // the echo carries the framing too
}

}  // namespace

// Large transfers both ways with the stream paused and resumed many times
// (upstream backpressure, client credit, a bounded downlink).
TEST(WebGateway, LargeTransferKeepsFlowControlBothWays) {
    Harness h;
    int fd = -1;
    ws_echo(h, 16U << 20, fd);
    if (fd >= 0) ::close(fd);
    EXPECT_TRUE(wait_for([&] { return h.gateway->counters().streams_live == 0; }, 5000ms));
}

// CPU per GiB of the WEB path (reactor running the gateway loop) against a FakeTLS
// client on the same core and fake DC. MTDD_BENCH=1 to run.
TEST(WebGateway, BenchmarkWebPathCpuPerGiB) {
    if (std::getenv("MTDD_BENCH") == nullptr) GTEST_SKIP() << "set MTDD_BENCH=1";
    constexpr std::size_t kChunk = 64 * 1024;
    constexpr std::size_t kTotal = 256U << 20;
    Harness h;
    const double reactor0 = thread_cpu_seconds(h.daemon.worker_tid());
    const auto started = std::chrono::steady_clock::now();
    int fd = -1;
    ws_echo(h, kTotal, fd);
    ASSERT_FALSE(HasFatalFailure());
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    const double reactor = thread_cpu_seconds(h.daemon.worker_tid()) - reactor0;
    const double gib = 2.0 * static_cast<double>(kTotal) / (1U << 30);  // up + down
    ::close(fd);
    // The gateway's loop runs on the reactor: one thread holds the whole path.
    std::printf("WEB: reactor with gateway %.2f CPU-s/GiB (%.0f MB/s)\n", reactor / gib,
                gib * 1073.741824 / seconds);
    // The fake DC serves one connection at a time: let the WEB one end.
    ASSERT_TRUE(wait_for([&] { return h.gateway->counters().streams_live == 0; }, 5000ms));
    std::this_thread::sleep_for(300ms);

    // The same bytes over FakeTLS to the same fake DC.
    const Bytes payload(kChunk, 0x5a);
    const int nodelay = 1;
    TestClient client(h.daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    // Without it every message waits for a delayed ACK (~40 ms each).
    ::setsockopt(client.fd(), IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    ASSERT_TRUE(client.send_hello());
    ASSERT_TRUE(client.start_obfuscation(2));
    const double fake0 = thread_cpu_seconds(h.daemon.worker_tid());
    for (std::size_t moved = 0; moved < kTotal; moved += kChunk) {
        ASSERT_TRUE(client.send_message_chunked(payload, 16000));
        Bytes echoed;
        ASSERT_TRUE(client.read_message(echoed, 10000));
    }
    const double fake = thread_cpu_seconds(h.daemon.worker_tid()) - fake0;
    std::printf("FakeTLS: reactor %.2f CPU-s/GiB\n", fake / gib);
}

// --- listener modes (config "modes", user policy "modes") --------------------
// Here for StreamCrypto: a plain dd client sends exactly what a WEB stream
// carries, straight over TCP.

namespace {

struct ModesHarness {
    mtdd::test::FakeDirectDc dc{2};
    GwDirectScope scope{dc.port()};
    Daemon daemon;

    explicit ModesHarness(std::uint8_t modes)
        : daemon(1, true, [modes](mtdd::Config& config) {
              config.direct_fallback_enabled = true;
              config.direct_fallback_dcs = {2};
              config.modes = modes;
              config.masking = false;  // a refused client is closed, not relayed
          }) {
        EXPECT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
    }
};

// Sends a dd init and one message; the echo comes back when the proxy took it.
bool dd_echoes(std::uint16_t port, StreamCrypto& stream, const Bytes& payload, Bytes* wire_out = nullptr) {
    const int fd = connect_loopback(port);
    if (fd < 0) return false;
    const Bytes wire = stream.first_bytes(payload);
    if (wire_out) *wire_out = wire;
    bool echoed = false;
    if (send_all(fd, wire)) {
        Bytes got;
        for (;;) {
            std::array<std::uint8_t, 4096> chunk{};
            pollfd pfd{fd, POLLIN, 0};
            if (::poll(&pfd, 1, 2000) <= 0) break;
            const ssize_t n = ::recv(fd, chunk.data(), chunk.size(), 0);
            if (n <= 0) break;
            Bytes part(chunk.begin(), chunk.begin() + n);
            if (stream.feed(part, got)) {
                echoed = got == payload;
                break;
            }
        }
    }
    ::close(fd);
    return echoed;
}

} // namespace

TEST(ListenerModes, PlainDdClientRelaysToTheDc) {
    ModesHarness h(mtdd::kModeEe | mtdd::kModeDd);
    ASSERT_TRUE(h.daemon.services.add_user("alice", std::string(kSecretHex)));
    StreamCrypto stream(7);
    const Bytes payload(900, 0x5c);
    Bytes wire;
    EXPECT_TRUE(dd_echoes(h.daemon.port(), stream, payload, &wire));
    EXPECT_TRUE(h.dc.header_ok());
    EXPECT_TRUE(wait_for([&] { return alice_stats(h.daemon).active_connections == 0; }, 3000ms));

    // The same header again is a replay: refused, never relayed.
    const int fd = connect_loopback(h.daemon.port());
    ASSERT_TRUE(send_all(fd, wire));
    std::array<std::uint8_t, 64> sink{};
    pollfd pfd{fd, POLLIN, 0};
    ASSERT_EQ(::poll(&pfd, 1, 3000), 1);
    EXPECT_LE(::recv(fd, sink.data(), sink.size(), 0), 0) << "a replayed dd header is closed, nothing relayed";
    ::close(fd);
    const auto snapshot = h.daemon.services.stats.snapshot();
    const auto replay = snapshot.handshakes_by_result.find("replay");
    ASSERT_NE(replay, snapshot.handshakes_by_result.end());
    EXPECT_EQ(replay->second, 1U);
}

TEST(ListenerModes, DdIsOffUnlessTheServerAndTheUserAllowIt) {
    {
        ModesHarness h(mtdd::kModeEe);  // the default
        ASSERT_TRUE(h.daemon.services.add_user("alice", std::string(kSecretHex)));
        StreamCrypto stream(9);
        EXPECT_FALSE(dd_echoes(h.daemon.port(), stream, Bytes(100, 1)));
    }
    {
        ModesHarness h(mtdd::kModeEe | mtdd::kModeDd);
        mtdd::control::CreateUserRequest request;
        request.name = "alice";
        request.secret = std::string(kSecretHex);
        request.policy.modes = mtdd::kModeEe | mtdd::kModeWeb;  // not dd
        ASSERT_TRUE(h.daemon.services.store->create_user(request).ok());
        StreamCrypto stream(11);
        EXPECT_FALSE(dd_echoes(h.daemon.port(), stream, Bytes(100, 1)));
    }
}
