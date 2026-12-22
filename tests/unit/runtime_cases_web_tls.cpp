#include "../support/runtime_fixture.hpp"

#include "../../src/runtime/tls_front.hpp"
#include "../../src/web/tls_record.hpp"
#include "mtdd/web.hpp"
#include "mtdd/web_gateway.hpp"

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <poll.h>

#include <cctype>
#include <regex>

// ---------------------------------------------------------------------------
// Native TLS front (stage 4): mtdd ends TLS for the WEB host on its own port,
// moves the session into kernel TLS and hands the socket to the gateway.
// Needs the kernel "tls" module; skipped without it.
// ---------------------------------------------------------------------------

namespace {

constexpr const char* kTlsHost = "proxy.example.com";

struct TlsDirectScope {
    explicit TlsDirectScope(std::uint16_t port) {
        mtdd::detail::set_direct_endpoint_override(mtdd::detail::DirectEndpointOverride{"127.0.0.1", port});
    }
    ~TlsDirectScope() { mtdd::detail::set_direct_endpoint_override(std::nullopt); }
};

// Self-signed P-256 certificate for kTlsHost.
void write_certificate(const std::filesystem::path& cert, const std::filesystem::path& key) {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    X509* x509 = X509_new();
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 86400);
    X509_set_pubkey(x509, pkey);
    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(kTlsHost), -1, -1, 0);
    X509_set_issuer_name(x509, name);
    X509_sign(x509, pkey, EVP_sha256());
    FILE* out = std::fopen(cert.c_str(), "w");
    PEM_write_X509(out, x509);
    std::fclose(out);
    out = std::fopen(key.c_str(), "w");
    PEM_write_PrivateKey(out, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    std::fclose(out);
    X509_free(x509);
    EVP_PKEY_free(pkey);
}

struct TlsResponse {
    int status{0};
    std::map<std::string, std::string> headers;
    Bytes body;
};

class TlsClient {
public:
    TlsClient(std::uint16_t port, const char* sni, const char* alpn = "http/1.1", const Bytes& prefix = {}) {
        ctx_ = SSL_CTX_new(TLS_client_method());
        SSL_CTX_set_min_proto_version(ctx_, TLS1_3_VERSION);
        fd_ = connect_loopback(port);
        if (!prefix.empty() && !send_all(fd_, prefix)) return;
        ssl_ = SSL_new(ctx_);
        SSL_set_fd(ssl_, fd_);
        if (sni != nullptr) SSL_set_tlsext_host_name(ssl_, sni);
        std::string wire(1, static_cast<char>(std::strlen(alpn)));
        wire += alpn;
        SSL_set_alpn_protos(ssl_, reinterpret_cast<const unsigned char*>(wire.data()),
                            static_cast<unsigned>(wire.size()));
        timeval timeout{5, 0};
        ::setsockopt(fd_, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        connected_ = SSL_connect(ssl_) == 1;
    }
    ~TlsClient() {
        if (ssl_) SSL_free(ssl_);
        if (ctx_) SSL_CTX_free(ctx_);
        if (fd_ >= 0) ::close(fd_);
    }
    TlsClient(const TlsClient&) = delete;
    TlsClient& operator=(const TlsClient&) = delete;
    bool connected() const { return connected_; }
    bool send_close_notify() { return SSL_shutdown(ssl_) >= 0; }

    std::string_view negotiated_alpn() const {
        const unsigned char* protocol = nullptr;
        unsigned int size = 0;
        SSL_get0_alpn_selected(ssl_, &protocol, &size);
        return size == 0 ? std::string_view{} :
                           std::string_view(reinterpret_cast<const char*>(protocol), size);
    }

    bool write_all(std::span<const std::uint8_t> bytes) {
        return SSL_write(ssl_, bytes.data(), static_cast<int>(bytes.size())) == static_cast<int>(bytes.size());
    }

    // The certificate's common name.
    std::string peer_name() const {
        X509* peer = SSL_get1_peer_certificate(ssl_);
        if (peer == nullptr) return {};
        char name[256] = {};
        X509_NAME_get_text_by_NID(X509_get_subject_name(peer), NID_commonName, name, sizeof(name));
        X509_free(peer);
        return name;
    }

    bool read_exact(std::span<std::uint8_t> bytes) {
        const auto buffered = std::min(bytes.size(), carry_.size());
        std::copy_n(carry_.begin(), buffered, bytes.begin());
        carry_.erase(carry_.begin(), carry_.begin() + static_cast<std::ptrdiff_t>(buffered));
        bytes = bytes.subspan(buffered);
        while (!bytes.empty()) {
            std::size_t count = 0;
            if (SSL_read_ex(ssl_, bytes.data(), bytes.size(), &count) != 1 || count == 0) return false;
            bytes = bytes.subspan(count);
        }
        return true;
    }

    bool request(const std::string& method, const std::string& target,
                 std::vector<std::pair<std::string, std::string>> headers, const Bytes& body,
                 TlsResponse& response) {
        std::string head = method + " " + target + " HTTP/1.1\r\nHost: " + kTlsHost + "\r\n";
        for (const auto& [name, value] : headers) head += name + ": " + value + "\r\n";
        if (!body.empty() || method == "POST") head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
        head += "\r\n";
        Bytes wire(head.begin(), head.end());
        wire.insert(wire.end(), body.begin(), body.end());
        if (SSL_write(ssl_, wire.data(), static_cast<int>(wire.size())) != static_cast<int>(wire.size())) return false;
        std::size_t end = std::string::npos;
        while ((end = std::string_view(reinterpret_cast<const char*>(carry_.data()), carry_.size()).find("\r\n\r\n")) ==
               std::string::npos) {
            if (!fill()) return false;
        }
        const std::string text(reinterpret_cast<const char*>(carry_.data()), end);
        carry_.erase(carry_.begin(), carry_.begin() + static_cast<std::ptrdiff_t>(end + 4));
        std::istringstream lines(text);
        std::string line;
        std::getline(lines, line);
        response = TlsResponse{};
        // Not a status line (the echo site returns the request itself): no
        // HTTP response to parse.
        if (line.size() < 12 || line.compare(0, 5, "HTTP/") != 0 ||
            !std::isdigit(static_cast<unsigned char>(line[9])))
            return false;
        response.status = std::stoi(line.substr(9, 3));
        while (std::getline(lines, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string name = line.substr(0, colon);
            for (auto& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            response.headers[name] = line.substr(colon + 2);
        }
        const std::size_t length =
            response.headers.count("content-length") ? std::stoul(response.headers["content-length"]) : 0;
        while (carry_.size() < length) {
            if (!fill()) return false;
        }
        response.body.assign(carry_.begin(), carry_.begin() + static_cast<std::ptrdiff_t>(length));
        carry_.erase(carry_.begin(), carry_.begin() + static_cast<std::ptrdiff_t>(length));
        return true;
    }

private:
    bool fill() {
        std::array<std::uint8_t, 65536> chunk{};
        const int got = SSL_read(ssl_, chunk.data(), static_cast<int>(chunk.size()));
        if (got <= 0) return false;
        carry_.insert(carry_.end(), chunk.begin(), chunk.begin() + got);
        return true;
    }

    SSL_CTX* ctx_{nullptr};
    SSL* ssl_{nullptr};
    int fd_{-1};
    bool connected_{false};
    Bytes carry_;
};

struct TlsHarness {
    TempDir certs;
    mtdd::test::FakeDirectDc dc{2};
    TlsDirectScope scope{dc.port()};
    EchoBackend site;  // masking target and decoy
    std::filesystem::path cert{certs.path() / "cert.pem"};
    std::filesystem::path key{certs.path() / "key.pem"};
    bool written = (write_certificate(cert, key), true);
    std::uint8_t modes;
    // hello_pace_burst for the test (0 = off).
    std::uint32_t pace_burst{0};
    bool proxy_protocol{false};
    Daemon daemon{1, true, [this](mtdd::Config& config) {
                      config.direct_fallback_enabled = true;
                      config.direct_fallback_dcs = {2};
                      config.modes = modes;
                      config.tls_domain = (modes & mtdd::kModeEe) != 0 ? kTlsHost : "";
                      config.masking = true;
                      config.fallback_host = "127.0.0.1";
                      config.fallback_port = site.port();
                      config.web.enabled = true;
                      config.web.hosts = {kTlsHost};
                      config.web.decoy_host = "127.0.0.1";
                      config.web.decoy_port = site.port();
                      config.web.listen_port = 0;
                      config.web.tls_cert_path = cert;
                      config.web.tls_key_path = key;
                      config.web.http2 = true;
                      config.proxy_protocol = proxy_protocol;
                      if (proxy_protocol) config.web.reconnect_grace = 1s;
                      config.hello_pace_burst = pace_burst;
                      config.hello_pace_refill = std::chrono::seconds(30);
                      config.hello_pace_wait_max = std::chrono::milliseconds(400);
                  }};
    std::unique_ptr<mtdd::web::Gateway> gateway;
    bool active{false};

    explicit TlsHarness(std::uint8_t modes_in = mtdd::kModeEe | mtdd::kModeWeb, std::uint32_t pace = 0,
                        bool proxy = false)
        : modes(modes_in), pace_burst(pace), proxy_protocol(proxy) {
        EXPECT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
        EXPECT_TRUE(wait_for([&] { return daemon.services.metadata->snapshot() != nullptr; }, 3s));
        mtdd::Config config = daemon.services.config;
        config.web.token_key_path = daemon.services.dir.path() / "web-token.key";
        mtdd::web::GatewayDeps deps;
        daemon.attach_web_gateway(deps);
        deps.users = daemon.services.store.get();
        gateway = std::make_unique<mtdd::web::Gateway>(config, std::move(deps));
        daemon.set_web_driver(gateway->driver());
        active = daemon.set_web_tls_sink([this](mtdd::io::UniqueFd fd, mtdd::io::Endpoint peer, bool h2) {
            gateway->adopt(std::move(fd), std::move(peer), h2);
        });
    }
    ~TlsHarness() {
        if (gateway) gateway->stop();
        daemon.stop();  // the reactors run the gateway's loops
    }
};

Bytes frame_of(mtdd::web::FrameType type, std::uint32_t stream, const Bytes& payload = {}) {
    Bytes out;
    mtdd::web::append_frame(out, type, stream, payload);
    return out;
}

std::string dd_capability() {
    Bytes dd{0xdd};
    const auto secret = secret_bytes();
    dd.insert(dd.end(), secret.begin(), secret.end());
    return mtdd::web::base64url(mtdd::web::derive_capability(dd, kTlsHost, ""));
}

// Bridge page, session and a v2 WebSocket on the client's connection, up to
// the gateway's first ACK.
void open_websocket(TlsClient& client) {
    TlsResponse page, created, upgraded;
    ASSERT_TRUE(client.request("GET", "/?bridge=" + dd_capability(), {}, {}, page));
    const std::string html(page.body.begin(), page.body.end());
    std::smatch match;
    ASSERT_TRUE(std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\"")));
    ASSERT_TRUE(client.request("POST", "/api/v1/session", {{"Authorization", "Bearer " + match[1].str()}},
                               frame_of(mtdd::web::FrameType::hello, 0, Bytes{1}), created));
    ASSERT_EQ(created.status, 200);
    const auto protocol = "tproxy-v2." + created.headers.at("x-session-token") + ".0";
    ASSERT_TRUE(client.request("GET", "/api/v1/ws", {{"Upgrade", "websocket"}, {"Connection", "Upgrade"},
                                {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}, {"Sec-WebSocket-Version", "13"},
                                {"Sec-WebSocket-Protocol", protocol}}, {}, upgraded));
    ASSERT_EQ(upgraded.status, 101);
    std::array<std::uint8_t, 2> head{};
    ASSERT_TRUE(client.read_exact(head));
    ASSERT_EQ(head[0], 0x82);
    ASSERT_LT(head[1], 126);
    Bytes ack(head[1]);
    ASSERT_TRUE(client.read_exact(ack));
}

} // namespace

TEST(WebTls, BridgeAndSessionThroughKernelTls) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h;
    ASSERT_TRUE(h.active);
    TlsClient client(h.daemon.port(), kTlsHost);
    ASSERT_TRUE(client.connected()) << "TLS 1.3 handshake with mtdd failed";
    TlsResponse page;
    ASSERT_TRUE(client.request("GET", "/?bridge=" + dd_capability(), {}, {}, page));
    ASSERT_EQ(page.status, 200);
    const std::string html(page.body.begin(), page.body.end());
    std::smatch match;
    ASSERT_TRUE(std::regex_search(html, match, std::regex("bootstrap:\"([A-Za-z0-9_-]{43})\"")));
    const std::string bootstrap = match[1];
    EXPECT_EQ(h.gateway->counters().native_tls, 1U);
    // A WEB TLS connection is not a FakeTLS handshake: no "failure" there.
    const auto stats = h.daemon.services.stats.snapshot();
    EXPECT_EQ(stats.handshakes_by_result.count("failure"), 0U);
    EXPECT_EQ(stats.web_tls_by_result.at("done"), 1U);

    // A whole session on the same kernel-TLS connection (keep-alive).
    TlsResponse created;
    ASSERT_TRUE(client.request("POST", "/api/v1/session", {{"Authorization", "Bearer " + bootstrap}},
                               frame_of(mtdd::web::FrameType::hello, 0, Bytes{1}), created));
    ASSERT_EQ(created.status, 200);
    const std::string token = created.headers["x-session-token"];
    EXPECT_FALSE(token.empty());
    // The address the core sees is the TLS client's own (no front involved).
    TlsResponse gone;
    ASSERT_TRUE(client.request("DELETE", "/api/v1/session", {{"Authorization", "Bearer " + token}}, {}, gone));
    EXPECT_EQ(gone.status, 204);

    // The site behind the gateway answers everything else, through kTLS too.
    // The echo site sends the request back instead of a response, so only its
    // arrival is checked.
    TlsResponse site;
    (void)client.request("GET", "/robots.txt", {}, {}, site);
    EXPECT_TRUE(wait_for([&] { return h.site.accepted() >= 1; }, 3000ms));
}

TEST(WebTls, ProxyV2WebSocketCloseNotifyIsNotAReadError) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h(mtdd::kModeWeb, 0, true);
    ASSERT_TRUE(h.active);
    const auto header = mtdd::protocol::encode_proxy_v2(mtdd::protocol::Endpoint::v4({192, 0, 2, 31}, 43210),
                                                        mtdd::protocol::Endpoint::v4({192, 0, 2, 32}, 443));
    TlsClient client(h.daemon.port(), kTlsHost, "http/1.1", header);
    ASSERT_TRUE(client.connected());
    ASSERT_NO_FATAL_FAILURE(open_websocket(client));
    // Both application data (the initial ACK and a pong) and TLS alerts
    // must be handled correctly after the upgrade.
    ASSERT_TRUE(client.write_all(Bytes{0x89, 0x80, 1, 2, 3, 4}));
    std::array<std::uint8_t, 2> head{};
    ASSERT_TRUE(client.read_exact(head));
    ASSERT_EQ(head[0], 0x8a);
    ASSERT_TRUE(client.send_close_notify());
    using End = mtdd::web::SessionEnd;
    ASSERT_TRUE(wait_for([&] {
        const auto ends = h.gateway->counters().session_ends;
        return ends[static_cast<std::size_t>(End::ws_closed)] + ends[static_cast<std::size_t>(End::ws_error)] == 1;
    }, 5000ms));
    const auto counters = h.gateway->counters();
    EXPECT_EQ(counters.session_ends[static_cast<std::size_t>(End::ws_closed)], 1U);
    EXPECT_EQ(counters.ws_errors[static_cast<std::size_t>(mtdd::web::WsError::read)], 0U);
}

// Kernels before 5.19 send the record type twice when one read takes the rest
// of a record and then more of them. The copy that does not fit leaves only
// MSG_CTRUNC, and the read is good application data.
TEST(WebTls, ASecondRecordTypeMessageWithoutRoomIsNotAnError) {
    using mtdd::web::detail::TlsRead;
    alignas(cmsghdr) unsigned char control[CMSG_SPACE(1)] = {};
    msghdr message{};
    message.msg_control = control;
    message.msg_controllen = sizeof(control);
    cmsghdr* type = CMSG_FIRSTHDR(&message);
    type->cmsg_level = SOL_TLS;
    type->cmsg_type = TLS_GET_RECORD_TYPE;
    type->cmsg_len = CMSG_LEN(1);
    const Bytes data(1000, 0x5a), close_notify{1, 0}, fatal{2, 40};
    const auto kind = [&](unsigned char record, int flags, const Bytes& bytes) {
        *CMSG_DATA(type) = record;
        message.msg_flags = flags;
        return mtdd::web::detail::tls_read_kind(message, bytes);
    };
    EXPECT_EQ(kind(23, 0, data), TlsRead::data);
    EXPECT_EQ(kind(23, MSG_CTRUNC, data), TlsRead::data);
    EXPECT_EQ(kind(21, 0, close_notify), TlsRead::close_notify);
    EXPECT_EQ(kind(21, 0, fatal), TlsRead::other);
    EXPECT_EQ(kind(22, 0, data), TlsRead::other) << "handshake bytes must not reach the WebSocket parser";
    message.msg_controllen = 0;
    EXPECT_EQ(kind(23, MSG_CTRUNC, data), TlsRead::other) << "no record type at all";
}

// An upload in records that do not divide the gateway's read buffer: most
// reads begin with the rest of a record the kernel already decrypted.
TEST(WebTls, UploadInRecordsThatStraddleReadsKeepsTheWebSocket) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h(mtdd::kModeWeb);
    ASSERT_TRUE(h.active);
    TlsClient client(h.daemon.port(), kTlsHost);
    ASSERT_TRUE(client.connected());
    ASSERT_NO_FATAL_FAILURE(open_websocket(client));
    // Unsolicited pongs are read and need no answer; the ping after them is
    // answered only if every byte before it was parsed in order.
    Bytes pong{0x8a, 0x80 | 125, 1, 2, 3, 4};
    for (unsigned i = 0; i < 125; ++i) pong.push_back(static_cast<std::uint8_t>(0x5a ^ (i % 4 + 1)));
    constexpr std::size_t kRecord = 10000;
    Bytes wire;
    for (std::size_t sent = 0; sent < (8U << 20); sent += kRecord) {
        while (wire.size() < kRecord) wire.insert(wire.end(), pong.begin(), pong.end());
        ASSERT_TRUE(client.write_all(std::span(wire).first(kRecord))) << "after " << sent << " bytes";
        wire.erase(wire.begin(), wire.begin() + kRecord);
    }
    wire.insert(wire.end(), {0x89, 0x80, 1, 2, 3, 4});
    ASSERT_TRUE(client.write_all(wire));
    std::array<std::uint8_t, 2> head{};
    ASSERT_TRUE(client.read_exact(head));
    EXPECT_EQ(head[0], 0x8a);
    EXPECT_EQ(head[1], 0);
    EXPECT_EQ(h.gateway->counters().ws_errors[static_cast<std::size_t>(mtdd::web::WsError::read)], 0U);
}

// close_notify right after a request for the site is a FIN, not a read error
// (plain recv() returns EIO for it on kernel TLS): the site still answers.
TEST(WebTls, CloseNotifyAfterASiteRequestStillGetsTheAnswer) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h;
    ASSERT_TRUE(h.active);
    TlsClient client(h.daemon.port(), kTlsHost);
    ASSERT_TRUE(client.connected());
    const std::string request = std::string("GET /robots.txt HTTP/1.1\r\nHost: ") + kTlsHost + "\r\n\r\n";
    ASSERT_TRUE(client.write_all(Bytes(request.begin(), request.end())));
    ASSERT_TRUE(client.send_close_notify());
    // The echo site sends the request back.
    std::array<std::uint8_t, 4> echoed{};
    ASSERT_TRUE(client.read_exact(echoed));
    EXPECT_EQ(std::string(echoed.begin(), echoed.end()), "GET ");
}

TEST(WebTls, AcmeAndForeignNamesStillGoToMasking) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h;
    ASSERT_TRUE(h.active);
    {
        TlsClient acme(h.daemon.port(), kTlsHost, "acme-tls/1");
        EXPECT_FALSE(acme.connected()) << "the echo target cannot complete TLS";
    }
    {
        TlsClient other(h.daemon.port(), "other.example.org");
        EXPECT_FALSE(other.connected());
    }
    EXPECT_TRUE(wait_for([&] { return h.site.accepted() >= 2; }, 3000ms))
        << "ACME and foreign names must reach the masking target";
    EXPECT_EQ(h.gateway->counters().native_tls, 0U);
}

TEST(WebTls, WithoutFakeTlsEveryNameGetsTheWebCertificate) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h(mtdd::kModeWeb);
    ASSERT_TRUE(h.active);
    {
        TlsClient other(h.daemon.port(), "other.example.org");
        EXPECT_TRUE(other.connected()) << "no FakeTLS site to mask as: our own TLS answers";
        // Stay connected and send a request, as a browser would: a client that
        // hangs up right after the handshake may be gone before the hand-off.
        // The echo site returns the request, so the reply is not parsed.
        TlsResponse ignored;
        (void)other.request("GET", "/", {}, {}, ignored);
        // The front hands the socket to a gateway loop through a queue.
        EXPECT_TRUE(wait_for([&] { return h.gateway->counters().native_tls >= 1; }, 3000ms));
    }
    {
        TlsClient acme(h.daemon.port(), kTlsHost, "acme-tls/1");
        EXPECT_FALSE(acme.connected()) << "ACME TLS-ALPN still belongs to the issuer behind masking";
    }
}

TEST(WebTls, FakeTlsClientsAreUnaffected) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h;
    TestClient client(h.daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    // TestClient signs its hello for kDomain; this daemon's FakeTLS domain is
    // the WEB host, so build the hello for it.
    client.send_hello_bytes(make_client_hello(secret_bytes(), static_cast<std::uint32_t>(
                                                                  std::chrono::duration_cast<std::chrono::seconds>(
                                                                      std::chrono::system_clock::now().time_since_epoch())
                                                                      .count()),
                                              kTlsHost, 1));
    std::array<std::uint8_t, 5> header{};
    ASSERT_TRUE(recv_exact(client.fd(), header.data(), header.size(), 3000));
    EXPECT_EQ(header[0], 0x16) << "an authenticated FakeTLS hello still gets the FakeTLS ServerHello";
    EXPECT_EQ(h.gateway->counters().native_tls, 0U);
}

TEST(WebTls, HandshakeHelpersStopAtRecordBoundaries) {
    const Bytes one{0x16, 0x03, 0x01, 0x00, 0x02, 0xaa, 0xbb};
    EXPECT_EQ(mtdd::detail::tls_record_want({}), 5U);
    EXPECT_EQ(mtdd::detail::tls_record_want(std::span<const std::uint8_t>(one).first(3)), 2U);
    EXPECT_EQ(mtdd::detail::tls_record_want(std::span<const std::uint8_t>(one).first(6)), 1U);
    EXPECT_EQ(mtdd::detail::tls_record_want(one), 5U);
    Bytes two = one;
    two.insert(two.end(), {0x17, 0x03, 0x03, 0x00});
    EXPECT_EQ(mtdd::detail::tls_complete_records(two), one.size());
    EXPECT_EQ(mtdd::detail::tls_record_want(two), 1U);

    // RFC max TLS record body is 18432; larger lengths are rejected (return 0).
    const Bytes max_ok{0x17, 0x03, 0x03, 0x48, 0x00};  // 18432
    EXPECT_EQ(mtdd::detail::tls_record_want(max_ok), 18432U);
    const Bytes too_big{0x17, 0x03, 0x03, 0x48, 0x01};  // 18433
    EXPECT_EQ(mtdd::detail::tls_record_want(too_big), 0U);
    EXPECT_EQ(mtdd::detail::tls_complete_records(too_big), 0U);
    const Bytes huge{0x17, 0x03, 0x03, 0xff, 0xff};  // 65535
    EXPECT_EQ(mtdd::detail::tls_record_want(huge), 0U);
}

TEST(WebTls, NegotiatesHttp2AndAdvertisesExtendedConnectThroughKernelTls) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h;
    ASSERT_TRUE(h.active);
    TlsClient client(h.daemon.port(), kTlsHost, "h2");
    ASSERT_TRUE(client.connected());
    ASSERT_EQ(client.negotiated_alpn(), "h2");
    std::array<std::uint8_t, 9> head{};
    ASSERT_TRUE(client.read_exact(head));
    ASSERT_EQ(head[3], 0x04);  // SETTINGS
    ASSERT_EQ(head[4], 0);
    const std::size_t length = (static_cast<std::size_t>(head[0]) << 16) |
                               (static_cast<std::size_t>(head[1]) << 8) | head[2];
    ASSERT_LE(length, 256U);
    ASSERT_EQ(length % 6, 0U);
    Bytes settings(length);
    ASSERT_TRUE(client.read_exact(settings));
    bool connect = false;
    for (std::size_t offset = 0; offset < settings.size(); offset += 6) {
        const auto field = std::span(settings).subspan(offset, 6);
        if (std::ranges::equal(field, std::array<std::uint8_t, 6>{0, 8, 0, 0, 0, 1})) connect = true;
    }
    EXPECT_TRUE(connect);
}

TEST(WebTls, AlpnPrefersH2AndStillAcceptsHttp11) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_certificate(cert, key);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error, true);
    ASSERT_TRUE(server) << error;
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> client_context(
        SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    ASSERT_TRUE(client_context);
    const Bytes http1{8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    auto both = http1;
    both.insert(both.end(), {2, 'h', '2'});  // the server chooses its own preference
    for (const auto& protocols : {http1, both}) {
        mtdd::detail::TlsFront front(server);
        const std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(client_context.get()), SSL_free);
        ASSERT_TRUE(client);
        BIO* incoming = BIO_new(BIO_s_mem());
        BIO* outgoing = BIO_new(BIO_s_mem());
        ASSERT_TRUE(incoming && outgoing);
        SSL_set_bio(client.get(), incoming, outgoing);
        SSL_set_connect_state(client.get());
        ASSERT_EQ(SSL_set_alpn_protos(client.get(), protocols.data(), static_cast<unsigned>(protocols.size())), 0);
        auto status = mtdd::detail::TlsFront::Status::more;
        std::array<std::uint8_t, 32768> flight{};
        for (int step = 0; step < 5 && status == mtdd::detail::TlsFront::Status::more; ++step) {
            const auto result = SSL_do_handshake(client.get());
            ASSERT_TRUE(result == 1 || SSL_get_error(client.get(), result) == SSL_ERROR_WANT_READ);
            const auto bytes = BIO_read(outgoing, flight.data(), static_cast<int>(flight.size()));
            ASSERT_GT(bytes, 0);
            Bytes response;
            status = front.feed(std::span(flight).first(static_cast<std::size_t>(bytes)), response);
            if (!response.empty()) {
                ASSERT_EQ(BIO_write(incoming, response.data(), static_cast<int>(response.size())),
                          static_cast<int>(response.size()));
            }
        }
        EXPECT_EQ(status, mtdd::detail::TlsFront::Status::done);
        EXPECT_EQ(front.negotiated_h2(), protocols == both);
    }
}

TEST(WebTls, WithoutHttp2AlpnStaysHttp11) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_certificate(cert, key);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error);
    ASSERT_TRUE(server) << error;
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> client_context(
        SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    ASSERT_TRUE(client_context);
    const Bytes http1{8, 'h', 't', 't', 'p', '/', '1', '.', '1'};
    auto both = http1;
    both.insert(both.end(), {2, 'h', '2'});  // web.http2 off: never h2
    for (const auto& protocols : {http1, both}) {
        mtdd::detail::TlsFront front(server);
        const std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(client_context.get()), SSL_free);
        ASSERT_TRUE(client);
        BIO* incoming = BIO_new(BIO_s_mem());
        BIO* outgoing = BIO_new(BIO_s_mem());
        ASSERT_TRUE(incoming && outgoing);
        SSL_set_bio(client.get(), incoming, outgoing);
        SSL_set_connect_state(client.get());
        ASSERT_EQ(SSL_set_alpn_protos(client.get(), protocols.data(), static_cast<unsigned>(protocols.size())), 0);
        auto status = mtdd::detail::TlsFront::Status::more;
        std::array<std::uint8_t, 32768> flight{};
        for (int step = 0; step < 5 && status == mtdd::detail::TlsFront::Status::more; ++step) {
            const auto result = SSL_do_handshake(client.get());
            ASSERT_TRUE(result == 1 || SSL_get_error(client.get(), result) == SSL_ERROR_WANT_READ);
            const auto bytes = BIO_read(outgoing, flight.data(), static_cast<int>(flight.size()));
            ASSERT_GT(bytes, 0);
            Bytes response;
            status = front.feed(std::span(flight).first(static_cast<std::size_t>(bytes)), response);
            if (!response.empty()) {
                ASSERT_EQ(BIO_write(incoming, response.data(), static_cast<int>(response.size())),
                          static_cast<int>(response.size()));
            }
        }
        EXPECT_EQ(status, mtdd::detail::TlsFront::Status::done);
        EXPECT_FALSE(front.negotiated_h2());
    }
}

TEST(WebTls, HelloPaceHoldsTheWebServerHelloLikeFakeTls) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    TlsHarness h(mtdd::kModeEe | mtdd::kModeWeb, 1);
    ASSERT_TRUE(h.active);
    {
        TlsClient first(h.daemon.port(), kTlsHost);
        EXPECT_TRUE(first.connected());
    }
    // The address's next turn is 30 s away, past wait_max: no ServerHello,
    // and the connection closes after ~400 ms.
    const auto started = std::chrono::steady_clock::now();
    TlsClient second(h.daemon.port(), kTlsHost);
    const auto waited = std::chrono::steady_clock::now() - started;
    EXPECT_FALSE(second.connected());
    EXPECT_GE(waited, std::chrono::milliseconds(300));
    EXPECT_LT(waited, std::chrono::seconds(4));
    EXPECT_EQ(h.daemon.services.stats.snapshot().hello_paced_dropped_total, 1U);
}

namespace {

// Self-signed P-256 certificate for kTlsHost carrying a Netscape comment of
// `comment` bytes: a chain too large for one record.
void write_large_certificate(const std::filesystem::path& cert, const std::filesystem::path& key,
                             std::size_t comment) {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    X509* x509 = X509_new();
    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), 0);
    X509_gmtime_adj(X509_getm_notAfter(x509), 86400);
    X509_set_pubkey(x509, pkey);
    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(kTlsHost), -1, -1, 0);
    X509_set_issuer_name(x509, name);
    std::string text(comment, 'c');
    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, nullptr, NID_netscape_comment, text.c_str());
    X509_add_ext(x509, extension, -1);
    X509_EXTENSION_free(extension);
    X509_sign(x509, pkey, EVP_sha256());
    FILE* out = std::fopen(cert.c_str(), "w");
    PEM_write_X509(out, x509);
    std::fclose(out);
    out = std::fopen(key.c_str(), "w");
    PEM_write_PrivateKey(out, pkey, nullptr, nullptr, 0, nullptr, nullptr);
    std::fclose(out);
    X509_free(x509);
    EVP_PKEY_free(pkey);
}

struct FrontHandshake {
    mtdd::detail::TlsFront::Status status{mtdd::detail::TlsFront::Status::more};
    std::vector<Bytes> answers;  // the front's output per step
    bool client_done{false};
};

// Runs an OpenSSL client against the front on memory BIOs.
FrontHandshake run_front_handshake(const std::shared_ptr<mtdd::detail::TlsServerContext>& server,
                                   const char* suites, const char* groups = nullptr) {
    FrontHandshake run;
    mtdd::detail::TlsFront front(server);
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    SSL_CTX_set_min_proto_version(context.get(), TLS1_3_VERSION);
    SSL_CTX_set_ciphersuites(context.get(), suites);
    if (groups != nullptr) SSL_CTX_set1_groups_list(context.get(), groups);
    const std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(context.get()), SSL_free);
    BIO* incoming = BIO_new(BIO_s_mem());
    BIO* outgoing = BIO_new(BIO_s_mem());
    SSL_set_bio(client.get(), incoming, outgoing);
    SSL_set_connect_state(client.get());
    SSL_set_tlsext_host_name(client.get(), kTlsHost);
    std::array<std::uint8_t, 65536> wire{};
    for (int step = 0; step < 6 && run.status == mtdd::detail::TlsFront::Status::more; ++step) {
        const auto result = SSL_do_handshake(client.get());
        if (result != 1 && SSL_get_error(client.get(), result) != SSL_ERROR_WANT_READ) break;
        const auto bytes = BIO_read(outgoing, wire.data(), static_cast<int>(wire.size()));
        if (bytes <= 0) break;
        Bytes answer;
        run.status = front.feed(std::span(wire).first(static_cast<std::size_t>(bytes)), answer);
        if (!answer.empty()) BIO_write(incoming, answer.data(), static_cast<int>(answer.size()));
        run.answers.push_back(std::move(answer));
    }
    run.client_done = SSL_is_init_finished(client.get()) == 1;
    return run;
}

// Record types of a run of TLS records, in order.
std::vector<std::uint8_t> record_types(const Bytes& records) {
    std::vector<std::uint8_t> types;
    for (std::size_t pos = 0; pos + 5 <= records.size();) {
        types.push_back(records[pos]);
        pos += 5 + ((static_cast<std::size_t>(records[pos + 3]) << 8) | records[pos + 4]);
    }
    return types;
}

std::size_t application_records(const Bytes& records) {
    const auto types = record_types(records);
    return static_cast<std::size_t>(std::count(types.begin(), types.end(), std::uint8_t{0x17}));
}

}  // namespace

TEST(WebTls, FlightGoesOutAsOneRecordForEverySuite) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_certificate(cert, key);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error);
    ASSERT_TRUE(server) << error;
    for (const char* suite : {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}) {
        SCOPED_TRACE(suite);
        const auto run = run_front_handshake(server, suite);
        EXPECT_EQ(run.status, mtdd::detail::TlsFront::Status::done);
        EXPECT_TRUE(run.client_done);
        ASSERT_FALSE(run.answers.empty());
        // ServerHello, the compatibility ChangeCipherSpec, then one record
        // with EncryptedExtensions..Finished (OpenSSL alone writes four).
        const auto types = record_types(run.answers.front());
        ASSERT_FALSE(types.empty());
        EXPECT_EQ(types.front(), 0x16);
        EXPECT_EQ(types.back(), 0x17);
        EXPECT_EQ(application_records(run.answers.front()), 1U);
    }
}

TEST(WebTls, FlightLargerThanARecordTakesTheFewestRecords) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_large_certificate(cert, key, 20000);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error);
    ASSERT_TRUE(server) << error;
    const auto run = run_front_handshake(server, "TLS_AES_128_GCM_SHA256");
    EXPECT_EQ(run.status, mtdd::detail::TlsFront::Status::done);
    EXPECT_TRUE(run.client_done);
    ASSERT_FALSE(run.answers.empty());
    EXPECT_EQ(application_records(run.answers.front()), 2U);
}

TEST(WebTls, HelloRetryRequestKeepsTheFlightInOneRecord) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_certificate(cert, key);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error);
    ASSERT_TRUE(server) << error;
    ASSERT_EQ(SSL_CTX_set1_groups_list(server->get(), "P-256"), 1);
    // The client's only key share is X25519: the server asks again for P-256.
    const auto run = run_front_handshake(server, "TLS_AES_128_GCM_SHA256", "X25519:P-256");
    EXPECT_EQ(run.status, mtdd::detail::TlsFront::Status::done);
    EXPECT_TRUE(run.client_done);
    ASSERT_GE(run.answers.size(), 2U);
    EXPECT_EQ(application_records(run.answers[0]), 0U);  // HelloRetryRequest in the clear
    EXPECT_EQ(application_records(run.answers[1]), 1U);
}

TEST(WebTls, ClientWithBadFinishedGetsAnAlertItCanRead) {
    TempDir files;
    const auto cert = files.path() / "cert.pem";
    const auto key = files.path() / "key.pem";
    write_certificate(cert, key);
    std::string error;
    const auto server = mtdd::detail::TlsServerContext::load(cert, key, error);
    ASSERT_TRUE(server) << error;
    mtdd::detail::TlsFront front(server);
    const std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)> context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    const std::unique_ptr<SSL, decltype(&SSL_free)> client(SSL_new(context.get()), SSL_free);
    BIO* incoming = BIO_new(BIO_s_mem());
    BIO* outgoing = BIO_new(BIO_s_mem());
    SSL_set_bio(client.get(), incoming, outgoing);
    SSL_set_connect_state(client.get());
    std::array<std::uint8_t, 65536> wire{};
    ASSERT_EQ(SSL_get_error(client.get(), SSL_do_handshake(client.get())), SSL_ERROR_WANT_READ);
    auto bytes = BIO_read(outgoing, wire.data(), static_cast<int>(wire.size()));
    ASSERT_GT(bytes, 0);
    Bytes flight;
    ASSERT_EQ(front.feed(std::span(wire).first(static_cast<std::size_t>(bytes)), flight),
              mtdd::detail::TlsFront::Status::more);
    BIO_write(incoming, flight.data(), static_cast<int>(flight.size()));
    ASSERT_EQ(SSL_do_handshake(client.get()), 1);  // the repacked flight verifies
    bytes = BIO_read(outgoing, wire.data(), static_cast<int>(wire.size()));
    ASSERT_GT(bytes, 0);
    wire[static_cast<std::size_t>(bytes) - 1] ^= 0x01;  // break the Finished record's tag
    Bytes alert;
    EXPECT_EQ(front.feed(std::span(wire).first(static_cast<std::size_t>(bytes)), alert),
              mtdd::detail::TlsFront::Status::failed);
    // The alert is written under the application keys, past the repacked
    // epoch, and reaches the client intact.
    ASSERT_FALSE(alert.empty());
    BIO_write(incoming, alert.data(), static_cast<int>(alert.size()));
    std::array<std::uint8_t, 16> sink{};
    EXPECT_LE(SSL_read(client.get(), sink.data(), static_cast<int>(sink.size())), 0);
    EXPECT_EQ(SSL_get_error(client.get(), -1), SSL_ERROR_SSL);
    char reason[256] = {};
    ERR_error_string_n(ERR_peek_last_error(), reason, sizeof(reason));
    EXPECT_NE(std::string(reason).find("alert"), std::string::npos) << reason;
    ERR_clear_error();
}

// ---------------------------------------------------------------------------
// own_tls: mtdd is the site of the FakeTLS domain itself (self-steal without a
// front), with FakeTLS alone, no WEB section.
// ---------------------------------------------------------------------------

namespace {

struct OwnTlsHarness {
    TempDir certs;
    mtdd::test::FakeDirectDc dc{2};
    TlsDirectScope scope{dc.port()};
    EchoBackend site;  // the HTTP site behind own TLS
    std::filesystem::path cert{certs.path() / "cert.pem"};
    std::filesystem::path key{certs.path() / "key.pem"};
    bool written = (write_certificate(cert, key), true);
    Daemon daemon{1, true, [this](mtdd::Config& config) {
                      config.direct_fallback_enabled = true;
                      config.direct_fallback_dcs = {2};
                      config.modes = mtdd::kModeEe;
                      config.tls_domain = kTlsHost;
                      config.masking = true;
                      config.fallback_port = 0;
                      config.web.enabled = false;
                      config.own_tls.cert_path = cert;
                      config.own_tls.key_path = key;
                      config.own_tls.site_host = "127.0.0.1";
                      config.own_tls.site_port = site.port();
                  }};

    OwnTlsHarness() { EXPECT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex))); }
    ~OwnTlsHarness() { daemon.stop(); }

    std::uint64_t own_tls(const char* result) const {
        const auto snapshot = daemon.services.stats.snapshot();
        const auto found = snapshot.own_tls_by_result.find(result);
        return found == snapshot.own_tls_by_result.end() ? 0 : found->second;
    }
};

}  // namespace

TEST(OwnTls, TheFakeTlsDomainIsServedByMtddAndItsSite) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    OwnTlsHarness h;
    TlsClient browser(h.daemon.port(), kTlsHost);
    ASSERT_TRUE(browser.connected());
    EXPECT_EQ(browser.peer_name(), kTlsHost);
    // Plain bytes through kernel TLS to the site and back (the site echoes).
    const std::string request = "GET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n";
    ASSERT_TRUE(browser.write_all(std::span(reinterpret_cast<const std::uint8_t*>(request.data()), request.size())));
    Bytes echoed(request.size());
    ASSERT_TRUE(browser.read_exact(echoed));
    EXPECT_EQ(std::string(echoed.begin(), echoed.end()), request);
    EXPECT_EQ(h.site.accepted(), 1U);
    EXPECT_EQ(h.own_tls("done"), 1U);
}

TEST(OwnTls, AnyOtherNameOrNoNameGetsTheSameSite) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    OwnTlsHarness h;
    for (const char* sni : {"other.example.org", static_cast<const char*>(nullptr), "www.proxy.example.com"}) {
        SCOPED_TRACE(sni == nullptr ? "(no SNI)" : sni);
        TlsClient client(h.daemon.port(), sni);
        ASSERT_TRUE(client.connected()) << "like a server with one site: never tls_domain:443, this server";
        EXPECT_EQ(client.peer_name(), kTlsHost);
        const Bytes ping{'p', 'i', 'n', 'g'};
        ASSERT_TRUE(client.write_all(ping));
        Bytes back(ping.size());
        ASSERT_TRUE(client.read_exact(back));
        EXPECT_EQ(back, ping);
    }
    EXPECT_EQ(h.own_tls("done"), 3U);
}

TEST(OwnTls, BytesThatAreNotTlsAreClosedNotRelayedToItself) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    OwnTlsHarness h;
    const auto accepted_before = h.daemon.services.stats.snapshot().connections_accepted_total;
    const int fd = connect_loopback(h.daemon.port());
    ASSERT_GE(fd, 0);
    const std::string text = "GET / HTTP/1.1\r\nHost: proxy.example.com\r\n\r\n";
    ASSERT_EQ(::send(fd, text.data(), text.size(), MSG_NOSIGNAL), static_cast<ssize_t>(text.size()));
    pollfd waiter{fd, POLLIN, 0};
    ASSERT_EQ(::poll(&waiter, 1, 5000), 1);
    std::array<std::uint8_t, 64> sink{};
    EXPECT_LE(::recv(fd, sink.data(), sink.size(), 0), 0) << "closed, nothing relayed";
    ::close(fd);
    std::this_thread::sleep_for(200ms);
    // Only the test's connection (and the flight probe's) reached the
    // listener: no masking connection back to this server.
    EXPECT_LE(h.daemon.services.stats.snapshot().connections_accepted_total - accepted_before, 2U);
    EXPECT_EQ(h.site.accepted(), 0U);
}

TEST(OwnTls, AcmeChallengeIsNotAnsweredWithTheCertificate) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    OwnTlsHarness h;
    TlsClient acme(h.daemon.port(), kTlsHost, "acme-tls/1");
    EXPECT_FALSE(acme.connected());
    EXPECT_EQ(h.own_tls("done"), 0U);
}

TEST(OwnTls, FakeTlsClientsAreUnaffected) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    OwnTlsHarness h;
    TestClient client(h.daemon.port(), secret_bytes());
    ASSERT_TRUE(client.valid());
    client.send_hello_bytes(make_client_hello(secret_bytes(), static_cast<std::uint32_t>(
                                                                  std::chrono::duration_cast<std::chrono::seconds>(
                                                                      std::chrono::system_clock::now().time_since_epoch())
                                                                      .count()),
                                              kTlsHost, 1));
    std::array<std::uint8_t, 5> header{};
    ASSERT_TRUE(recv_exact(client.fd(), header.data(), header.size(), 3000));
    EXPECT_EQ(header[0], 0x16) << "an authenticated FakeTLS hello still gets the FakeTLS ServerHello";
    EXPECT_EQ(h.own_tls("done"), 0U);
}

TEST(OwnTls, FakeTlsMirrorsTheOwnFlightOfOneRecord) {
    if (!mtdd::detail::ktls_supported()) GTEST_SKIP() << "kernel TLS unavailable (modprobe tls)";
    // Probe at once; no name may be resolved (tls_domain is this server).
    struct Hooks {
        std::atomic<int> lookups{0};
        Hooks() {
            mtdd::detail::MaskingResolveHooks hooks;
            hooks.resolve = [this](const std::string&) -> std::optional<std::string> {
                ++lookups;
                return std::nullopt;
            };
            hooks.probe_delay = 0ms;
            mtdd::detail::set_masking_resolve_hooks_for_test(std::move(hooks));
        }
        ~Hooks() { mtdd::detail::set_masking_resolve_hooks_for_test(std::nullopt); }
    } hooks;
    OwnTlsHarness h;
    // The flight probe measures this server's own TLS on loopback.
    EXPECT_TRUE(wait_for(
        [&] {
            return h.daemon.services.stats.prometheus_text().find(
                       "mtdd_masking_server_flight_records{domain=\"" + std::string(kTlsHost) + "\"} 1") !=
                   std::string::npos;
        },
        5000ms));
    EXPECT_EQ(hooks.lookups.load(), 0) << "tls_domain is never resolved: masking never dials it";
}
