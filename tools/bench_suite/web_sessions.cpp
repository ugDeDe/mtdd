// Standalone benchmark. Build with build-web.sh against each version's test
// fixtures and libraries, using the same TLS client (including buffered reads).
#include "runtime_cases_web_tls.cpp"

#include <sched.h>

namespace {

bool open_web_session(std::uint16_t port, const std::string& path) {
    TlsClient client(port, kTlsHost);
    TlsResponse page, created, upgraded;
    if (!client.connected() || !client.request("GET", path, {}, {}, page) || page.status != 200) return false;
    const std::string_view html(reinterpret_cast<const char*>(page.body.data()), page.body.size());
    constexpr std::string_view prefix = "bootstrap:\"";
    const auto at = html.find(prefix);
    if (at == html.npos) return false;
    const std::string bootstrap(html.substr(at + prefix.size(), 43));
    if (!client.request("POST", "/api/v1/session", {{"Authorization", "Bearer " + bootstrap}},
                        frame_of(mtdd::web::FrameType::hello, 0, Bytes{1}), created) || created.status != 200)
        return false;
    const auto protocol = "tproxy-v2." + created.headers.at("x-session-token") + ".0";
    if (!client.request("GET", "/api/v1/ws", {{"Upgrade", "websocket"}, {"Connection", "Upgrade"},
                        {"Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ=="}, {"Sec-WebSocket-Version", "13"},
                        {"Sec-WebSocket-Protocol", protocol}}, {}, upgraded) || upgraded.status != 101)
        return false;
    std::array<std::uint8_t, 2> head{};
    if (!client.read_exact(head) || head[0] != 0x82 || head[1] >= 126) return false;
    Bytes ack(head[1]);
    if (!client.read_exact(ack) || ack.size() < 11 || ack[0] != 2) return false;
    // Send an empty v2 BATCH (seq=1, ack=0) followed by a ping as a
    // processing barrier. The pong verifies the gateway accepted the batch.
    Bytes wire{0x82, 0x93, 1, 2, 3, 4};
    for (unsigned i = 0; i < 19; ++i)
        wire.push_back(static_cast<std::uint8_t>((i == 0 || i == 8 ? 1 : 0) ^ (i % 4 + 1)));
    wire.insert(wire.end(), {0x89, 0x80, 5, 6, 7, 8});
    return client.write_all(wire) && client.read_exact(head) && head[0] == 0x8a && head[1] == 0;
}

TEST(WebSessions, ColdTls) {
    ASSERT_TRUE(mtdd::detail::ktls_supported());
    TlsHarness h(mtdd::kModeWeb);
    ASSERT_TRUE(h.active);
    cpu_set_t cpu;
    CPU_ZERO(&cpu);
    CPU_SET(2, &cpu);
    ASSERT_EQ(sched_setaffinity(h.daemon.worker_tid(), sizeof(cpu), &cpu), 0);
    const auto port = h.daemon.port();
    const auto path = "/?bridge=" + dd_capability();
    ASSERT_TRUE(open_web_session(port, path));
    constexpr unsigned clients = 6;
    constexpr unsigned per_client = 500;
    std::atomic<unsigned> ok{};
    std::vector<std::thread> threads;
    const auto start = std::chrono::steady_clock::now();
    for (unsigned i = 0; i < clients; ++i) {
        threads.emplace_back([&] {
            for (unsigned j = 0; j < per_client; ++j) {
                if (!open_web_session(port, path)) break;
                ++ok;
            }
        });
    }
    for (auto& thread : threads) thread.join();
    const double seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    ASSERT_EQ(ok.load(), clients * per_client);
    std::printf("WEB cold TLS: %u sessions, %.1f sessions/s\n", ok.load(), ok.load() / seconds);
}

} // namespace
