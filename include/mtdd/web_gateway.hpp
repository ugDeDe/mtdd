#pragma once

// WEB proxy gateway (docs/web-proxy.md, stage 2): a plain HTTP/1.1 listener
// behind the TLS front. It serves the bridge page for an authentic
// capability, runs the HTTPS and WebSocket carriers of authenticated
// sessions, hands every logical stream to the core as a socketless raw
// obfuscated2 client (Runtime::open_web_stream), and passes every other
// request to the decoy site unchanged. Its event loops run on the reactors
// (driver()): loop i on reactor i, no threads of its own.

#include "mtdd/config.hpp"
#include "mtdd/io.hpp"
#include "mtdd/runtime.hpp"
#include "mtdd/web.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace mtdd {
namespace control {
class UserStore;
}

namespace web {

struct GatewayDeps {
    // Runtime::open_web_stream, called on loop `index`'s reactor.
    std::function<WebStream*(std::size_t index, WebStreamPort&, io::Endpoint, std::string, WebSecretMode)> open;
    // Event loops: Runtime::worker_count(); 0 = config.workers (or the cores).
    std::size_t loops{0};
    control::UserStore* users{nullptr};
    // CSPRNG for tokens and page nonces; protocol::system_random() when empty.
    RandomBytes random;
};

// Why a session ended.
enum class SessionEnd : std::uint8_t {
    ws_closed,        // the client closed its WebSocket (close frame or EOF)
    ws_error,         // the WebSocket failed (reset, write error)
    ws_ping_timeout,  // no answer to a ping for a second idle period
    ws_protocol,      // a malformed WebSocket frame or message
    deleted,          // DELETE /session (the bridge ended it)
    https_idle,       // no HTTPS request within web.reconnect_grace
                      // (a v2 session that got no new WebSocket in time counts
                      // as the way its last WebSocket ended)
    revoked,          // the user was disabled, deleted or rotated
    protocol_error,   // bad relay frames, sequence or cursor
    shutdown,
    ws_stalled,       // sent data unacknowledged for web.stall: a frozen path
    count
};
inline constexpr std::array<const char*, static_cast<std::size_t>(SessionEnd::count)> kSessionEndNames{
    "ws_closed", "ws_error", "ws_ping_timeout", "ws_protocol", "deleted",
    "https_idle", "revoked", "protocol_error", "shutdown", "ws_stalled"};

// Why an authentic credential got the local 404.
enum class Miss : std::uint8_t {
    session_gone,     // a session token whose session has ended
    bootstrap_spent,  // a bootstrap already used, expired or unknown
    ws_taken,         // a second WebSocket for one session
    bad_request,      // wrong method, path, query or body
    leak,             // a credential in a request bound for the site
    count
};
inline constexpr std::array<const char*, static_cast<std::size_t>(Miss::count)> kMissNames{
    "session_gone", "bootstrap_spent", "ws_taken", "bad_request", "leak"};

struct GatewayCounters {
    std::uint64_t bridge_pages{0};
    std::uint64_t sessions_created{0};
    std::uint64_t sessions_live{0};
    std::uint64_t sessions_websocket{0};
    std::uint64_t streams_live{0};
    std::uint64_t decoy_requests{0};
    std::uint64_t local_404{0};
    std::uint64_t stream_refused{0};
    std::uint64_t native_tls{0};  // connections adopted from the native TLS front
    std::uint64_t handoffs{0};    // requests moved to the event loop owning their token
    std::uint64_t ws_resumes{0};  // v2 sessions continued on a new WebSocket after a loss
    std::uint64_t ws_rotations{0};  // v2 WebSockets replaced as planned (web.rotate_*)
    std::uint64_t stalled{0};       // carrier sockets dropped as frozen (web.stall)
    std::array<std::uint64_t, static_cast<std::size_t>(SessionEnd::count)> session_ends{};
    std::array<std::uint64_t, static_cast<std::size_t>(Miss::count)> misses{};
};

// One frozen-path check of a carrier socket (TCP_INFO fields). The kernel
// is backing off (retransmitting data, or probing a zero window, where
// nothing counts as unacknowledged) and no ACK came within the last second:
// `since` starts (or keeps) the stall; anything else clears it. True once
// the stall has lasted `stall`. A live peer answers retransmissions and
// window probes alike, so backoff with no ACK means it cannot be reached.
struct TcpProgress {
    std::uint32_t backoff{0};      // tcpi_backoff
    std::uint32_t last_ack_ms{0};  // tcpi_last_ack_recv
};
bool stall_step(const TcpProgress& progress, std::chrono::steady_clock::time_point now,
                std::chrono::steady_clock::time_point& since, std::chrono::seconds stall);

class Gateway {
public:
    // Binds config.web.listen and loads (or creates, mode 0600) the token key.
    Gateway(const Config& config, GatewayDeps deps);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    // For Runtime::set_web_driver (before the reactors run).
    WebLoopDriver driver();
    // Refuses new connections; each loop ends its sessions when its reactor
    // ends (WebLoopDriver::stop). Destroy the gateway only after the
    // reactors have stopped. Idempotent.
    void stop() noexcept;
    std::uint16_t port() const noexcept;
    GatewayCounters counters() const;
    // Thread-safe. Takes a client connection whose TLS already runs in the
    // kernel (native TLS front): plain HTTP from `peer`, the real client.
    void adopt(io::UniqueFd fd, io::Endpoint peer);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace web
}  // namespace mtdd
