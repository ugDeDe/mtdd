#pragma once

// WEB proxy gateway (docs/web-proxy.md, stage 2): a plain HTTP/1.1 listener
// behind the TLS front. It serves the bridge page for an authentic
// capability, runs the HTTPS and WebSocket carriers of authenticated
// sessions, hands every logical stream to the core as a raw obfuscated2
// client (Runtime::inject_web_stream), and passes every other request to the
// decoy site unchanged. One event-loop thread.

#include "mtdd/config.hpp"
#include "mtdd/io.hpp"
#include "mtdd/runtime.hpp"
#include "mtdd/web.hpp"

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
    // Runtime::inject_web_stream.
    std::function<bool(io::UniqueFd, io::Endpoint, std::string, WebSecretMode)> inject;
    control::UserStore* users{nullptr};
    // CSPRNG for tokens and page nonces; protocol::system_random() when empty.
    RandomBytes random;
};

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
};

class Gateway {
public:
    // Binds config.web.listen and loads (or creates, mode 0600) the token key.
    Gateway(const Config& config, GatewayDeps deps);
    ~Gateway();
    Gateway(const Gateway&) = delete;
    Gateway& operator=(const Gateway&) = delete;

    void start();
    // Ends every session and joins the thread. Idempotent.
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
