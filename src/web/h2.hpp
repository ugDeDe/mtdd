#pragma once

#include "mtdd/io.hpp"
#include "mtdd/web.hpp"

#include <chrono>
#include <functional>
#include <memory>

namespace mtdd::web {

// HTTP/2 framing at the TLS edge. Every stream connects to the existing
// HTTP/1.1 gateway over a socket pair.
class H2 {
public:
    using Bytes = std::vector<std::uint8_t>;
    using Time = std::chrono::steady_clock::time_point;
    // True for a request with an authentic carrier credential (a WebSocket
    // or an upload of a session): its stream gets the wide upload window, a
    // WebSocket once the gateway accepts it with 101.
    using IsCarrier = std::function<bool(const HttpRequest&)>;
    // The token span is always empty (kept for the callers' signature).
    using Attach = std::function<bool(io::UniqueFd, Bytes, std::span<const std::uint8_t>, const HttpRequest&)>;

    H2(IsCarrier is_carrier, Attach attach, const RandomBytes& random, Time now,
       std::chrono::seconds request_timeout = std::chrono::seconds(60));
    ~H2();
    int watch_fd() const;
    bool valid() const;
    bool receive(std::span<const std::uint8_t> bytes);
    bool run(Bytes& output, bool& more);
    bool tick(Time now);

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace mtdd::web
