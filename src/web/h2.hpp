#pragma once

#include "mtdd/io.hpp"
#include "mtdd/web.hpp"

#include <chrono>
#include <functional>
#include <memory>

namespace mtdd::web {

// HTTP/2 framing at the TLS edge. A stream connects to the existing HTTP/1.1
// gateway, or to a length-prefixed web+ carrier once its token is accepted.
class H2 {
public:
    using Bytes = std::vector<std::uint8_t>;
    using Time = std::chrono::steady_clock::time_point;
    using IsCarrier = std::function<bool(const HttpRequest&)>;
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
