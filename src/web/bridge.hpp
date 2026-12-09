#pragma once

// The bridge page connects TelegramWebProxy or the Desktop MessagePort to
// a gateway carrier. It is served only for an authentic capability.

#include <cstdint>
#include <string>
#include <string_view>

namespace mtdd::web {

struct BridgePage {
    std::string html;
    std::string csp;
};

// What the page needs from web.* besides its tokens.
struct BridgeOptions {
    int long_poll_seconds{25};  // how long /down may be held
    // WebSocket rotation ranges (0 = off), see WebConfig.
    std::uint64_t rotate_kib_min{0}, rotate_kib_max{0};
    std::uint64_t rotate_seconds_min{0}, rotate_seconds_max{0};
    std::uint64_t pad_bucket_max{0};  // 0 = no padding
    std::uint64_t coalesce_ms{0};     // 0 = send at once
    std::uint64_t stall_seconds{0};   // 0 = only the silence watchdog
    std::uint64_t stall_rotate_seconds_min{0}, stall_rotate_seconds_max{0};  // 0 = off
    // Striping (0 = off): sockets kept open, per-socket volume range (KiB),
    // how long a batch may wait for its ack before its socket counts as
    // frozen (ms).
    std::uint64_t stripes{0};
    std::uint64_t stripe_kib_min{0}, stripe_kib_max{0};
    std::uint64_t stripe_resend_ms{0};
    bool rtc{false};
    // rtc_return_ms: the first wait after a working channel ends.
    std::int64_t rtc_delay_ms{0}, rtc_probe_ms{0}, rtc_retry_ms{0}, rtc_return_ms{0};
    std::uint64_t rtc_attempts{0};
    bool rtc_fallback{false};    // WebRTC only after the WebSocket path froze or dropped
    bool https_fallback{true};   // HTTPS when no WebSocket opens
    // With https_fallback: new WebSockets that failed in a row (no progress)
    // before a v2 session goes on over HTTPS; 0: never.
    std::uint32_t https_resume_tries{3};
    // The first TCP carrier (web.carrier): "websocket" or "https". Also
    // declared the way the reference tproxy-server page does, for
    // third-party clients that read the page instead of running it.
    std::string carrier{"websocket"};
};

// `bootstrap`: base64url bootstrap token; `base`: "/" or "/<base_path>/";
// `host`: the public host (for wss:); `nonce`: per-response script nonce
// (base64url).
BridgePage bridge_page(std::string_view bootstrap, std::string_view base, std::string_view host,
                       std::string_view nonce, const BridgeOptions& options);

// The script alone (tests run it under node).
std::string_view bridge_script();

}  // namespace mtdd::web
