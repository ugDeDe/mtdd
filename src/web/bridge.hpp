#pragma once

// The bridge page: served for an authentic capability, it connects the
// Telegram app's WebView boundary (TelegramWebProxy) to a carrier of this
// gateway. Its own implementation of WEB proxy protocol v1, client side.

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
};

// `bootstrap`: base64url bootstrap token; `base`: "/" or "/<base_path>/";
// `host`: the public host (for wss:); `nonce`: per-response script nonce
// (base64url).
BridgePage bridge_page(std::string_view bootstrap, std::string_view base, std::string_view host,
                       std::string_view nonce, const BridgeOptions& options);

// The script alone (tests run it under node).
std::string_view bridge_script();

}  // namespace mtdd::web
