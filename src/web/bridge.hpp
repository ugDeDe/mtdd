#pragma once

// The bridge page: served for an authentic capability, it connects the
// Telegram app's WebView boundary (TelegramWebProxy) to a carrier of this
// gateway. Its own implementation of WEB proxy protocol v1, client side.

#include <string>
#include <string_view>

namespace mtdd::web {

struct BridgePage {
    std::string html;
    std::string csp;
};

// `bootstrap`: base64url bootstrap token; `base`: "/" or "/<base_path>/";
// `host`: the public host (for wss:); `nonce`: per-response script nonce
// (base64url); `long_poll_seconds`: how long /down may be held.
BridgePage bridge_page(std::string_view bootstrap, std::string_view base, std::string_view host,
                       std::string_view nonce, int long_poll_seconds);

// The script alone (tests run it under node).
std::string_view bridge_script();

}  // namespace mtdd::web
