#pragma once

// Connection modes a server offers (config "modes") and a user may use
// (user policy "modes"): bits of one byte, named in JSON as "ee", "dd" and
// "web".
//
//   ee   FakeTLS: the client's obfuscated2 stream inside TLS-looking records
//        (tg://proxy links with an ee secret).
//   dd   plain obfuscated2 with the secure (padded intermediate) transport
//        (tg://proxy links with a dd secret). No TLS look: easy for DPI to
//        spot, for networks that do not filter.
//   web  the WEB proxy: Telegram's WEB proxy type over HTTPS or WebSocket to
//        an ordinary site (tg://webproxy links).

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mtdd {

inline constexpr std::uint8_t kModeEe = 1;
inline constexpr std::uint8_t kModeDd = 2;
inline constexpr std::uint8_t kModeWeb = 4;
inline constexpr std::uint8_t kModeAll = kModeEe | kModeDd | kModeWeb;

inline constexpr std::array<std::pair<std::string_view, std::uint8_t>, 3> kModeNames{
    {{"ee", kModeEe}, {"dd", kModeDd}, {"web", kModeWeb}}};

inline std::optional<std::uint8_t> mode_bit(std::string_view name) noexcept {
    for (const auto& [text, bit] : kModeNames) {
        if (text == name) return bit;
    }
    return std::nullopt;
}

// Names of the set bits, in the order ee, dd, web.
inline std::vector<std::string> mode_names(std::uint8_t modes) {
    std::vector<std::string> out;
    for (const auto& [text, bit] : kModeNames) {
        if ((modes & bit) != 0) out.emplace_back(text);
    }
    return out;
}

// A list of names to bits: empty, unknown or repeated names give nullopt.
template <typename Strings>
std::optional<std::uint8_t> parse_mode_names(const Strings& names) {
    std::uint8_t modes = 0;
    for (const auto& name : names) {
        const auto bit = mode_bit(name);
        if (!bit || (modes & *bit) != 0) return std::nullopt;
        modes = static_cast<std::uint8_t>(modes | *bit);
    }
    if (modes == 0) return std::nullopt;
    return modes;
}

// What a user may use: the server's modes, narrowed by the user's own list
// (0 = no list of its own).
inline constexpr std::uint8_t user_modes(std::uint8_t server, std::uint8_t user) noexcept {
    return static_cast<std::uint8_t>(server & (user == 0 ? kModeAll : user));
}

}  // namespace mtdd
