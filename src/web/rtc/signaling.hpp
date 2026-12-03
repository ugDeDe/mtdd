#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace mtdd::web::rtc {

using Fingerprint = std::array<std::uint8_t, 32>;
inline constexpr std::size_t kMaxOffer = 16 * 1024;
inline constexpr std::size_t kMaxMessage = 65536;

struct Offer {
    std::string ufrag;
    std::string mid;
    Fingerprint fingerprint;
    std::uint16_t port;
    bool bundled;
};

std::optional<Offer> parse_offer(std::string_view sdp);
// One host candidate per port, the first preferred (it is also the m= port).
std::string make_answer(const Offer& offer, std::string_view ip, std::span<const std::uint16_t> ports,
                        std::string_view ufrag, std::string_view password,
                        const Fingerprint& fingerprint);

struct Binding {
    std::string_view username;
    std::size_t integrity_offset;
    bool nominated;
};

std::optional<Binding> parse_binding(std::span<const std::uint8_t> packet);
bool authenticate(std::span<const std::uint8_t> packet, const Binding& request, std::string_view password);
std::vector<std::uint8_t> binding_response(std::span<const std::uint8_t> request,
                                           std::uint32_t ip, std::uint16_t port,
                                           std::string_view password);

}  // namespace mtdd::web::rtc
