#include "signaling.hpp"

#include <openssl/crypto.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <charconv>
#include <limits>

namespace mtdd::web::rtc {
namespace {

bool token(std::string_view value, std::size_t min, std::size_t max, std::string_view punctuation) {
    return value.size() >= min && value.size() <= max &&
           std::ranges::all_of(value, [punctuation](char c) {
               return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
                      (c >= 'a' && c <= 'z') || punctuation.find(c) != std::string_view::npos;
           });
}

std::optional<Fingerprint> parse_fingerprint(std::string_view value) {
    Fingerprint result{};
    if (value.size() != result.size() * 3 - 1) return std::nullopt;
    for (std::size_t i = 0; i < result.size(); ++i) {
        const char* first = value.data() + 3 * i;
        if (i != 0 && first[-1] != ':') return std::nullopt;
        const auto [end, error] = std::from_chars(first, first + 2, result[i], 16);
        if (error != std::errc{} || end != first + 2) return std::nullopt;
    }
    return result;
}

constexpr std::uint32_t kMagic = 0x2112a442;
constexpr std::uint16_t kIntegrity = 0x0008;
constexpr std::uint16_t kFingerprint = 0x8028;
constexpr std::size_t kHeader = 20;

std::uint16_t read16(std::span<const std::uint8_t> value, std::size_t pos) {
    return static_cast<std::uint16_t>((value[pos] << 8) | value[pos + 1]);
}

std::uint32_t read32(std::span<const std::uint8_t> value, std::size_t pos) {
    return (static_cast<std::uint32_t>(read16(value, pos)) << 16) | read16(value, pos + 2);
}

void append16(std::vector<std::uint8_t>& value, std::uint16_t word) {
    value.push_back(static_cast<std::uint8_t>(word >> 8));
    value.push_back(static_cast<std::uint8_t>(word));
}

void append32(std::vector<std::uint8_t>& value, std::uint32_t word) {
    append16(value, static_cast<std::uint16_t>(word >> 16));
    append16(value, static_cast<std::uint16_t>(word));
}

void set_length(std::vector<std::uint8_t>& header, std::size_t size) {
    header[2] = static_cast<std::uint8_t>(size >> 8);
    header[3] = static_cast<std::uint8_t>(size);
}

std::uint32_t crc(std::span<const std::uint8_t> bytes) {
    std::uint32_t state = 0xffffffff;
    for (const auto byte : bytes) {
        state ^= byte;
        for (int bit = 0; bit < 8; ++bit) state = (state >> 1) ^ (0xedb88320U & (0U - (state & 1U)));
    }
    return ~state ^ 0x5354554eU;
}

using Mac = std::array<unsigned char, 20>;
std::optional<Mac> mac(std::span<const std::uint8_t> bytes, std::string_view password) {
    Mac digest{};
    unsigned size = 0;
    if (password.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()) ||
        !HMAC(EVP_sha1(), password.data(), static_cast<int>(password.size()), bytes.data(),
              bytes.size(), digest.data(), &size) || size != digest.size()) return std::nullopt;
    return digest;
}

}  // namespace

std::optional<Offer> parse_offer(std::string_view sdp) {
    if (sdp.empty() || sdp.size() > kMaxOffer || sdp.find('\0') != std::string_view::npos) return std::nullopt;
    Offer offer{};
    std::string_view password, group;
    bool application = false;
    bool media_ufrag = false;
    bool actpass = false;
    bool fingerprint = false;
    while (!sdp.empty()) {
        const auto newline = sdp.find('\n');
        auto line = sdp.substr(0, newline);
        sdp = newline == std::string_view::npos ? std::string_view{} : sdp.substr(newline + 1);
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line.find('\r') != std::string_view::npos) return std::nullopt;
        if (line.starts_with("m=")) {
            if (application || !line.starts_with("m=application ") ||
                !line.ends_with(" UDP/DTLS/SCTP webrtc-datachannel")) return std::nullopt;
            application = true;
        } else if (line.starts_with("a=mid:")) {
            if (!application || !offer.mid.empty()) return std::nullopt;
            offer.mid = line.substr(6);
        } else if (line.starts_with("a=group:BUNDLE ")) {
            group = line.substr(15);
        } else if (line.starts_with("a=ice-ufrag:")) {
            const auto value = line.substr(12);
            if (application) {
                if (media_ufrag && offer.ufrag != value) return std::nullopt;
                media_ufrag = true;
            } else if (!offer.ufrag.empty() && offer.ufrag != value) {
                return std::nullopt;
            }
            offer.ufrag = value;
        } else if (line.starts_with("a=ice-pwd:")) {
            password = line.substr(10);
        } else if (line.starts_with("a=setup:")) {
            actpass = line == "a=setup:actpass";
        } else if (line.starts_with("a=fingerprint:sha-256 ")) {
            const auto digest = parse_fingerprint(line.substr(22));
            if (!digest || (fingerprint && offer.fingerprint != *digest)) return std::nullopt;
            offer.fingerprint = *digest;
            fingerprint = true;
        } else if (line.starts_with("a=sctp-port:")) {
            if (!application || offer.port != 0) return std::nullopt;
            const auto value = line.substr(12);
            const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), offer.port);
            if (error != std::errc{} || end != value.data() + value.size() || offer.port == 0) return std::nullopt;
        } else if (line == "a=ice-lite") {
            return std::nullopt;
        }
    }
    if (!application || !actpass || !fingerprint || !offer.port ||
        !token(offer.mid, 1, 64, "-_.") || !token(offer.ufrag, 4, 256, "+/") ||
        !token(password, 22, 256, "+/") || (!group.empty() && group != offer.mid)) return std::nullopt;
    offer.bundled = !group.empty();
    return offer;
}

std::string make_answer(const Offer& offer, std::string_view ip, std::span<const std::uint16_t> ports,
                        std::string_view ufrag, std::string_view password, const Fingerprint& fingerprint) {
    const auto port_text = std::to_string(ports.empty() ? 9 : ports.front());
    std::string result = "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nt=0 0\r\na=ice-lite\r\n";
    if (offer.bundled) result += "a=group:BUNDLE " + offer.mid + "\r\n";
    result += "m=application " + port_text + " UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 ";
    result += ip;
    result += "\r\na=mid:" + offer.mid + "\r\na=ice-ufrag:";
    result += ufrag;
    result += "\r\na=ice-pwd:";
    result += password;
    result += "\r\na=setup:passive\r\na=sctp-port:5000\r\na=max-message-size:65536\r\n"
              "a=fingerprint:sha-256 ";
    constexpr std::string_view hex = "0123456789ABCDEF";
    for (const auto byte : fingerprint) {
        if (result.back() != ' ') result += ':';
        result += hex[byte >> 4];
        result += hex[byte & 15];
    }
    result += "\r\n";
    // Host candidates (RFC 8445, 5.1.2): type preference 126, local
    // preference falling with the order of web.rtc_listen.
    for (std::size_t i = 0; i < ports.size(); ++i) {
        const std::uint32_t priority = (126U << 24) | ((65535U - static_cast<std::uint32_t>(i)) << 8) | 255U;
        result += "a=candidate:" + std::to_string(i + 1) + " 1 UDP " + std::to_string(priority) + " ";
        result += ip;
        result += " " + std::to_string(ports[i]) + " typ host\r\n";
    }
    result += "a=end-of-candidates\r\n";
    return result;
}

std::optional<Binding> parse_binding(std::span<const std::uint8_t> packet) {
    if (packet.size() < kHeader || read16(packet, 0) != 0x0001 ||
        read16(packet, 2) != packet.size() - kHeader || read32(packet, 4) != kMagic) return std::nullopt;
    Binding result{};
    for (std::size_t at = kHeader; at + 4 <= packet.size();) {
        const auto type = read16(packet, at);
        const auto length = read16(packet, at + 2);
        const auto next = at + 4 + ((static_cast<std::size_t>(length) + 3) & ~std::size_t{3});
        if (next > packet.size()) return std::nullopt;
        if (type == kFingerprint) {
            if (length != 4 || next != packet.size() || !result.integrity_offset || result.username.empty() ||
                read32(packet, at + 4) != crc(packet.first(at))) return std::nullopt;
            return result;
        }
        if (result.integrity_offset) {
            // RFC 8489 allows attributes (such as MESSAGE-INTEGRITY-SHA256, 0x001c)
            // between MESSAGE-INTEGRITY and FINGERPRINT; ignore them while forbidding
            // duplicate integrity or unauthenticated ICE attributes after integrity.
            if (type == kIntegrity || type == 0x0006 || type == 0x0025) return std::nullopt;
            at = next;
            continue;
        }
        if (type == kIntegrity) {
            if (length != Mac{}.size()) return std::nullopt;
            result.integrity_offset = at;
        } else if (type == 0x0006) {
            if (!result.username.empty() || length == 0 || length > 513) return std::nullopt;
            result.username = {reinterpret_cast<const char*>(packet.data() + at + 4), length};
        } else if (type == 0x0025) {
            if (length != 0 || result.nominated) return std::nullopt;
            result.nominated = true;
        }
        at = next;
    }
    return std::nullopt;
}

bool authenticate(std::span<const std::uint8_t> packet, const Binding& request, std::string_view password) {
    const auto offset = request.integrity_offset;
    if (offset < kHeader || offset > packet.size() || packet.size() - offset < 4 + Mac{}.size()) return false;
    std::vector<std::uint8_t> signed_bytes(packet.begin(), packet.first(offset).end());
    set_length(signed_bytes, offset - kHeader + 4 + Mac{}.size());
    const auto digest = mac(signed_bytes, password);
    return digest && CRYPTO_memcmp(digest->data(), packet.data() + offset + 4, digest->size()) == 0;
}

std::vector<std::uint8_t> binding_response(std::span<const std::uint8_t> request,
                                           std::uint32_t ip, std::uint16_t port, std::string_view password) {
    if (request.size() < kHeader) return {};
    std::vector<std::uint8_t> response(request.begin(), request.first(kHeader).end());
    response[0] = 0x01;
    response[1] = 0x01;
    append16(response, 0x0020);
    append16(response, 8);
    append16(response, 1);
    append16(response, static_cast<std::uint16_t>(port ^ (kMagic >> 16)));
    append32(response, ip ^ kMagic);
    set_length(response, 12 + 24);
    const auto digest = mac(response, password);
    if (!digest) return {};
    append16(response, kIntegrity);
    append16(response, static_cast<std::uint16_t>(digest->size()));
    response.insert(response.end(), digest->begin(), digest->end());
    set_length(response, 12 + 24 + 8);
    const auto fingerprint = crc(response);
    append16(response, kFingerprint);
    append16(response, 4);
    append32(response, fingerprint);
    return response;
}

}  // namespace mtdd::web::rtc
