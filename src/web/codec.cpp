// WEB proxy codecs: base64, shared frames, capability, carrier tokens.

#include "mtdd/web.hpp"

#include "mtdd/protocol.hpp"

#include <openssl/crypto.h>

#include <algorithm>

namespace mtdd::web {

namespace {

constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
constexpr char kUrlAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string encode(std::span<const std::uint8_t> data, const char* alphabet, bool pad) {
    std::string out;
    out.reserve((data.size() + 2) / 3 * 4);
    std::size_t i = 0;
    for (; i + 3 <= data.size(); i += 3) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8) | data[i + 2];
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(alphabet[(v >> 6) & 63]);
        out.push_back(alphabet[v & 63]);
    }
    const std::size_t rest = data.size() - i;
    if (rest == 1) {
        const std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16;
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        if (pad) out.append("==");
    } else if (rest == 2) {
        const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16) |
                                (static_cast<std::uint32_t>(data[i + 1]) << 8);
        out.push_back(alphabet[(v >> 18) & 63]);
        out.push_back(alphabet[(v >> 12) & 63]);
        out.push_back(alphabet[(v >> 6) & 63]);
        if (pad) out.push_back('=');
    }
    return out;
}

int url_value(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

std::uint32_t be32(std::span<const std::uint8_t> b, std::size_t at) noexcept {
    return (static_cast<std::uint32_t>(b[at]) << 24) | (static_cast<std::uint32_t>(b[at + 1]) << 16) |
           (static_cast<std::uint32_t>(b[at + 2]) << 8) | b[at + 3];
}

bool stream_frame(FrameType type) noexcept {
    return type == FrameType::open || type == FrameType::data || type == FrameType::close ||
           type == FrameType::window;
}

constexpr std::string_view kTokenLabel{"mtdd-web-token-v1\0", 18};

}  // namespace

std::string base64(std::span<const std::uint8_t> data) { return encode(data, kAlphabet, true); }

std::string base64url(std::span<const std::uint8_t> data) {
    return encode(data, kUrlAlphabet, false);
}

std::optional<std::vector<std::uint8_t>> base64url_decode(std::string_view text) {
    if (text.size() % 4 == 1) return std::nullopt;
    std::vector<std::uint8_t> out;
    out.reserve(text.size() * 3 / 4);
    std::uint32_t acc = 0;
    int bits = 0;
    for (const char c : text) {
        const int v = url_value(c);
        if (v < 0) return std::nullopt;
        acc = (acc << 6) | static_cast<std::uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<std::uint8_t>(acc >> bits));
            acc &= (1U << bits) - 1U;
        }
    }
    // Leftover bits must be zero: otherwise two spellings decode alike.
    if (acc != 0) return std::nullopt;
    return out;
}

FrameStatus parse_frame(std::span<const std::uint8_t> input, FrameView& out, std::size_t& consumed) {
    if (input.size() < kFrameHeaderBytes) return FrameStatus::need_more;
    const std::uint32_t first = be32(input, 0);
    const auto raw_type = static_cast<std::uint8_t>(first >> 24);
    const std::uint32_t stream = first & kMaxStreamId;
    const std::uint32_t length = be32(input, 4);
    FrameType type{};
    switch (raw_type) {
        case 0x01: case 0x02: case 0x03: case 0x04: case 0x05: case 0x06:
        case 0x10: case 0x11: case 0x1f:
            type = static_cast<FrameType>(raw_type);
            break;
        default:
            return FrameStatus::invalid;
    }
    if (length > kMaxFramePayload) return FrameStatus::invalid;
    if (stream_frame(type) != (stream != 0)) return FrameStatus::invalid;
    switch (type) {
        case FrameType::open:
        case FrameType::close:
        case FrameType::welcome:
            if (length != 0) return FrameStatus::invalid;
            break;
        case FrameType::data:
            if (length == 0) return FrameStatus::invalid;
            break;
        case FrameType::window:
            if (length != 4) return FrameStatus::invalid;
            break;
        case FrameType::hello:
            if (length != 1) return FrameStatus::invalid;
            break;
        case FrameType::ping:
        case FrameType::pong:
        case FrameType::bye:
            if (length > kMaxPingPayload) return FrameStatus::invalid;
            break;
    }
    if (input.size() - kFrameHeaderBytes < length) return FrameStatus::need_more;
    const auto payload = input.subspan(kFrameHeaderBytes, length);
    if (type == FrameType::window && be32(payload, 0) == 0) return FrameStatus::invalid;
    if (type == FrameType::hello && payload[0] != 0x01) return FrameStatus::invalid;
    out.type = type;
    out.stream = stream;
    out.payload = payload;
    consumed = kFrameHeaderBytes + length;
    return FrameStatus::ok;
}

void put_frame_header(std::vector<std::uint8_t>& out, std::size_t at, FrameType type,
                      std::uint32_t stream, std::uint32_t length) {
    const std::uint32_t first = (static_cast<std::uint32_t>(type) << 24) | (stream & kMaxStreamId);
    out[at] = static_cast<std::uint8_t>(first >> 24);
    out[at + 1] = static_cast<std::uint8_t>(first >> 16);
    out[at + 2] = static_cast<std::uint8_t>(first >> 8);
    out[at + 3] = static_cast<std::uint8_t>(first);
    out[at + 4] = static_cast<std::uint8_t>(length >> 24);
    out[at + 5] = static_cast<std::uint8_t>(length >> 16);
    out[at + 6] = static_cast<std::uint8_t>(length >> 8);
    out[at + 7] = static_cast<std::uint8_t>(length);
}

void append_frame(std::vector<std::uint8_t>& out, FrameType type, std::uint32_t stream,
                  std::span<const std::uint8_t> payload) {
    const std::size_t at = out.size();
    out.resize(at + kFrameHeaderBytes);
    put_frame_header(out, at, type, stream, static_cast<std::uint32_t>(payload.size()));
    out.insert(out.end(), payload.begin(), payload.end());
}

void append_window(std::vector<std::uint8_t>& out, std::uint32_t stream, std::uint32_t delta) {
    const std::array<std::uint8_t, 4> payload{
        static_cast<std::uint8_t>(delta >> 24), static_cast<std::uint8_t>(delta >> 16),
        static_cast<std::uint8_t>(delta >> 8), static_cast<std::uint8_t>(delta)};
    append_frame(out, FrameType::window, stream, payload);
}

std::array<std::uint8_t, 32> derive_capability(std::span<const std::uint8_t> secret,
                                               std::string_view host,
                                               std::string_view base_path) {
    std::string context = base_path.empty() ? "tdesktop-web-proxy-bridge-v1\n"
                                            : "tdesktop-web-proxy-bridge-v2\n";
    context.append(host);
    if (!base_path.empty()) {
        context.push_back('\n');
        context.append(base_path);
    }
    return protocol::crypto::hmac_sha256(
        secret, std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(context.data()),
                                              context.size()));
}

bool valid_base_path(std::string_view path) {
    if (path.empty()) return true;
    if (path.size() > 128) return false;
    bool segment_start = true;
    for (const char c : path) {
        const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (c == '/') {
            if (segment_start) return false;  // empty segment or leading slash
            segment_start = true;
            continue;
        }
        if (segment_start) {
            if (!alnum) return false;
            segment_start = false;
        } else if (!alnum && c != '_' && c != '-') {
            return false;
        }
    }
    return !segment_start;  // no trailing slash
}

std::string link_secret(std::span<const std::uint8_t> secret, bool base_path) {
    if (!base_path) {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        for (const auto b : secret) {
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 15]);
        }
        return out;
    }
    std::vector<std::uint8_t> marked{0x70};
    marked.insert(marked.end(), secret.begin(), secret.end());
    return base64url(marked);
}

TokenSigner::TokenSigner(const std::array<std::uint8_t, 32>& key) : key_(key) {}

TokenSigner::~TokenSigner() { protocol::crypto::secure_zero(key_); }

namespace {

std::array<std::uint8_t, 32> token_mac(const std::array<std::uint8_t, 32>& key,
                                       std::span<const std::uint8_t> nonce) {
    std::array<std::uint8_t, 34> input{};
    std::copy(kTokenLabel.begin(), kTokenLabel.end(), input.begin());
    std::copy_n(nonce.begin(), std::min<std::size_t>(nonce.size(), 16), input.begin() + kTokenLabel.size());
    return protocol::crypto::hmac_sha256(key, input);
}

}  // namespace

Token TokenSigner::issue(TokenKind kind, std::uint8_t owner, const RandomBytes& random, std::uint16_t node) const {
    Token token{};
    token[0] = static_cast<std::uint8_t>(kind);
    token[1] = owner;
    token[2] = static_cast<std::uint8_t>(node >> 8);
    token[3] = static_cast<std::uint8_t>(node);
    random(std::span<std::uint8_t>(token).subspan(4, 12));
    const auto mac = token_mac(key_, std::span<const std::uint8_t>(token).first(16));
    std::copy_n(mac.begin(), 16, token.begin() + 16);
    return token;
}

std::optional<TokenInfo> TokenSigner::verify(std::span<const std::uint8_t> token) const {
    if (token.size() != 32) return std::nullopt;
    const auto mac = token_mac(key_, token.first(16));
    if (CRYPTO_memcmp(mac.data(), token.data() + 16, 16) != 0) return std::nullopt;
    if (token[0] != static_cast<std::uint8_t>(TokenKind::bootstrap) &&
        token[0] != static_cast<std::uint8_t>(TokenKind::session)) {
        return std::nullopt;
    }
    return TokenInfo{static_cast<TokenKind>(token[0]), token[1],
                     static_cast<std::uint16_t>((token[2] << 8) | token[3])};
}

}  // namespace mtdd::web
