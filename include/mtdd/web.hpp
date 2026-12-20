#pragma once

// WEB proxy building blocks (docs/web-proxy.md). Pure codecs without sockets:
// the shared frame format of WEB proxy protocol v1, the bridge capability,
// carrier tokens, an incremental HTTP/1.1 request parser and a WebSocket
// (RFC 6455) codec. The gateway composes them.

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace mtdd::web {

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

std::string base64(std::span<const std::uint8_t> data);
// Unpadded base64url (RFC 4648 §5).
std::string base64url(std::span<const std::uint8_t> data);
// Canonical unpadded base64url only: no padding, no whitespace, and the last
// character carries no stray bits (so one value has exactly one spelling).
std::optional<std::vector<std::uint8_t>> base64url_decode(std::string_view text);

// ---------------------------------------------------------------------------
// Shared frames (protocol v1): type:u8 | stream_id:u24 | length:u32 | payload,
// big-endian.
// ---------------------------------------------------------------------------

enum class FrameType : std::uint8_t {
    open = 0x01,
    data = 0x02,
    close = 0x03,
    window = 0x04,
    ping = 0x05,
    pong = 0x06,
    hello = 0x10,
    welcome = 0x11,
    bye = 0x1f,
};

inline constexpr std::size_t kFrameHeaderBytes = 8;
inline constexpr std::size_t kMaxFramePayload = 1U << 20;
// Largest DATA payload the relay sends.
inline constexpr std::size_t kMaxRelayData = 64U * 1024U;
// Credit every stream starts with, in each direction.
inline constexpr std::uint32_t kInitialCredit = 4U << 20;
inline constexpr std::size_t kMaxFramesPerBatch = 4096;
inline constexpr std::uint32_t kMaxStreamId = 0x00ffffffU;
inline constexpr std::size_t kMaxPingPayload = 64;

struct FrameView {
    FrameType type{FrameType::data};
    std::uint32_t stream{0};
    std::span<const std::uint8_t> payload;
};

enum class FrameStatus { ok, need_more, invalid };

// Parses one frame from the front of `input`. Checks what holds in both
// directions: a known type, the stream id rule of the type (zero for session
// frames, nonzero for stream frames), payload bounds (OPEN/CLOSE/WELCOME empty,
// DATA nonempty, WINDOW a nonzero u32, HELLO the byte 01). `consumed` is set on
// ok. Direction rules belong to the session.
FrameStatus parse_frame(std::span<const std::uint8_t> input, FrameView& out, std::size_t& consumed);

// Appends one encoded frame.
void append_frame(std::vector<std::uint8_t>& out, FrameType type, std::uint32_t stream,
                  std::span<const std::uint8_t> payload = {});
void append_window(std::vector<std::uint8_t>& out, std::uint32_t stream, std::uint32_t delta);
// Writes a frame header at `out[at..at+8)` (reserved earlier) for a payload of
// `length` bytes that follows it.
void put_frame_header(std::vector<std::uint8_t>& out, std::size_t at, FrameType type,
                      std::uint32_t stream, std::uint32_t length);

// ---------------------------------------------------------------------------
// Bridge capability (PROTOCOL.md "Bridge URL", BASE_PATH.md)
// ---------------------------------------------------------------------------

// HMAC-SHA256(secret, context): context v1 "tdesktop-web-proxy-bridge-v1\n" + host
// at the root, v2 "tdesktop-web-proxy-bridge-v2\n" + host + "\n" + base_path under
// a prefix. `secret` is the client secret: 16 bytes, or 17 starting with 0xdd.
std::array<std::uint8_t, 32> derive_capability(std::span<const std::uint8_t> secret,
                                               std::string_view host,
                                               std::string_view base_path);

// Base path syntax: '/'-separated segments [A-Za-z0-9][A-Za-z0-9_-]*, at most
// 128 characters, no leading/trailing slash. Empty = root.
bool valid_base_path(std::string_view path);

// The client-facing secret of a WEB link: hex at the root, and under a base
// path the unpadded base64url of 0x70 || secret.
std::string link_secret(std::span<const std::uint8_t> secret, bool base_path);

// ---------------------------------------------------------------------------
// Carrier tokens: 32 bytes = 16-byte nonce || first 16 bytes of
// HMAC-SHA256(key, "mtdd-web-token-v1" || 0 || nonce). The nonce is
// kind:u8 | owner:u8 | node:u16 (big-endian) | random:u96.
// ---------------------------------------------------------------------------

enum class TokenKind : std::uint8_t { bootstrap = 1, session = 2 };

struct TokenInfo {
    TokenKind kind{TokenKind::bootstrap};
    // Reactor that owns the session (stage 3); 0 until then.
    std::uint8_t owner{0};
    // web.node_id of the node that issued it (nodes of a cluster share the
    // key); 0 = a token of a node without one (these bytes were reserved).
    std::uint16_t node{0};
};

using Token = std::array<std::uint8_t, 32>;
using RandomBytes = std::function<void(std::span<std::uint8_t>)>;

class TokenSigner {
public:
    explicit TokenSigner(const std::array<std::uint8_t, 32>& key);
    ~TokenSigner();
    TokenSigner(const TokenSigner&) = delete;
    TokenSigner& operator=(const TokenSigner&) = delete;

    Token issue(TokenKind kind, std::uint8_t owner, const RandomBytes& random, std::uint16_t node = 0) const;
    // Constant-time MAC check. nullopt for a forged, altered or unknown-kind token.
    std::optional<TokenInfo> verify(std::span<const std::uint8_t> token) const;

private:
    std::array<std::uint8_t, 32> key_{};
};

// ---------------------------------------------------------------------------
// HTTP/1.1 request head
// ---------------------------------------------------------------------------

inline constexpr std::size_t kMaxRequestHead = 16U * 1024U;
inline constexpr std::size_t kMaxHeaders = 100;

struct HttpRequest {
    std::string method;
    std::string target;
    int minor{1};  // HTTP/1.<minor>
    // Header names lowercased, values without surrounding whitespace, in order.
    std::vector<std::pair<std::string, std::string>> headers;
    std::optional<std::uint64_t> content_length;
    bool chunked{false};
    bool keep_alive{true};

    // First value of `name` (lowercase), if any.
    const std::string* header(std::string_view name) const;
    std::size_t count(std::string_view name) const;
};

enum class HttpStatus { ok, need_more, invalid };

// Parses a complete request head from the front of `input` (up to and with the
// empty line). Rejects what a careful origin must: obsolete line folding,
// whitespace before the colon, control bytes, conflicting or repeated
// Content-Length, Transfer-Encoding other than exactly "chunked", both length
// headers, a request line that is not METHOD SP target SP HTTP/1.x. `consumed`
// is set on ok; on need_more the head is incomplete (bounded by kMaxRequestHead).
HttpStatus parse_request_head(std::span<const std::uint8_t> input, HttpRequest& out,
                              std::size_t& consumed);

// Request body decoder (Content-Length or chunked), incremental.
class BodyDecoder {
public:
    // `limit`: largest decoded body accepted.
    BodyDecoder(const HttpRequest& request, std::size_t limit);
    // Decodes from `input`, appending to `out`. Returns invalid on malformed
    // chunking or an oversized body; ok once the body is complete.
    HttpStatus feed(std::span<const std::uint8_t> input, std::vector<std::uint8_t>& out,
                    std::size_t& consumed);
    bool done() const { return state_ == State::done; }

private:
    enum class State { length, chunk_size, chunk_data, chunk_crlf, trailer, done };
    State state_{State::done};
    std::uint64_t remaining_{0};
    std::size_t limit_{0};
    std::size_t total_{0};
    std::string line_;
    std::size_t trailer_lines_{0};
    std::size_t trailer_bytes_{0};
};

struct HttpResponse {
    int status{200};
    std::vector<std::pair<std::string, std::string>> headers;
    std::vector<std::uint8_t> body;
    // Adds Content-Length (always) and Connection: close when not keep-alive.
    std::vector<std::uint8_t> serialize(bool keep_alive) const;
};

const char* reason_phrase(int status) noexcept;

// ---------------------------------------------------------------------------
// WebSocket (RFC 6455), server side
// ---------------------------------------------------------------------------

// Sec-WebSocket-Accept for a Sec-WebSocket-Key.
std::string websocket_accept(std::string_view key);

enum class WsOpcode : std::uint8_t {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xa,
};

struct WsMessage {
    WsOpcode opcode{WsOpcode::binary};  // binary, text, close, ping or pong
    std::vector<std::uint8_t> payload;
};

// Client-to-server frames: masked, reassembled into messages. Control frames
// may interleave a fragmented message. Errors are protocol violations (the
// caller closes with 1002/1009).
class WsReader {
public:
    explicit WsReader(std::size_t max_message);
    enum class Status { ok, need_more, invalid, too_big };
    // Consumes from `input` until one message is complete (ok) or input ends.
    Status feed(std::span<const std::uint8_t> input, WsMessage& out, std::size_t& consumed);
    std::size_t buffered_bytes() const { return header_.size() + message_.size() + control_.size(); }

private:
    std::size_t max_message_;
    std::vector<std::uint8_t> header_;
    bool in_frame_{false};
    bool fin_{false};
    WsOpcode opcode_{WsOpcode::binary};
    std::uint64_t remaining_{0};
    std::array<std::uint8_t, 4> mask_{};
    std::size_t mask_pos_{0};
    bool fragmented_{false};
    WsOpcode message_opcode_{WsOpcode::binary};
    std::vector<std::uint8_t> message_;
    std::vector<std::uint8_t> control_;
};

// Appends one unmasked server frame (FIN set).
void append_ws_frame(std::vector<std::uint8_t>& out, WsOpcode opcode,
                     std::span<const std::uint8_t> payload);
// Reserves the largest header for a binary frame at the end of `out`; the
// payload is appended after it and finish_ws_frame() then writes the real
// header, moving the payload back if the header is shorter.
std::size_t begin_ws_binary(std::vector<std::uint8_t>& out);
void finish_ws_binary(std::vector<std::uint8_t>& out, std::size_t start);

}  // namespace mtdd::web
