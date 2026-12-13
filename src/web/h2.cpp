#include "h2.hpp"

#include "send_buffer.hpp"

#include <nghttp2/nghttp2.h>
#include <sys/epoll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>
#include <unordered_map>

namespace mtdd::web {
namespace {

using Bytes = H2::Bytes;
using Headers = decltype(HttpRequest::headers);
using Fd = io::UniqueFd;
using namespace std::chrono_literals;

constexpr std::size_t kFirstMessage = 16U * 1024U;
constexpr std::size_t kQueue = 64U * 1024U;
// A multiplexed upload needs more credit per round trip than an ordinary
// request. Give it only to an authenticated carrier, keeping backpressure
// from the bridge and the normal connection-wide SETTINGS. nghttp2 returns
// credit once half the window is consumed, so the upload runs at about
// window/2 per round trip: 512 KiB capped it near 2 MiB/s at 70 ms.
constexpr std::int32_t kCarrierUploadWindow = 4 * 1024 * 1024;
constexpr std::uint32_t kStreams = 128;
constexpr auto kKeepalive = 75s;
constexpr auto kRequestTimeout = 60s;

void append(Bytes& to, std::string_view value) {
    to.insert(to.end(), value.begin(), value.end());
}

void consume(Bytes& bytes, std::size_t count) {
    bytes.erase(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(count));
}

bool hop_header(std::string_view name) {
    return name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
           name == "transfer-encoding" || name == "upgrade" || name == "trailer" || name == "te";
}

bool h1_tchar(char c) noexcept {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
        case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

char h1_lower(char c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

std::string h1_lowered(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = h1_lower(c);
    return out;
}

bool h1_iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (h1_lower(a[i]) != h1_lower(b[i])) return false;
    }
    return true;
}

std::string_view h1_trim(std::string_view text) noexcept {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

bool parse_response_headers(std::string_view head, HttpRequest& out) {
    for (std::size_t i = 0; i < head.size(); ++i) {
        const char c = head[i];
        if (c == '\r') {
            if (i + 1 >= head.size() || head[i + 1] != '\n') return false;
            continue;
        }
        if (c == '\n') {
            if (i == 0 || head[i - 1] != '\r') return false;
            continue;
        }
        const auto u = static_cast<unsigned char>(c);
        if ((u < 0x20 && c != '\t') || u == 0x7f) return false;
    }
    while (!head.empty()) {
        const auto eol = head.find("\r\n");
        if (eol == std::string_view::npos) return false;
        const auto line = head.substr(0, eol);
        head.remove_prefix(eol + 2);
        if (line.empty()) break;
        if (line.front() == ' ' || line.front() == '\t') return false;  // obs-fold
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0) return false;
        const auto name = line.substr(0, colon);
        if (!std::all_of(name.begin(), name.end(), h1_tchar)) return false;
        if (out.headers.size() >= kMaxHeaders) return false;
        out.headers.emplace_back(h1_lowered(name), std::string(h1_trim(line.substr(colon + 1))));
    }
    const auto te_count = out.count("transfer-encoding");
    const auto cl_count = out.count("content-length");
    if (te_count > 1 || cl_count > 1 || (te_count && cl_count)) return false;
    if (te_count) {
        if (!h1_iequals(*out.header("transfer-encoding"), "chunked")) return false;
        out.chunked = true;
    }
    if (cl_count) {
        const auto& value = *out.header("content-length");
        std::uint64_t length = 0;
        const auto parsed = std::from_chars(value.data(), value.data() + value.size(), length);
        if (value.empty() || parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size()) return false;
        out.content_length = length;
    }
    return true;
}

bool connection_option(const HttpRequest& head, std::string_view name) {
    for (const auto& [key, value] : head.headers) {
        if (key != "connection") continue;
        std::string_view options = value;
        while (!options.empty()) {
            const auto comma = options.find(',');
            auto option = options.substr(0, comma);
            while (!option.empty() && (option.front() == ' ' || option.front() == '\t')) option.remove_prefix(1);
            while (!option.empty() && (option.back() == ' ' || option.back() == '\t')) option.remove_suffix(1);
            if (std::ranges::equal(option, name, [](unsigned char a, unsigned char b) {
                    return std::tolower(a) == b;
                })) return true;
            if (comma == options.npos) break;
            options.remove_prefix(comma + 1);
        }
    }
    return false;
}

Bytes request_head(const HttpRequest& request, std::string_view upgrade_key, bool chunked) {
    const bool websocket = !upgrade_key.empty();
    Bytes out;
    append(out, websocket ? "GET" : request.method);
    append(out, " ");
    append(out, request.target);
    append(out, " HTTP/1.1\r\n");
    for (const auto& [name, value] : request.headers) {
        if (hop_header(name) ||
            (websocket && (name == "content-length" || name == "sec-websocket-key" ||
                           name == "sec-websocket-accept"))) continue;
        append(out, name);
        append(out, ": ");
        append(out, value);
        append(out, "\r\n");
    }
    if (websocket) {
        append(out, "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ");
        append(out, upgrade_key);
        append(out, "\r\n");
    } else {
        append(out, "Connection: close\r\n");
        if (chunked) append(out, "Transfer-Encoding: chunked\r\n");
    }
    append(out, "\r\n");
    return out;
}

nghttp2_nv header(std::string_view name, std::string_view value) {
    return {reinterpret_cast<std::uint8_t*>(const_cast<char*>(name.data())),
            reinterpret_cast<std::uint8_t*>(const_cast<char*>(value.data())),
            name.size(), value.size(), NGHTTP2_NV_FLAG_NONE};
}

}  // namespace

struct H2::Impl {
    struct Stream {
        HttpRequest request;
        std::string authority;
        std::string protocol;
        std::string upgrade_key;
        std::size_t head_size{0};
        std::size_t trailer_size{0};
        std::size_t trailer_count{0};
        Fd upstream;
        Bytes pending;
        Bytes to_upstream;
        std::size_t to_upstream_offset{0};
        Bytes from_upstream;
        Bytes response;
        std::size_t response_offset{0};
        std::optional<BodyDecoder> decoder;
        Time started{};
        std::uint32_t interest{0};
        bool headers{false};
        bool waiting_token{false};
        bool websocket{false};
        bool tunnel{false};
        bool chunked{false};
        bool request_end{false};
        bool write_shutdown{false};
        bool shut_wr_sent{false};
        bool replied{false};
        bool response_end{false};
        bool reset{false};
    };

    Impl(IsCarrier is_carrier_in, Attach attach_in, const RandomBytes& random_in, Time now,
         std::chrono::seconds request_timeout_in)
        : watch(::epoll_create1(EPOLL_CLOEXEC)), is_carrier(std::move(is_carrier_in)),
          attach(std::move(attach_in)), random(random_in), request_timeout(request_timeout_in), activity(now) {
        nghttp2_session_callbacks* raw_callbacks = nullptr;
        if (!watch.valid() || nghttp2_session_callbacks_new(&raw_callbacks) != 0) return;
        const std::unique_ptr<nghttp2_session_callbacks, decltype(&nghttp2_session_callbacks_del)>
            callbacks(raw_callbacks, nghttp2_session_callbacks_del);
        nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks.get(), begin_headers);
        nghttp2_session_callbacks_set_on_header_callback(callbacks.get(), on_header);
        nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks.get(), on_frame);
        nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks.get(), on_data);
        nghttp2_session_callbacks_set_on_stream_close_callback(callbacks.get(), on_close);
        nghttp2_option* raw_option = nullptr;
        if (nghttp2_option_new(&raw_option) != 0) return;
        const std::unique_ptr<nghttp2_option, decltype(&nghttp2_option_del)>
            option(raw_option, nghttp2_option_del);
        nghttp2_option_set_no_auto_window_update(option.get(), 1);
        nghttp2_session* raw_session = nullptr;
        if (nghttp2_session_server_new2(&raw_session, callbacks.get(), this, option.get()) != 0) return;
        session.reset(raw_session);
        // HTTP/2 settings, plus RFC 8441 extended CONNECT.
        const std::array<nghttp2_settings_entry, 4> settings{{
            {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, kStreams},
            {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 64U * 1024U},
            {NGHTTP2_SETTINGS_MAX_FRAME_SIZE, 16384U},
            {NGHTTP2_SETTINGS_ENABLE_CONNECT_PROTOCOL, 1},
        }};
        if (nghttp2_submit_settings(session.get(), NGHTTP2_FLAG_NONE, settings.data(), settings.size()) != 0 ||
            nghttp2_session_set_local_window_size(session.get(), NGHTTP2_FLAG_NONE, 0, NGHTTP2_MAX_WINDOW_SIZE) != 0)
            session.reset();
    }

    static int begin_headers(nghttp2_session*, const nghttp2_frame* frame, void* context) {
        if (frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
        auto& self = *static_cast<Impl*>(context);
        if (self.streams.size() >= kStreams) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        self.streams.try_emplace(frame->hd.stream_id).first->second.started = self.activity;
        return 0;
    }

    static int on_header(nghttp2_session*, const nghttp2_frame* frame, const std::uint8_t* name_data,
                         std::size_t name_size, const std::uint8_t* value_data, std::size_t value_size,
                         std::uint8_t, void* context) {
        auto& self = *static_cast<Impl*>(context);
        const auto found = self.streams.find(frame->hd.stream_id);
        if (found == self.streams.end()) return 0;
        Stream& stream = found->second;
        if (stream.headers) {
            stream.trailer_size += name_size + value_size + 4;
            ++stream.trailer_count;
            if (stream.trailer_size > kMaxRequestHead || stream.trailer_count > kMaxHeaders)
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            return 0;
        }
        stream.head_size += name_size + value_size + 4;
        if (stream.head_size > kMaxRequestHead || stream.request.headers.size() >= kMaxHeaders)
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        const std::string_view name(reinterpret_cast<const char*>(name_data), name_size);
        const std::string_view value(reinterpret_cast<const char*>(value_data), value_size);
        if (name == ":method") stream.request.method = value;
        else if (name == ":path") stream.request.target = value;
        else if (name == ":authority") stream.authority = value;
        else if (name == ":protocol") stream.protocol = value;
        else if (!name.starts_with(':')) stream.request.headers.emplace_back(name, value);
        return 0;
    }

    static int on_frame(nghttp2_session* session_in, const nghttp2_frame* frame, void* context) {
        auto& self = *static_cast<Impl*>(context);
        if (frame->hd.type == NGHTTP2_SETTINGS && (frame->hd.flags & NGHTTP2_FLAG_ACK) == 0)
            self.settings_received = true;
        if (frame->hd.type == NGHTTP2_DATA && frame->data.padlen > 0) {
            if (nghttp2_session_consume_connection(session_in, frame->data.padlen) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            const auto found_pad = self.streams.find(frame->hd.stream_id);
            if (found_pad != self.streams.end() && !found_pad->second.reset &&
                nghttp2_session_consume_stream(session_in, frame->hd.stream_id, frame->data.padlen) != 0)
                return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA) return 0;
        const auto id = frame->hd.stream_id;
        const auto found = self.streams.find(id);
        if (found == self.streams.end()) return 0;
        Stream& stream = found->second;
        stream.request_end = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
        if (!stream.headers && !self.start_request(id, stream)) return NGHTTP2_ERR_CALLBACK_FAILURE;
        if (stream.waiting_token && !self.check_token(id, stream)) return NGHTTP2_ERR_CALLBACK_FAILURE;
        return 0;
    }

    static int on_data(nghttp2_session* session_in, std::uint8_t, std::int32_t id,
                       const std::uint8_t* data, std::size_t size, void* context) {
        auto& self = *static_cast<Impl*>(context);
        if (nghttp2_session_consume_connection(session_in, size) != 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
        const auto found = self.streams.find(id);
        if (found == self.streams.end() || found->second.reset) return 0;
        Stream& stream = found->second;
        if (!stream.upstream.valid() && !stream.waiting_token)
            return nghttp2_session_consume_stream(session_in, id, size) == 0 ? 0 : NGHTTP2_ERR_CALLBACK_FAILURE;
        stream.pending.insert(stream.pending.end(), data, data + size);
        if (stream.waiting_token && !self.check_token(id, stream)) return NGHTTP2_ERR_CALLBACK_FAILURE;
        return 0;
    }

    static int on_close(nghttp2_session*, std::int32_t id, std::uint32_t, void* context) {
        auto& self = *static_cast<Impl*>(context);
        self.streams.erase(id);
        self.activity = std::chrono::steady_clock::now();
        return 0;
    }

    bool start_request(std::int32_t id, Stream& stream) {
        auto& request = stream.request;
        stream.headers = true;
        stream.websocket = request.method == "CONNECT" && stream.protocol == "websocket";
        if (request.method == "CONNECT" && !stream.websocket) return reply(id, stream, 405, {}, true);
        if (request.target.empty() || (request.target.front() != '/' && request.target != "*") ||
            request.target.find_first_of(" \t\r\n") != std::string::npos)
            return reply(id, stream, 400, {}, true);
        if (!stream.authority.empty()) {
            if (const auto* host = request.header("host"); host && *host != stream.authority)
                return reply(id, stream, 400, {}, true);
            if (!request.header("host")) request.headers.emplace_back("host", stream.authority);
        }
        std::string cookies;
        for (const auto& [name, value] : request.headers) {
            if (name != "cookie") continue;
            if (!cookies.empty()) cookies += "; ";
            cookies += value;
        }
        if (request.count("cookie") > 1) {
            std::erase_if(request.headers, [](const auto& entry) { return entry.first == "cookie"; });
            request.headers.emplace_back("cookie", std::move(cookies));
        }
        stream.chunked = !stream.websocket && !stream.request_end && !request.header("content-length");
        stream.waiting_token = is_carrier(request);
        return stream.waiting_token || start_http1(id, stream);
    }

    bool connect(std::int32_t id, Stream& stream, Bytes initial, std::span<const std::uint8_t> token) {
        int fds[2]{};
        if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) != 0) return false;
        Fd local(fds[0]);
        Fd remote(fds[1]);
        epoll_event event{};
        event.events = EPOLLIN | EPOLLRDHUP;
        event.data.u32 = static_cast<std::uint32_t>(id);
        if (::epoll_ctl(watch.get(), EPOLL_CTL_ADD, local.get(), &event) != 0 ||
            !attach(std::move(remote), std::move(initial), token, stream.request)) return false;
        stream.upstream = std::move(local);
        stream.interest = event.events;
        return true;
    }

    bool start_http1(std::int32_t id, Stream& stream) {
        if (stream.websocket) {
            std::array<std::uint8_t, 16> key{};
            random(key);
            stream.upgrade_key = base64url(key) + "==";
            std::replace(stream.upgrade_key.begin(), stream.upgrade_key.end(), '-', '+');
            std::replace(stream.upgrade_key.begin(), stream.upgrade_key.end(), '_', '/');
        }
        auto initial = request_head(stream.request, stream.upgrade_key, stream.chunked);
        HttpRequest validated;
        std::size_t consumed = 0;
        if (parse_request_head(initial, validated, consumed) != HttpStatus::ok)
            return reply(id, stream, 400, {}, true);
        if (connect(id, stream, std::move(initial), {})) return true;
        return reply(id, stream, 502, {}, true);
    }

    bool check_token(std::int32_t id, Stream& stream) {
        const auto& input = stream.pending;
        std::uint32_t length = 0;
        if (input.size() >= 4) {
            for (std::size_t i = 0; i < 4; ++i) length = (length << 8) | input[i];
            if (length != 0 && length <= kFirstMessage && input.size() >= 4 + length) {
                stream.waiting_token = false;
                if (!connect(id, stream, {}, std::span(input).subspan(4, length))) return start_http1(id, stream);
                stream.tunnel = true;
                stream.chunked = false;
                consume(stream.pending, 4 + length);
                const Headers headers{{"content-type", "application/octet-stream"}};
                return nghttp2_session_consume_stream(session.get(), id, 4 + length) == 0 &&
                       nghttp2_session_set_local_window_size(
                           session.get(), NGHTTP2_FLAG_NONE, id, kCarrierUploadWindow) == 0 &&
                       reply(id, stream, 200, headers, false);
            }
        }
        if (!stream.request_end && (input.size() < 4 || (length != 0 && length <= kFirstMessage))) return true;
        stream.waiting_token = false;
        return start_http1(id, stream);
    }

    static ssize_t read_response(nghttp2_session*, std::int32_t, std::uint8_t* output,
                                 std::size_t limit, std::uint32_t* flags, nghttp2_data_source* source, void*) {
        auto& stream = *static_cast<Stream*>(source->ptr);
        const auto available = stream.response.size() - stream.response_offset;
        const auto count = std::min(limit, available);
        if (count != 0) {
            std::memcpy(output, stream.response.data() + stream.response_offset, count);
            stream.response_offset += count;
            detail::compact_sent(stream.response, stream.response_offset);
        }
        if (stream.response_end && stream.response_offset == stream.response.size()) *flags |= NGHTTP2_DATA_FLAG_EOF;
        else if (count == 0) return NGHTTP2_ERR_DEFERRED;
        return static_cast<ssize_t>(count);
    }

    bool reply(std::int32_t id, Stream& stream, int status, const Headers& fields, bool end) {
        const auto status_text = std::to_string(status);
        std::vector<nghttp2_nv> headers{header(":status", status_text)};
        for (const auto& [name, value] : fields) headers.push_back(header(name, value));
        if (status < 200)
            return nghttp2_submit_headers(session.get(), NGHTTP2_FLAG_NONE, id, nullptr,
                                          headers.data(), headers.size(), nullptr) == 0;
        nghttp2_data_provider provider{};
        provider.source.ptr = &stream;
        provider.read_callback = read_response;
        stream.replied = true;
        stream.response_end = end;
        return nghttp2_submit_response(session.get(), id, headers.data(), headers.size(), end ? nullptr : &provider) == 0;
    }

    bool parse_response(std::int32_t id, Stream& stream) {
        const std::string_view head(reinterpret_cast<const char*>(stream.from_upstream.data()),
                                    stream.from_upstream.size());
        const auto end = head.find("\r\n\r\n");
        if (end == head.npos || end + 4 > kMaxRequestHead) return head.size() < kMaxRequestHead;
        const auto line = head.find("\r\n");
        if (line < 12 || !head.starts_with("HTTP/1.") || (head[7] != '0' && head[7] != '1') || head[8] != ' ' ||
            (line > 12 && head[12] != ' ')) return false;
        int status = 0;
        const auto parsed = std::from_chars(head.data() + 9, head.data() + 12, status);
        if (parsed.ec != std::errc{} || parsed.ptr != head.data() + 12 ||
            status < 100 || status > 599) return false;
        HttpRequest fields;
        if (!parse_response_headers(head.substr(line + 2, end + 2 - (line + 2)), fields)) return false;
        consume(stream.from_upstream, end + 4);
        if (status == 101) {
            const auto* accept = fields.header("sec-websocket-accept");
            if (!stream.websocket || !accept || *accept != websocket_accept(stream.upgrade_key)) return false;
            stream.tunnel = true;
            status = 200;
        }
        const bool no_body = !stream.tunnel && (status == 204 || status == 304 || stream.request.method == "HEAD");
        if (status >= 200 && !stream.tunnel && !no_body && (fields.chunked || fields.content_length))
            stream.decoder.emplace(fields, std::numeric_limits<std::size_t>::max());
        Headers response_headers;
        for (const auto& [name, value] : fields.headers) {
            if (hop_header(name) || connection_option(fields, name) || name == "sec-websocket-accept" ||
                (stream.tunnel && name == "content-length")) continue;
            response_headers.emplace_back(name, value);
        }
        const bool end_body = no_body || (stream.decoder && stream.decoder->done());
        return reply(id, stream, status, response_headers, end_body);
    }

    bool process_response(std::int32_t id, Stream& stream, bool eof) {
        while (!stream.replied && !stream.from_upstream.empty()) {
            const auto before = stream.from_upstream.size();
            if (!parse_response(id, stream)) return false;
            if (stream.from_upstream.size() == before) break;
        }
        if (!stream.replied) return !eof;
        if (stream.response_end) return true;
        if (stream.decoder) {
            std::size_t consumed = 0;
            const auto status = stream.decoder->feed(stream.from_upstream, stream.response, consumed);
            stream.from_upstream.clear();
            if (status == HttpStatus::invalid || (eof && status != HttpStatus::ok)) return false;
            stream.response_end = status == HttpStatus::ok;
        } else {
            stream.response.insert(stream.response.end(), stream.from_upstream.begin(), stream.from_upstream.end());
            stream.from_upstream.clear();
            stream.response_end = eof;
        }
        (void)nghttp2_session_resume_data(session.get(), id);
        return true;
    }

    bool write_request(std::int32_t id, Stream& stream) {
        if (stream.to_upstream_offset == stream.to_upstream.size() && !stream.pending.empty()) {
            stream.to_upstream.clear();
            stream.to_upstream_offset = 0;
            if (stream.chunked) {
                char count[2 * sizeof(std::size_t)]{};
                const auto result = std::to_chars(count, count + sizeof(count), stream.pending.size(), 16);
                append(stream.to_upstream, std::string_view(count, result.ptr));
                append(stream.to_upstream, "\r\n");
            }
            stream.to_upstream.insert(stream.to_upstream.end(), stream.pending.begin(), stream.pending.end());
            if (stream.chunked) append(stream.to_upstream, "\r\n");
            if (nghttp2_session_consume_stream(session.get(), id, stream.pending.size()) != 0) return false;
            stream.pending.clear();
        }
        if (stream.request_end && stream.pending.empty() && !stream.write_shutdown) {
            if (stream.chunked) append(stream.to_upstream, "0\r\n\r\n");
            stream.write_shutdown = true;
        }
        while (stream.to_upstream_offset < stream.to_upstream.size()) {
            const auto sent = ::send(stream.upstream.get(),
                                     stream.to_upstream.data() + stream.to_upstream_offset,
                                     stream.to_upstream.size() - stream.to_upstream_offset,
                                     MSG_NOSIGNAL);
            if (sent > 0) {
                stream.to_upstream_offset += static_cast<std::size_t>(sent);
                continue;
            }
            if (sent < 0 && errno == EINTR) continue;
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (sent < 0 && errno == EPIPE) {
                stream.to_upstream.clear();
                stream.to_upstream_offset = 0;
                break;  // origin may answer early
            }
            return false;
        }
        detail::compact_sent(stream.to_upstream, stream.to_upstream_offset);
        if (stream.write_shutdown && !stream.shut_wr_sent &&
            stream.to_upstream_offset == stream.to_upstream.size() && (stream.websocket || stream.tunnel)) {
            stream.shut_wr_sent = true;
            (void)::shutdown(stream.upstream.get(), SHUT_WR);
        }
        return true;
    }

    bool reset_stream(std::int32_t id, Stream& stream) {
        stream.reset = true;
        stream.upstream.close();
        return nghttp2_submit_rst_stream(session.get(), NGHTTP2_FLAG_NONE, id, NGHTTP2_INTERNAL_ERROR) == 0;
    }

    bool drive(std::int32_t id, Stream& stream) {
        if (!stream.upstream.valid()) return true;
        if (!write_request(id, stream)) return reset_stream(id, stream);
        while (stream.response.size() - stream.response_offset < kQueue && !stream.response_end) {
            std::array<std::uint8_t, 16 * 1024> input;
            const auto count = ::recv(stream.upstream.get(), input.data(), input.size(), 0);
            if (count > 0) {
                stream.from_upstream.insert(stream.from_upstream.end(), input.begin(), input.begin() + count);
                if (!process_response(id, stream, false)) {
                    if (stream.replied) return reset_stream(id, stream);
                    if (!reply(id, stream, 502, {}, true)) return false;
                    break;
                }
                if (static_cast<std::size_t>(count) < input.size()) break;
                continue;
            }
            if (count == 0) {
                if (!process_response(id, stream, true)) {
                    if (stream.replied) return reset_stream(id, stream);
                    if (!reply(id, stream, 502, {}, true)) return false;
                }
                break;
            }
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (stream.replied) return reset_stream(id, stream);
            if (!reply(id, stream, 502, {}, true)) return false;
            break;
        }
        if (stream.response_end) {
            stream.upstream.close();
            const auto remaining = stream.pending.size();
            stream.pending.clear();
            return nghttp2_session_consume_stream(session.get(), id, remaining) == 0;
        }
        return true;
    }

    bool watch_stream(std::int32_t id, Stream& stream) {
        if (!stream.upstream.valid()) return true;
        epoll_event event{};
        event.data.u32 = static_cast<std::uint32_t>(id);
        if (stream.response.size() - stream.response_offset < kQueue) event.events |= EPOLLIN | EPOLLRDHUP;
        if (stream.to_upstream_offset < stream.to_upstream.size() || !stream.pending.empty()) event.events |= EPOLLOUT;
        if (event.events == stream.interest) return true;
        // A flow-controlled response must not keep waking the loop on upstream HUP.
        const auto operation = event.events == 0 ? EPOLL_CTL_DEL :
                               stream.interest == 0 ? EPOLL_CTL_ADD : EPOLL_CTL_MOD;
        if (::epoll_ctl(watch.get(), operation, stream.upstream.get(), &event) != 0) return false;
        stream.interest = event.events;
        return true;
    }

    Fd watch;
    IsCarrier is_carrier;
    Attach attach;
    const RandomBytes& random;
    std::chrono::seconds request_timeout{kRequestTimeout};
    Time activity;
    bool settings_received{false};
    bool draining{false};
    std::unordered_map<std::int32_t, Stream> streams;
    std::unique_ptr<nghttp2_session, decltype(&nghttp2_session_del)> session{nullptr, nghttp2_session_del};
};

H2::H2(IsCarrier is_carrier, Attach attach, const RandomBytes& random, Time now,
       std::chrono::seconds request_timeout)
    : impl_(std::make_unique<Impl>(std::move(is_carrier), std::move(attach), random, now, request_timeout)) {}
H2::~H2() = default;
int H2::watch_fd() const { return impl_->watch.get(); }
bool H2::valid() const { return impl_->session != nullptr; }

bool H2::receive(std::span<const std::uint8_t> bytes) {
    impl_->activity = std::chrono::steady_clock::now();
    const auto consumed = nghttp2_session_mem_recv(impl_->session.get(), bytes.data(), bytes.size());
    return consumed >= 0 && static_cast<std::size_t>(consumed) == bytes.size();
}

bool H2::run(Bytes& output, bool& more) {
    std::array<epoll_event, kStreams> events{};
    const int ready = ::epoll_wait(watch_fd(), events.data(), static_cast<int>(events.size()), 0);
    if (ready < 0 && errno != EINTR) return false;
    for (int i = 0; i < ready; ++i) {
        const auto id = static_cast<std::int32_t>(events[static_cast<std::size_t>(i)].data.u32);
        const auto found = impl_->streams.find(id);
        if (found != impl_->streams.end() && !impl_->drive(id, found->second)) return false;
    }
    for (auto& [id, stream] : impl_->streams) {
        if ((!stream.pending.empty() || (stream.request_end && !stream.write_shutdown)) &&
            !impl_->drive(id, stream)) return false;
    }
    auto* session = impl_->session.get();
    while (output.size() < kQueue) {
        const std::uint8_t* data = nullptr;
        const auto count = nghttp2_session_mem_send(session, &data);
        if (count < 0) return false;
        if (count == 0) break;
        output.insert(output.end(), data, data + count);
    }
    // Re-arm upstreams that can send more after mem_send drained a response.
    for (auto& [id, stream] : impl_->streams) {
        if (!impl_->watch_stream(id, stream)) return false;
    }
    const bool live = nghttp2_session_want_read(session) || nghttp2_session_want_write(session);
    more = output.size() >= kQueue || (!live && !output.empty());
    return live || !output.empty();
}

bool H2::tick(Time now) {
    const auto idle_limit = impl_->settings_received ? kKeepalive : impl_->request_timeout;
    if (impl_->streams.empty() && !impl_->draining && now - impl_->activity > idle_limit) {
        impl_->draining = true;
        return nghttp2_session_terminate_session(impl_->session.get(), NGHTTP2_NO_ERROR) == 0;
    }
    for (auto& [id, stream] : impl_->streams) {
        if (!stream.replied && !stream.reset && now - stream.started > impl_->request_timeout &&
            !impl_->reset_stream(id, stream)) return false;
    }
    return true;
}

}  // namespace mtdd::web
