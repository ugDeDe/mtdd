// Minimal strict HTTP/1.1 request parsing for the WEB gateway.

#include "mtdd/web.hpp"

#include <algorithm>
#include <charconv>

namespace mtdd::web {

namespace {

bool tchar(char c) noexcept {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return true;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'': case '*': case '+':
        case '-': case '.': case '^': case '_': case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

char lower(char c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; }

std::string lowered(std::string_view text) {
    std::string out(text);
    for (auto& c : out) c = lower(c);
    return out;
}

bool iequals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (lower(a[i]) != lower(b[i])) return false;
    }
    return true;
}

std::string_view trim(std::string_view text) noexcept {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.remove_suffix(1);
    return text;
}

// Comma-separated list contains `token` (case-insensitive).
bool list_has(std::string_view list, std::string_view token) {
    while (!list.empty()) {
        const auto comma = list.find(',');
        if (iequals(trim(list.substr(0, comma)), token)) return true;
        if (comma == std::string_view::npos) break;
        list.remove_prefix(comma + 1);
    }
    return false;
}

}  // namespace

const std::string* HttpRequest::header(std::string_view name) const {
    for (const auto& [key, value] : headers) {
        if (key == name) return &value;
    }
    return nullptr;
}

std::size_t HttpRequest::count(std::string_view name) const {
    return static_cast<std::size_t>(std::count_if(
        headers.begin(), headers.end(), [&](const auto& entry) { return entry.first == name; }));
}

HttpStatus parse_request_head(std::span<const std::uint8_t> input, HttpRequest& out,
                              std::size_t& consumed) {
    const std::string_view text(reinterpret_cast<const char*>(input.data()),
                                std::min(input.size(), kMaxRequestHead));
    const auto end = text.find("\r\n\r\n");
    if (end == std::string_view::npos) {
        return input.size() >= kMaxRequestHead ? HttpStatus::invalid : HttpStatus::need_more;
    }
    HttpRequest request;
    std::string_view head = text.substr(0, end + 2);
    for (std::size_t i = 0; i < head.size(); ++i) {
        const char c = head[i];
        // CR/LF only as CRLF line ends, HTAB allowed, no other control bytes or NUL.
        if (c == '\r') {
            if (i + 1 >= head.size() || head[i + 1] != '\n') return HttpStatus::invalid;
            continue;
        }
        if (c == '\n') {
            if (i == 0 || head[i - 1] != '\r') return HttpStatus::invalid;
            continue;
        }
        const auto u = static_cast<unsigned char>(c);
        if ((u < 0x20 && c != '\t') || u == 0x7f) return HttpStatus::invalid;
    }
    auto next_line = [&head]() -> std::optional<std::string_view> {
        const auto eol = head.find("\r\n");
        if (eol == std::string_view::npos) return std::nullopt;
        const auto line = head.substr(0, eol);
        head.remove_prefix(eol + 2);
        return line;
    };
    const auto request_line = next_line();
    if (!request_line) return HttpStatus::invalid;
    {
        const auto sp1 = request_line->find(' ');
        if (sp1 == std::string_view::npos || sp1 == 0) return HttpStatus::invalid;
        const auto sp2 = request_line->find(' ', sp1 + 1);
        if (sp2 == std::string_view::npos || sp2 == sp1 + 1) return HttpStatus::invalid;
        const auto method = request_line->substr(0, sp1);
        const auto target = request_line->substr(sp1 + 1, sp2 - sp1 - 1);
        const auto version = request_line->substr(sp2 + 1);
        if (!std::all_of(method.begin(), method.end(), tchar)) return HttpStatus::invalid;
        for (const char c : target) {
            const auto u = static_cast<unsigned char>(c);
            if (u < 0x21 || u > 0x7e) return HttpStatus::invalid;
        }
        if (version == "HTTP/1.1") {
            request.minor = 1;
        } else if (version == "HTTP/1.0") {
            request.minor = 0;
        } else {
            return HttpStatus::invalid;
        }
        request.method = std::string(method);
        request.target = std::string(target);
    }
    while (!head.empty()) {
        const auto line = next_line();
        if (!line) return HttpStatus::invalid;
        if (line->empty()) break;
        if (line->front() == ' ' || line->front() == '\t') return HttpStatus::invalid;  // obs-fold
        const auto colon = line->find(':');
        if (colon == std::string_view::npos || colon == 0) return HttpStatus::invalid;
        const auto name = line->substr(0, colon);
        if (!std::all_of(name.begin(), name.end(), tchar)) return HttpStatus::invalid;
        if (request.headers.size() >= kMaxHeaders) return HttpStatus::invalid;
        request.headers.emplace_back(lowered(name), std::string(trim(line->substr(colon + 1))));
    }
    // Framing: one unambiguous body length.
    const auto te_count = request.count("transfer-encoding");
    const auto cl_count = request.count("content-length");
    if (te_count > 1 || cl_count > 1 || (te_count && cl_count)) return HttpStatus::invalid;
    if (te_count) {
        if (!iequals(*request.header("transfer-encoding"), "chunked") || request.minor == 0) {
            return HttpStatus::invalid;
        }
        request.chunked = true;
    }
    if (cl_count) {
        const auto& value = *request.header("content-length");
        std::uint64_t length = 0;
        const auto* first = value.data();
        const auto* last = value.data() + value.size();
        const auto parsed = std::from_chars(first, last, length);
        if (value.empty() || parsed.ec != std::errc{} || parsed.ptr != last) return HttpStatus::invalid;
        request.content_length = length;
    }
    // HTTP/1.1 requires exactly one Host; two would let a front and this
    // gateway disagree on the virtual host.
    const auto hosts = request.count("host");
    if (hosts > 1 || (request.minor == 1 && hosts == 0)) return HttpStatus::invalid;
    bool has_close = false;
    bool has_keep_alive = false;
    for (const auto& [name, value] : request.headers) {
        if (name != "connection") continue;
        if (list_has(value, "close")) has_close = true;
        if (list_has(value, "keep-alive")) has_keep_alive = true;
    }
    request.keep_alive = request.minor == 1 ? !has_close : (has_keep_alive && !has_close);
    out = std::move(request);
    consumed = end + 4;
    return HttpStatus::ok;
}

BodyDecoder::BodyDecoder(const HttpRequest& request, std::size_t limit) : limit_(limit) {
    if (request.chunked) {
        state_ = State::chunk_size;
    } else if (request.content_length && *request.content_length > 0) {
        state_ = State::length;
        remaining_ = *request.content_length;
    } else {
        state_ = State::done;
    }
}

HttpStatus BodyDecoder::feed(std::span<const std::uint8_t> input, std::vector<std::uint8_t>& out,
                             std::size_t& consumed) {
    consumed = 0;
    auto take_line = [&](std::string& line) -> std::optional<bool> {
        while (consumed < input.size()) {
            const char c = static_cast<char>(input[consumed++]);
            if (c == '\n') {
                if (line.empty() || line.back() != '\r') return std::nullopt;
                line.pop_back();
                return true;
            }
            line.push_back(c);
            if (line.size() > 256) return std::nullopt;
        }
        return false;
    };
    while (state_ != State::done) {
        switch (state_) {
            case State::length:
            case State::chunk_data: {
                if (consumed == input.size()) return HttpStatus::need_more;
                const std::size_t take = static_cast<std::size_t>(
                    std::min<std::uint64_t>(remaining_, input.size() - consumed));
                if (take > limit_ - total_) return HttpStatus::invalid;
                out.insert(out.end(), input.begin() + static_cast<std::ptrdiff_t>(consumed),
                           input.begin() + static_cast<std::ptrdiff_t>(consumed + take));
                consumed += take;
                total_ += take;
                remaining_ -= take;
                if (remaining_ == 0) state_ = state_ == State::length ? State::done : State::chunk_crlf;
                break;
            }
            case State::chunk_size: {
                const auto got = take_line(line_);
                if (!got) return HttpStatus::invalid;
                if (!*got) return HttpStatus::need_more;
                std::string_view size = line_;
                if (const auto semi = size.find(';'); semi != std::string_view::npos) {
                    size = size.substr(0, semi);  // chunk extensions are ignored
                    // RFC 9112 §7.1.1 allows BWS before ';'.
                    while (!size.empty() && (size.back() == ' ' || size.back() == '\t')) size.remove_suffix(1);
                }
                std::uint64_t value = 0;
                const auto parsed = std::from_chars(size.data(), size.data() + size.size(), value, 16);
                if (size.empty() || parsed.ec != std::errc{} || parsed.ptr != size.data() + size.size()) {
                    return HttpStatus::invalid;
                }
                line_.clear();
                if (value > limit_ - total_) return HttpStatus::invalid;
                remaining_ = value;
                state_ = value == 0 ? State::trailer : State::chunk_data;
                break;
            }
            case State::chunk_crlf: {
                const auto got = take_line(line_);
                if (!got || (*got && !line_.empty())) return HttpStatus::invalid;
                if (!*got) return HttpStatus::need_more;
                state_ = State::chunk_size;
                break;
            }
            case State::trailer: {
                const auto got = take_line(line_);
                if (!got) return HttpStatus::invalid;
                if (!*got) return HttpStatus::need_more;
                const bool end = line_.empty();
                if (!end) {
                    ++trailer_lines_;
                    trailer_bytes_ += line_.size() + 2;
                    if (trailer_lines_ > kMaxHeaders || trailer_bytes_ > kMaxRequestHead) {
                        return HttpStatus::invalid;
                    }
                }
                line_.clear();
                if (end) state_ = State::done;  // trailer fields are ignored
                break;
            }
            case State::done:
                break;
        }
    }
    return HttpStatus::ok;
}

const char* reason_phrase(int status) noexcept {
    switch (status) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 408: return "Request Timeout";
        case 409: return "Conflict";
        case 413: return "Content Too Large";
        case 429: return "Too Many Requests";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        default: return "Status";
    }
}

std::vector<std::uint8_t> HttpResponse::serialize(bool keep_alive) const {
    std::string head = "HTTP/1.1 " + std::to_string(status) + " " + reason_phrase(status) + "\r\n";
    for (const auto& [name, value] : headers) {
        head += name;
        head += ": ";
        head += value;
        head += "\r\n";
    }
    if (status != 101 && status != 204) {
        head += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    }
    if (!keep_alive && status != 101) head += "Connection: close\r\n";
    head += "\r\n";
    std::vector<std::uint8_t> out(head.begin(), head.end());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

}  // namespace mtdd::web
