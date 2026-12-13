// Server side of RFC 6455 for the WEB gateway: accept key, masked client
// frames reassembled into messages, unmasked server frames.

#include "mtdd/web.hpp"

#include "mtdd/protocol.hpp"

#include <algorithm>
#include <cstring>

namespace mtdd::web {

std::string websocket_accept(std::string_view key) {
    std::string input(key);
    input += "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    const auto digest = protocol::crypto::sha1(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(input.data()), input.size()));
    return base64(digest);
}

WsReader::WsReader(std::size_t max_message) : max_message_(max_message) {}

WsReader::Status WsReader::feed(std::span<const std::uint8_t> input, WsMessage& out,
                                std::size_t& consumed) {
    consumed = 0;
    while (consumed < input.size()) {
        if (!in_frame_) {
            header_.push_back(input[consumed++]);
            if (header_.size() < 2) continue;
            const std::uint8_t b0 = header_[0];
            const std::uint8_t b1 = header_[1];
            if ((b0 & 0x70) != 0) return Status::invalid;   // RSV bits: no extensions
            if ((b1 & 0x80) == 0) return Status::invalid;   // client frames are masked
            const std::uint8_t len7 = b1 & 0x7f;
            const std::size_t ext = len7 == 126 ? 2 : len7 == 127 ? 8 : 0;
            if (header_.size() < 2 + ext + 4) continue;
            std::uint64_t length = len7;
            if (ext != 0) {
                length = 0;
                for (std::size_t i = 0; i < ext; ++i) length = (length << 8) | header_[2 + i];
                // Minimal length encoding and the 63-bit rule.
                if ((ext == 2 && length < 126) || (ext == 8 && (length < 65536 || (length >> 63) != 0))) {
                    return Status::invalid;
                }
            }
            std::copy_n(header_.begin() + static_cast<std::ptrdiff_t>(2 + ext), 4, mask_.begin());
            fin_ = (b0 & 0x80) != 0;
            const std::uint8_t op = b0 & 0x0f;
            switch (op) {
                case 0x0: case 0x1: case 0x2: case 0x8: case 0x9: case 0xa:
                    opcode_ = static_cast<WsOpcode>(op);
                    break;
                default:
                    return Status::invalid;
            }
            const bool control = op >= 0x8;
            if (control) {
                if (!fin_ || length > 125) return Status::invalid;
                if (opcode_ == WsOpcode::close && length == 1) return Status::invalid;  // RFC 6455 §5.5.1
                control_.clear();
            } else if (opcode_ == WsOpcode::continuation) {
                if (!fragmented_) return Status::invalid;
            } else {
                if (fragmented_) return Status::invalid;  // new message inside a fragmented one
                message_opcode_ = opcode_;
                message_.clear();
            }
            if (!control && message_.size() + length > max_message_) return Status::too_big;
            remaining_ = length;
            mask_pos_ = 0;
            header_.clear();
            in_frame_ = true;
        }
        const bool control = static_cast<std::uint8_t>(opcode_) >= 0x8;
        auto& target = control ? control_ : message_;
        const std::size_t take = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining_, input.size() - consumed));
        const std::size_t old = target.size();
        target.resize(old + take);
        const std::uint8_t* src = input.data() + consumed;
        std::uint8_t* dst = target.data() + old;
        std::size_t i = 0;
        if (take >= 8) {
            std::array<std::uint8_t, 8> m8{};
            for (std::size_t k = 0; k < 8; ++k) m8[k] = mask_[(mask_pos_ + k) & 3];
            std::uint64_t mask64 = 0;
            std::memcpy(&mask64, m8.data(), 8);
            for (; i + 8 <= take; i += 8) {
                std::uint64_t word = 0;
                std::memcpy(&word, src + i, 8);
                word ^= mask64;
                std::memcpy(dst + i, &word, 8);
            }
        }
        for (; i < take; ++i) {
            dst[i] = static_cast<std::uint8_t>(src[i] ^ mask_[mask_pos_]);
            mask_pos_ = (mask_pos_ + 1) & 3;
        }
        consumed += take;
        remaining_ -= take;
        if (remaining_ != 0) return Status::need_more;
        in_frame_ = false;
        if (control) {
            out.opcode = opcode_;
            out.payload.swap(control_);
            control_.clear();
            return Status::ok;
        }
        if (!fin_) {
            fragmented_ = true;
            continue;
        }
        fragmented_ = false;
        out.opcode = message_opcode_;
        out.payload.swap(message_);
        message_.clear();
        return Status::ok;
    }
    return Status::need_more;
}

void append_ws_frame(std::vector<std::uint8_t>& out, WsOpcode opcode,
                     std::span<const std::uint8_t> payload) {
    out.push_back(static_cast<std::uint8_t>(0x80 | static_cast<std::uint8_t>(opcode)));
    const std::size_t n = payload.size();
    if (n < 126) {
        out.push_back(static_cast<std::uint8_t>(n));
    } else if (n <= 0xffff) {
        out.push_back(126);
        out.push_back(static_cast<std::uint8_t>(n >> 8));
        out.push_back(static_cast<std::uint8_t>(n));
    } else {
        out.push_back(127);
        for (int shift = 56; shift >= 0; shift -= 8) {
            out.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(n) >> shift));
        }
    }
    out.insert(out.end(), payload.begin(), payload.end());
}

std::size_t begin_ws_binary(std::vector<std::uint8_t>& out) {
    const std::size_t start = out.size();
    // Reserve the 4-byte header (126..65535 bytes) so the common case needs no memmove.
    out.resize(start + 4);
    return start;
}

void finish_ws_binary(std::vector<std::uint8_t>& out, std::size_t start) {
    constexpr std::size_t kReserved = 4;
    const std::size_t n = out.size() - start - kReserved;
    std::array<std::uint8_t, 10> header{};
    std::size_t size = 0;
    header[size++] = 0x82;
    if (n < 126) {
        header[size++] = static_cast<std::uint8_t>(n);
    } else if (n <= 0xffff) {
        header[size++] = 126;
        header[size++] = static_cast<std::uint8_t>(n >> 8);
        header[size++] = static_cast<std::uint8_t>(n);
    } else {
        header[size++] = 127;
        for (int shift = 56; shift >= 0; shift -= 8) {
            header[size++] = static_cast<std::uint8_t>(static_cast<std::uint64_t>(n) >> shift);
        }
    }
    if (size < kReserved) {
        std::memmove(out.data() + start + size, out.data() + start + kReserved, n);
        out.resize(start + size + n);
    } else if (size > kReserved) {
        out.resize(start + size + n);
        std::memmove(out.data() + start + size, out.data() + start + kReserved, n);
    }
    std::copy_n(header.begin(), size, out.begin() + static_cast<std::ptrdiff_t>(start));
}

}  // namespace mtdd::web
