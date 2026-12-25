#include "mtdd/protocol.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <stdexcept>

namespace mtdd::protocol {
namespace {

void put32(Bytes& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>(v));
  out.push_back(static_cast<std::uint8_t>(v >> 8));
  out.push_back(static_cast<std::uint8_t>(v >> 16));
  out.push_back(static_cast<std::uint8_t>(v >> 24));
}

void reserve_growing(Bytes& b, std::size_t needed) {
  if (needed <= b.capacity()) return;
  constexpr std::size_t kMaxSlack = 128u * 1024u;
  const std::size_t grown = b.capacity() + b.capacity() / 2;
  b.reserve(std::max(needed, std::min(grown, needed + kMaxSlack)));
}

}  // namespace

TransportDecoder::TransportDecoder(Config config)
    : max_message_(static_cast<std::uint32_t>(
          std::min<std::size_t>(config.max_message, std::numeric_limits<std::uint32_t>::max()))),
      tag_(config.tag) {
  if (tag_ == ProtoTag::Abridged) {
    throw std::invalid_argument("abridged transport is not supported");
  }
  if (config.max_message == 0) throw std::invalid_argument("max_message must be non-zero");
  if (config.max_message > std::numeric_limits<std::uint32_t>::max()) {
    throw std::invalid_argument("max_message exceeds 32-bit limit");
  }
}

Status TransportDecoder::feed(std::span<const std::uint8_t> wire, std::vector<Message>& out) {
  const Status st = feed_each(wire, [&out](std::span<const std::uint8_t> payload, bool quick_ack) {
    Message msg;
    msg.data.assign(payload.begin(), payload.end());
    msg.quick_ack = quick_ack;
    out.push_back(std::move(msg));
  });
  if (st == Status::ProtocolError) return Status::ProtocolError;
  return out.empty() ? Status::NeedMoreData : Status::Ok;
}

std::size_t TransportDecoder::buffered() const { return buffer_.size(); }
std::size_t TransportDecoder::retained_bytes() const { return buffer_.capacity(); }

void TransportDecoder::release_idle() {
  if (buffer_.empty()) {
    buffer_.clear();
    if (buffer_.capacity() != 0) UninitBytes().swap(buffer_);
  }
}

void encode_transport_message(ProtoTag tag, std::span<const std::uint8_t> data,
                              std::vector<std::uint8_t>& out, const RandomFn* random) {
  if (tag == ProtoTag::Abridged) throw std::invalid_argument("abridged transport is not supported");
  if (data.empty() || data.size() % 4 != 0) {
    throw std::invalid_argument("transport payload must be non-empty and 4-byte aligned");
  }
  std::size_t padding = 0;
  std::array<std::uint8_t, kSecureMaxPadding> pad{};
  if (tag == ProtoTag::Secure) {
    if (random && *random) {
      std::uint8_t r = 0;
      (*random)(std::span<std::uint8_t>(&r, 1));
      padding = r % (secure_padding_limit(data.size(), kSecureMaxPadding) + 1);
      if (padding) (*random)(std::span<std::uint8_t>(pad).first(padding));
    }
  }
  if (data.size() > 0x7fffffffu - padding) {
    throw std::length_error("transport frame exceeds 31-bit length limit");
  }

  Bytes alias_copy;
  if (!out.empty()) {
    const std::less<const std::uint8_t*> before;
    if (before(data.data(), out.data() + out.size()) &&
        before(out.data(), data.data() + data.size())) {
      alias_copy.assign(data.begin(), data.end());
      data = alias_copy;
    }
  }

  const std::size_t frame_size = 4u + data.size() + padding;
  if (frame_size > out.max_size() - out.size()) {
    throw std::length_error("transport output too large");
  }
  reserve_growing(out, out.size() + frame_size);

  put32(out, static_cast<std::uint32_t>(data.size() + padding));
  out.insert(out.end(), data.begin(), data.end());
  out.insert(out.end(), pad.begin(), pad.begin() + static_cast<std::ptrdiff_t>(padding));
}

void encode_quick_ack(ProtoTag tag, std::array<std::uint8_t, 4> confirm,
                      std::vector<std::uint8_t>& out) {
  if (tag == ProtoTag::Abridged) {
    out.insert(out.end(), {confirm[3], confirm[2], confirm[1], confirm[0]});
  } else {
    out.insert(out.end(), confirm.begin(), confirm.end());
  }
}

}  // namespace mtdd::protocol
