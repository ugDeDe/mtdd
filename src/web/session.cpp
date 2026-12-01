// WEB proxy relay session: client frame validation, per-stream credit and
// the HTTPS carrier's sequencing (docs/web-proxy.md).

#include "mtdd/web_session.hpp"

#include "mtdd/protocol.hpp"

#include <openssl/crypto.h>

#include <algorithm>


namespace mtdd::web {

namespace {

std::uint32_t be32(std::span<const std::uint8_t> b) noexcept {
    return (static_cast<std::uint32_t>(b[0]) << 24) | (static_cast<std::uint32_t>(b[1]) << 16) |
           (static_cast<std::uint32_t>(b[2]) << 8) | b[3];
}

std::uint64_t be64(std::span<const std::uint8_t> b) noexcept {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | b[i];
    return v;
}

void put_be64(std::vector<std::uint8_t>& out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(v >> shift));
}

// Pads the message that starts at `start` (its pad field at start+at).
void pad_message(std::vector<std::uint8_t>& out, std::size_t start, std::size_t at, std::size_t bucket_max) {
    const std::size_t pad = padding_for(out.size() - start, bucket_max);
    out[start + at] = static_cast<std::uint8_t>(pad >> 8);
    out[start + at + 1] = static_cast<std::uint8_t>(pad);
    out.resize(out.size() + pad, 0);
}

// A client may grant at most this much unspent credit; more is a broken peer.
constexpr std::uint64_t kMaxSendCredit = 1ULL << 40;

}  // namespace

std::size_t padding_for(std::size_t length, std::size_t bucket_max) noexcept {
    if (bucket_max == 0 || length >= bucket_max) return 0;
    std::size_t bucket = kPadMinBucket;
    while (bucket < length) bucket *= 2;
    return std::min(bucket, bucket_max) - length;
}

Session::Session(SessionLimits limits, Hooks hooks) : limits_(limits), hooks_(std::move(hooks)) {}

Session::~Session() = default;

Session::Uplink Session::apply(std::span<const std::uint8_t> batch) {
    // Pass 1: parse and validate the whole batch against a shadow of the
    // stream table, so a rejected or retried batch changes nothing.
    struct Shadow {
        std::uint64_t credit{0};
        bool closed{false};
    };
    std::unordered_map<std::uint32_t, Shadow> shadow;
    std::vector<FrameView> frames;
    std::size_t data_bytes = 0;
    std::size_t pos = 0;
    while (pos < batch.size()) {
        FrameView frame;
        std::size_t used = 0;
        if (parse_frame(batch.subspan(pos), frame, used) != FrameStatus::ok) return Uplink::fail;
        pos += used;
        if (frames.size() >= kMaxFramesPerBatch) return Uplink::fail;
        frames.push_back(frame);
        switch (frame.type) {
            case FrameType::open: {
                if (live(frame.stream) || tombstoned(frame.stream) || shadow.count(frame.stream)) {
                    return Uplink::fail;  // stream ids are never reused
                }
                shadow.emplace(frame.stream, Shadow{kInitialCredit, false});
                break;
            }
            case FrameType::data:
            case FrameType::close:
            case FrameType::window: {
                auto found = shadow.find(frame.stream);
                if (found == shadow.end()) {
                    const auto existing = streams_.find(frame.stream);
                    if (existing == streams_.end()) {
                        if (tombstoned(frame.stream)) break;  // late frame of a close race
                        return Uplink::fail;
                    }
                    found = shadow.emplace(frame.stream, Shadow{existing->second.recv_credit, false}).first;
                }
                if (found->second.closed) break;
                if (frame.type == FrameType::data) {
                    if (frame.payload.size() > found->second.credit) return Uplink::fail;
                    found->second.credit -= frame.payload.size();
                    data_bytes += frame.payload.size();
                } else if (frame.type == FrameType::close) {
                    found->second.closed = true;
                }
                break;
            }
            case FrameType::pong:
                break;
            default:
                return Uplink::fail;  // HELLO, PING, WELCOME, BYE never come from the client here
        }
    }
    if (uplink_pending_ + data_bytes > limits_.uplink_bytes) return Uplink::retry;

    // Pass 2: apply.
    for (const auto& frame : frames) {
        switch (frame.type) {
            case FrameType::open: {
                bool accepted = streams_.size() < limits_.max_streams;
                if (accepted) {
                    streams_.emplace(frame.stream, Stream{});
                    accepted = hooks_.open && hooks_.open(frame.stream);
                    if (!accepted) streams_.erase(frame.stream);
                }
                if (!accepted) {
                    // Refused: CLOSE for that id only, the session continues.
                    remember_closed(frame.stream);
                    queue_frame(FrameType::close, frame.stream, {});
                }
                break;
            }
            case FrameType::data: {
                const auto found = streams_.find(frame.stream);
                if (found == streams_.end()) break;
                auto& stream = found->second;
                stream.recv_credit -= frame.payload.size();
                std::span<const std::uint8_t> rest = frame.payload;
                if (stream.up.size() == stream.up_offset && hooks_.write) {
                    // Nothing queued before it: straight to the backend.
                    const std::size_t sent = std::min(hooks_.write(frame.stream, rest), rest.size());
                    if (sent != 0) {
                        stream.recv_credit += sent;
                        windows_due_[frame.stream] += static_cast<std::uint32_t>(sent);
                        rest = rest.subspan(sent);
                    }
                }
                stream.up.insert(stream.up.end(), rest.begin(), rest.end());
                uplink_pending_ += rest.size();
                break;
            }
            case FrameType::close: {
                const auto found = streams_.find(frame.stream);
                if (found == streams_.end()) break;
                uplink_pending_ -= found->second.up.size() - found->second.up_offset;
                streams_.erase(found);
                windows_due_.erase(frame.stream);
                remember_closed(frame.stream);
                // CLOSE is an abort: queued output for the stream is dropped.
                for (auto it = down_.begin(); it != down_.end();) {
                    if (it->stream == frame.stream) {
                        downlink_pending_ -= it->bytes.size();
                        it = down_.erase(it);
                    } else {
                        ++it;
                    }
                }
                if (hooks_.closed) hooks_.closed(frame.stream);
                break;
            }
            case FrameType::window: {
                const auto found = streams_.find(frame.stream);
                if (found == streams_.end()) break;
                found->second.send_credit =
                    std::min(found->second.send_credit + be32(frame.payload), kMaxSendCredit);
                break;
            }
            default:
                break;
        }
    }
    return Uplink::ok;
}

Session::Uplink Session::apply_sequenced(std::uint64_t seq, std::span<const std::uint8_t> body) {
    const auto digest = protocol::crypto::sha256(body);
    if (seq != 0 && seq == last_up_seq_) {
        return CRYPTO_memcmp(digest.data(), last_up_digest_.data(), digest.size()) == 0
                   ? Uplink::ok
                   : Uplink::fail;
    }
    if (seq != last_up_seq_ + 1) return Uplink::fail;
    const auto result = apply(body);
    if (result == Uplink::ok) {
        last_up_seq_ = seq;
        last_up_digest_ = digest;
    }
    return result;
}

std::span<const std::uint8_t> Session::uplink(std::uint32_t stream) const {
    const auto found = streams_.find(stream);
    if (found == streams_.end()) return {};
    return std::span<const std::uint8_t>(found->second.up).subspan(found->second.up_offset);
}

void Session::uplink_written(std::uint32_t stream, std::size_t n) {
    const auto found = streams_.find(stream);
    if (found == streams_.end() || n == 0) return;
    auto& s = found->second;
    n = std::min(n, s.up.size() - s.up_offset);
    s.up_offset += n;
    if (s.up_offset == s.up.size()) {
        s.up.clear();
        s.up_offset = 0;
        if (s.up.capacity() > 64U * 1024U) std::vector<std::uint8_t>().swap(s.up);
    }
    uplink_pending_ -= n;
    s.recv_credit += n;
    windows_due_[stream] += static_cast<std::uint32_t>(n);
}

std::size_t Session::downlink_room(std::uint32_t stream) const {
    const auto found = streams_.find(stream);
    if (found == streams_.end()) return 0;
    const std::size_t queued = downlink_pending_ + (unacked_ ? unacked_->size() : 0) + journal_bytes_;
    if (queued >= limits_.downlink_bytes) return 0;
    return static_cast<std::size_t>(std::min<std::uint64_t>(
        {found->second.send_credit, limits_.downlink_bytes - queued, kMaxRelayData}));
}

void Session::push_downlink(std::uint32_t stream, std::span<const std::uint8_t> data) {
    const auto found = streams_.find(stream);
    if (found == streams_.end() || data.empty()) return;
    found->second.send_credit -= std::min<std::uint64_t>(found->second.send_credit, data.size());
    // Coalesce into the last queued DATA of the same stream up to the relay
    // chunk size.
    if (!down_.empty() && down_.back().type == FrameType::data && down_.back().stream == stream) {
        auto& last = down_.back().bytes;
        const std::size_t have = last.size() - kFrameHeaderBytes;
        const std::size_t add = std::min(data.size(), kMaxRelayData - have);
        if (add != 0) {
            last.insert(last.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(add));
            put_frame_header(last, 0, FrameType::data, stream, static_cast<std::uint32_t>(have + add));
            downlink_pending_ += add;
            data = data.subspan(add);
        }
    }
    while (!data.empty()) {
        const std::size_t take = std::min(data.size(), kMaxRelayData);
        queue_frame(FrameType::data, stream, data.first(take));
        data = data.subspan(take);
    }
}

void Session::backend_closed(std::uint32_t stream) {
    const auto found = streams_.find(stream);
    if (found == streams_.end()) return;
    uplink_pending_ -= found->second.up.size() - found->second.up_offset;
    streams_.erase(found);
    windows_due_.erase(stream);
    remember_closed(stream);
    queue_frame(FrameType::close, stream, {});
}

std::vector<std::uint32_t> Session::streams() const {
    std::vector<std::uint32_t> out;
    out.reserve(streams_.size());
    for (const auto& [id, stream] : streams_) out.push_back(id);
    return out;
}

bool Session::has_downlink() const { return !down_.empty() || !windows_due_.empty(); }

std::vector<std::uint8_t> Session::take_batch() { return build_batch(); }

void Session::append_batch(std::vector<std::uint8_t>& out) { build_batch_into(out); }

Session::Down Session::poll_down(std::uint64_t cursor) {
    if (unacked_) {
        if (cursor == down_cursor_) return Down{Down::Kind::batch, down_cursor_ + 1, *unacked_};
        if (cursor != down_cursor_ + 1) return Down{Down::Kind::bad, down_cursor_, {}};
        unacked_.reset();  // the client has the batch: release it
        ++down_cursor_;
    } else if (cursor != down_cursor_) {
        return Down{Down::Kind::bad, down_cursor_, {}};
    }
    if (!has_downlink()) return Down{Down::Kind::wait, down_cursor_, {}};
    unacked_ = build_batch();
    return Down{Down::Kind::batch, down_cursor_ + 1, *unacked_};
}

bool Session::release_acked(std::uint64_t ack) {
    if (ack > down_seq_) return false;  // acknowledges a batch never sent
    if (ack <= down_acked_) return true;  // stale (a resent message's ack)
    down_acked_ = ack;
    while (!journal_.empty() && journal_.front().seq <= ack) {
        journal_bytes_ -= journal_.front().bytes.size();
        journal_.pop_front();
    }
    return true;
}

Session::Uplink Session::apply_message(std::span<const std::uint8_t> message) {
    if (message.empty()) return Uplink::fail;
    if (message[0] == kMessageAck) {
        if (message.size() < kMessageAckHeader) return Uplink::fail;
        const std::size_t pad = (static_cast<std::size_t>(message[9]) << 8) | message[10];
        if (message.size() != kMessageAckHeader + pad) return Uplink::fail;
        return release_acked(be64(message.subspan(1))) ? Uplink::ok : Uplink::fail;
    }
    if (message[0] != kMessageBatch || message.size() < kMessageBatchHeader) return Uplink::fail;
    const std::size_t pad = (static_cast<std::size_t>(message[17]) << 8) | message[18];
    if (message.size() < kMessageBatchHeader + pad) return Uplink::fail;
    const std::uint64_t seq = be64(message.subspan(1));
    if (!release_acked(be64(message.subspan(9)))) return Uplink::fail;
    if (seq <= last_up_seq_) return Uplink::ok;  // resent after a resume: applied already
    if (seq != last_up_seq_ + 1) return Uplink::fail;
    const auto frames = message.subspan(kMessageBatchHeader, message.size() - kMessageBatchHeader - pad);
    const auto result = apply(frames);
    if (result == Uplink::ok) {
        last_up_seq_ = seq;
        up_unacked_bytes_ += message.size();
    }
    return result;
}

void Session::append_message(std::vector<std::uint8_t>& out) {
    const std::size_t start = out.size();
    out.push_back(kMessageBatch);
    put_be64(out, ++down_seq_);
    put_be64(out, last_up_seq_);
    out.push_back(0);
    out.push_back(0);
    build_batch_into(out);
    pad_message(out, start, 17, limits_.pad_bucket_max);
    up_acked_sent_ = last_up_seq_;
    up_unacked_bytes_ = 0;
    Sent sent;
    sent.seq = down_seq_;
    sent.bytes.assign(out.begin() + static_cast<std::ptrdiff_t>(start), out.end());
    journal_bytes_ += sent.bytes.size();
    journal_.push_back(std::move(sent));
}

bool Session::ack_due(std::size_t min_bytes) const {
    return last_up_seq_ > up_acked_sent_ && up_unacked_bytes_ >= min_bytes;
}

void Session::append_ack(std::vector<std::uint8_t>& out) {
    const std::size_t start = out.size();
    out.push_back(kMessageAck);
    put_be64(out, last_up_seq_);
    out.push_back(0);
    out.push_back(0);
    pad_message(out, start, 9, limits_.pad_bucket_max);
    up_acked_sent_ = last_up_seq_;
    up_unacked_bytes_ = 0;
}

bool Session::resume(std::uint64_t client_ack) {
    // An ack below one already received is stale, not a loss: a rotating
    // bridge names its position when it opens the new socket and keeps
    // receiving (and acknowledging) on the old one meanwhile.
    return release_acked(client_ack);
}

void Session::close_all() {
    const auto ids = streams();
    streams_.clear();
    windows_due_.clear();
    uplink_pending_ = 0;
    for (const auto id : ids) {
        remember_closed(id);
        if (hooks_.closed) hooks_.closed(id);
    }
}

void Session::remember_closed(std::uint32_t stream) {
    if (closed_.insert(stream).second) closed_order_.push_back(stream);
    while (closed_order_.size() > limits_.tombstones) {
        closed_.erase(closed_order_.front());
        closed_order_.pop_front();
    }
}

void Session::queue_frame(FrameType type, std::uint32_t stream, std::span<const std::uint8_t> payload) {
    Queued item;
    item.type = type;
    item.stream = stream;
    item.bytes.reserve(kFrameHeaderBytes + payload.size());
    append_frame(item.bytes, type, stream, payload);
    downlink_pending_ += item.bytes.size();
    down_.push_back(std::move(item));
}

void Session::flush_windows() {
    for (const auto& [stream, delta] : windows_due_) {
        std::vector<std::uint8_t> frame;
        append_window(frame, stream, delta);
        Queued item{std::move(frame), FrameType::window, stream};
        downlink_pending_ += item.bytes.size();
        // Credit is urgent: it unblocks the client, so it goes first.
        down_.push_front(std::move(item));
    }
    windows_due_.clear();
}

std::vector<std::uint8_t> Session::build_batch() {
    std::vector<std::uint8_t> batch;
    build_batch_into(batch);
    return batch;
}

void Session::build_batch_into(std::vector<std::uint8_t>& out) {
    flush_windows();
    const std::size_t start = out.size();
    std::size_t frames = 0;
    while (!down_.empty() && frames < kMaxFramesPerBatch) {
        const auto& next = down_.front().bytes;
        const std::size_t size = out.size() - start;
        if (size != 0 && size + next.size() > limits_.batch_bytes) break;
        out.insert(out.end(), next.begin(), next.end());
        downlink_pending_ -= next.size();
        down_.pop_front();
        ++frames;
    }
}

}  // namespace mtdd::web
