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

// Room for `more` uplink bytes behind the unwritten ones, up[offset..). A
// backend that always leaves a tail never empties the queue, so the bytes it
// took are dropped here, and only when the append would reallocate anyway:
// storage follows the backlog, not what the stream ever carried. The tail
// slides to the front when it is no longer than the dropped prefix (a byte
// moves at most once per byte written), otherwise a new buffer takes just
// the tail with room to grow.
void make_room(std::vector<std::uint8_t>& up, std::size_t& offset, std::size_t more) {
    if (offset == 0 || up.size() + more <= up.capacity()) return;
    const std::size_t unread = up.size() - offset;
    const auto tail = up.begin() + static_cast<std::ptrdiff_t>(offset);
    if (unread <= offset && unread + more <= up.capacity()) {
        std::copy(tail, up.end(), up.begin());
        up.resize(unread);
    } else {
        std::vector<std::uint8_t> grown;
        grown.reserve(unread + std::max(unread, more));
        grown.assign(tail, up.end());
        up.swap(grown);
    }
    offset = 0;
}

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
                make_room(stream.up, stream.up_offset, rest.size());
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
                const auto drop_from = [&](std::deque<Queued>& queue) {
                    for (auto it = queue.begin(); it != queue.end();) {
                        if (it->stream == frame.stream) {
                            downlink_pending_ -= it->bytes.size();
                            it = queue.erase(it);
                        } else {
                            ++it;
                        }
                    }
                };
                drop_from(urgent_down_);
                drop_from(bulk_down_);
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
    // Bulk streams leave the end of the budget to interactive ones.
    const std::size_t reserve = std::min(kInteractiveReserve, limits_.downlink_bytes / 4);
    const std::size_t bulk_budget = limits_.downlink_bytes - reserve;
    const bool interactive = found->second.down_queued < kInteractiveBytes;
    const std::size_t budget = interactive ? limits_.downlink_bytes : bulk_budget;
    if (queued >= budget) return 0;
    std::uint64_t room = std::min<std::uint64_t>({found->second.send_credit, budget - queued, kMaxRelayData});
    if (interactive && queued >= bulk_budget) {
        room = std::min<std::uint64_t>(room, kInteractiveBytes - found->second.down_queued);
    }
    return static_cast<std::size_t>(room);
}

void Session::push_downlink(std::uint32_t stream, std::span<const std::uint8_t> data) {
    const auto found = streams_.find(stream);
    if (found == streams_.end() || data.empty()) return;
    auto& s = found->second;
    s.send_credit -= std::min<std::uint64_t>(s.send_credit, data.size());
    // Coalesce into the last queued DATA of the same stream up to the frame
    // size.
    const std::size_t frame_max = std::clamp<std::size_t>(limits_.data_frame, 1, kMaxRelayData);
    const auto pick_bulk = [&](std::size_t next_bytes) {
        return s.bulk_frames != 0 || s.down_queued + next_bytes >= kInteractiveBytes;
    };
    const bool initial_bulk = pick_bulk(std::min(data.size(), frame_max));
    auto& queue = initial_bulk ? bulk_down_ : urgent_down_;
    if (!queue.empty() && queue.back().type == FrameType::data && queue.back().stream == stream) {
        auto& last = queue.back().bytes;
        const std::size_t have = last.size() - kFrameHeaderBytes;
        std::size_t max_add = frame_max - std::min(have, frame_max);
        if (!initial_bulk) {
            const std::size_t interactive_left =
                s.down_queued < kInteractiveBytes ? kInteractiveBytes - 1 - s.down_queued : 0;
            max_add = std::min(max_add, interactive_left);
        }
        const std::size_t add = std::min(data.size(), max_add);
        if (add != 0) {
            last.insert(last.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(add));
            put_frame_header(last, 0, FrameType::data, stream, static_cast<std::uint32_t>(have + add));
            downlink_pending_ += add;
            s.down_queued += add;
            data = data.subspan(add);
        }
    }
    while (!data.empty()) {
        const std::size_t take = std::min(data.size(), frame_max);
        const bool bulk = pick_bulk(kFrameHeaderBytes + take);
        queue_frame(FrameType::data, stream, data.first(take), bulk);
        data = data.subspan(take);
    }
}

void Session::backend_closed(std::uint32_t stream) {
    const auto found = streams_.find(stream);
    if (found == streams_.end()) return;
    const bool had_bulk = found->second.bulk_frames != 0;
    uplink_pending_ -= found->second.up.size() - found->second.up_offset;
    streams_.erase(found);
    windows_due_.erase(stream);
    remember_closed(stream);
    queue_frame(FrameType::close, stream, {}, had_bulk);
}

std::vector<std::uint32_t> Session::streams() const {
    std::vector<std::uint32_t> out;
    out.reserve(streams_.size());
    for (const auto& [id, stream] : streams_) out.push_back(id);
    return out;
}

bool Session::has_downlink() const {
    return !urgent_down_.empty() || !bulk_down_.empty() || !windows_due_.empty();
}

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
        const auto& front = journal_.front();
        if (front.orphaned) {
            --orphans_;
        } else if (front.carrier != 0) {
            track(front.carrier, front.bytes.size(), false);
        }
        journal_bytes_ -= front.bytes.size();
        journal_.pop_front();
    }
    return true;
}

void Session::track(std::uint64_t carrier, std::size_t bytes, bool add) {
    if (add) {
        inflight_[carrier] += bytes;
        return;
    }
    const auto found = inflight_.find(carrier);
    if (found == inflight_.end()) return;
    found->second -= std::min(found->second, bytes);
    if (found->second == 0) inflight_.erase(found);
}

std::size_t Session::inflight(std::uint64_t carrier) const {
    const auto found = inflight_.find(carrier);
    return found == inflight_.end() ? 0 : found->second;
}

void Session::orphan(std::uint64_t carrier) {
    if (carrier == 0 || inflight_.erase(carrier) == 0) return;
    for (auto& sent : journal_) {
        if (sent.carrier != carrier || sent.orphaned) continue;
        sent.carrier = 0;
        sent.orphaned = true;
        ++orphans_;
    }
}

std::size_t Session::next_orphan_bytes() const {
    if (orphans_ == 0) return 0;
    for (const auto& sent : journal_) {
        if (sent.orphaned) return sent.bytes.size();
    }
    return 0;
}

void Session::resend_orphan(std::vector<std::uint8_t>& out, std::uint64_t carrier, TimePoint now) {
    for (auto& sent : journal_) {
        if (!sent.orphaned) continue;
        out.insert(out.end(), sent.bytes.begin(), sent.bytes.end());
        sent.orphaned = false;
        sent.carrier = carrier;
        sent.at = now;
        --orphans_;
        track(carrier, sent.bytes.size(), true);
        return;
    }
}

std::optional<Session::Head> Session::oldest_unacked() const {
    if (journal_.empty()) return std::nullopt;
    const auto& front = journal_.front();
    return Head{front.orphaned ? 0 : front.carrier, front.at};
}

Session::Uplink Session::drain_early() {
    while (!early_.empty() && early_.begin()->first <= last_up_seq_ + 1) {
        auto first = early_.begin();
        if (first->first <= last_up_seq_) {  // applied meanwhile (a resent copy came first)
            early_bytes_ -= first->second.size();
            early_.erase(first);
            continue;
        }
        const auto result = apply(first->second);
        if (result != Uplink::ok) return result;  // retry: kept for the next call
        last_up_seq_ = first->first;
        up_unacked_bytes_ += first->second.size() + kMessageBatchHeader;
        early_bytes_ -= first->second.size();
        early_.erase(first);
    }
    return Uplink::ok;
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
    const auto frames = message.subspan(kMessageBatchHeader, message.size() - kMessageBatchHeader - pad);
    if (seq != last_up_seq_ + 1) {
        if (limits_.reorder_bytes == 0) return Uplink::fail;
        // Ahead of a batch still on its way over another socket: keep it if
        // there is room; otherwise it stays unacknowledged and comes again.
        constexpr std::uint64_t kMaxAhead = 1U << 16;
        if (seq - last_up_seq_ <= kMaxAhead && !early_.count(seq) &&
            early_bytes_ + frames.size() <= limits_.reorder_bytes) {
            early_.emplace(seq, std::vector<std::uint8_t>(frames.begin(), frames.end()));
            early_bytes_ += frames.size();
        }
        return Uplink::ok;
    }
    const auto result = apply(frames);
    if (result != Uplink::ok) return result;
    last_up_seq_ = seq;
    up_unacked_bytes_ += message.size();
    // This one is in; kept batches it unblocked follow (one without room
    // waits for drain_early(), which the gateway calls as backends drain).
    return drain_early() == Uplink::fail ? Uplink::fail : Uplink::ok;
}

void Session::begin_message(std::vector<std::uint8_t>& out, std::size_t& start) {
    start = out.size();
    out.push_back(kMessageBatch);
    put_be64(out, ++down_seq_);
    put_be64(out, last_up_seq_);
    out.push_back(0);
    out.push_back(0);
}

void Session::end_message(std::vector<std::uint8_t>& out, std::size_t start, std::uint64_t carrier, TimePoint at,
                          bool journal_only) {
    pad_message(out, start, 17, limits_.pad_bucket_max);
    up_acked_sent_ = last_up_seq_;
    up_unacked_bytes_ = 0;
    Sent sent;
    sent.seq = down_seq_;
    if (journal_only) sent.bytes = std::move(out);
    else sent.bytes.assign(out.begin() + static_cast<std::ptrdiff_t>(start), out.end());
    sent.carrier = carrier;
    sent.at = at;
    journal_bytes_ += sent.bytes.size();
    if (carrier != 0) track(carrier, sent.bytes.size(), true);
    journal_.push_back(std::move(sent));
}

void Session::journal_message() {
    std::vector<std::uint8_t> wire;
    std::size_t start = 0;
    begin_message(wire, start);
    build_batch_into(wire);
    end_message(wire, start, 0, {}, true);
}

void Session::append_message(std::vector<std::uint8_t>& out) {
    std::size_t start = 0;
    begin_message(out, start);
    build_batch_into(out);
    end_message(out, start, 0, {});
}

void Session::append_message(std::vector<std::uint8_t>& out, std::uint64_t carrier, TimePoint now,
                             std::size_t max_bytes) {
    std::size_t start = 0;
    begin_message(out, start);
    build_batch_into(out, std::max<std::size_t>(max_bytes, 1));
    end_message(out, start, carrier, now);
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

bool Session::shed(std::size_t max_journal) {
    if (journal_.size() > max_journal) return false;
    // Streams the client may still think open: the live ones, and those
    // whose CLOSE waits in a queue or in a batch about to lose its frames.
    std::set<std::uint32_t> ids;
    if (streams_.size() > limits_.tombstones) return false;
    for (const auto& [id, stream] : streams_) ids.insert(id);
    for (const auto* queue : {&urgent_down_, &bulk_down_}) {
        for (const auto& item : *queue) {
            if (item.type == FrameType::close) ids.insert(item.stream);
            if (ids.size() > limits_.tombstones) return false;
        }
    }
    for (const auto& sent : journal_) {
        const auto bytes = std::span<const std::uint8_t>(sent.bytes);
        if (bytes.size() < kMessageBatchHeader) return false;
        const std::size_t pad = (static_cast<std::size_t>(bytes[17]) << 8) | bytes[18];
        if (pad > bytes.size() - kMessageBatchHeader) return false;
        auto frames = bytes.subspan(kMessageBatchHeader, bytes.size() - kMessageBatchHeader - pad);
        while (!frames.empty()) {
            FrameView frame;
            std::size_t used = 0;
            if (parse_frame(frames, frame, used) != FrameStatus::ok) return false;
            if (frame.type == FrameType::close) ids.insert(frame.stream);
            if (ids.size() > limits_.tombstones) return false;
            frames = frames.subspan(used);
        }
    }
    close_all();
    decltype(streams_){}.swap(streams_);
    decltype(urgent_down_){}.swap(urgent_down_);
    decltype(bulk_down_){}.swap(bulk_down_);
    downlink_pending_ = 0;
    early_ = {};
    early_bytes_ = 0;
    inflight_ = {};
    orphans_ = 0;
    // The same batches, empty: header (seq and the ack it carried), padding.
    journal_bytes_ = 0;
    for (auto& sent : journal_) {
        std::vector<std::uint8_t> empty;
        empty.reserve(kMessageBatchHeader + padding_for(kMessageBatchHeader, limits_.pad_bucket_max));
        empty.insert(empty.end(), sent.bytes.begin(), sent.bytes.begin() + 17);
        empty.push_back(0);
        empty.push_back(0);
        pad_message(empty, 0, 17, limits_.pad_bucket_max);
        sent.bytes = std::move(empty);
        sent.carrier = 0;
        sent.orphaned = false;
        journal_bytes_ += sent.bytes.size();
    }
    for (const auto id : ids) queue_frame(FrameType::close, id, {});
    while (has_downlink()) journal_message();
    // A pending CLOSE may predate hundreds of client-initiated closes.
    // Prioritize all ids we just asked the bridge to retire, even if they
    // already fell out of the normal tombstone window.
    constexpr std::size_t kKeepTombstones = 256;
    const auto keep = std::min(kKeepTombstones, limits_.tombstones);
    std::deque<std::uint32_t> order(ids.begin(), ids.end());
    for (auto it = closed_order_.rbegin(); it != closed_order_.rend() && ids.size() < keep; ++it) {
        if (ids.insert(*it).second) order.push_front(*it);
    }
    closed_.swap(ids);
    closed_order_.swap(order);
    return true;
}

void Session::remember_closed(std::uint32_t stream) {
    if (closed_.insert(stream).second) closed_order_.push_back(stream);
    while (closed_order_.size() > limits_.tombstones) {
        closed_.erase(closed_order_.front());
        closed_order_.pop_front();
    }
}

void Session::queue_frame(FrameType type, std::uint32_t stream, std::span<const std::uint8_t> payload, bool bulk) {
    Queued item;
    item.type = type;
    item.stream = stream;
    item.bytes.reserve(kFrameHeaderBytes + payload.size());
    append_frame(item.bytes, type, stream, payload);
    downlink_pending_ += item.bytes.size();
    if (type == FrameType::data) {
        const auto found = streams_.find(stream);
        if (found != streams_.end()) {
            found->second.down_queued += item.bytes.size();
            if (bulk) ++found->second.bulk_frames;
        }
    }
    (bulk ? bulk_down_ : urgent_down_).push_back(std::move(item));
}

void Session::flush_windows() {
    for (const auto& [stream, delta] : windows_due_) {
        std::vector<std::uint8_t> frame;
        append_window(frame, stream, delta);
        Queued item{std::move(frame), FrameType::window, stream};
        downlink_pending_ += item.bytes.size();
        // Credit is urgent: it unblocks the client, so it goes first.
        urgent_down_.push_front(std::move(item));
    }
    windows_due_.clear();
}

std::vector<std::uint8_t> Session::build_batch() {
    std::vector<std::uint8_t> batch;
    build_batch_into(batch);
    return batch;
}

void Session::build_batch_into(std::vector<std::uint8_t>& out, std::size_t max_bytes) {
    flush_windows();
    const std::size_t limit = max_bytes == 0 ? limits_.batch_bytes : std::min(max_bytes, limits_.batch_bytes);
    const std::size_t start = out.size();
    std::size_t frames = 0;
    bool full = false;
    const auto take = [&](const Queued& item, bool from_bulk) {
        const std::size_t size = out.size() - start;
        if (frames >= kMaxFramesPerBatch || (size != 0 && size + item.bytes.size() > limit)) {
            full = true;
            return false;
        }
        out.insert(out.end(), item.bytes.begin(), item.bytes.end());
        downlink_pending_ -= item.bytes.size();
        if (item.type == FrameType::data) {
            const auto found = streams_.find(item.stream);
            if (found != streams_.end()) {
                found->second.down_queued -= std::min(found->second.down_queued, item.bytes.size());
                if (from_bulk && found->second.bulk_frames != 0) --found->second.bulk_frames;
            }
        }
        ++frames;
        return true;
    };
    // First what must not wait behind bulk data (stream 0, WINDOWs, interactive
    // frames and short closed streams), then bulk frames in order.
    while (!full && !urgent_down_.empty() && take(urgent_down_.front(), false)) urgent_down_.pop_front();
    while (!full && !bulk_down_.empty() && take(bulk_down_.front(), true)) bulk_down_.pop_front();
}

}  // namespace mtdd::web
