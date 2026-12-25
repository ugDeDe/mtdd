#pragma once

// One WEB proxy relay session (docs/web-proxy.md): the client-side shared
// frames of protocol v1, per-stream credit in both directions, the HTTPS
// carrier's uplink sequence and replayable downlink cursor. No sockets: the
// gateway moves bytes between the session and each stream's backend.

#include "mtdd/web.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <unordered_map>
#include <vector>

namespace mtdd::web {

// Streams with less than this queued for the client are interactive: a
// handshake, a request's answer. Their frames go ahead of bulk transfers in a
// batch, and the last kInteractiveReserve bytes of the downlink budget are
// kept for them, so a new stream does not wait behind a large download.
inline constexpr std::size_t kInteractiveBytes = 16U * 1024U;
inline constexpr std::size_t kInteractiveReserve = 256U * 1024U;

struct SessionLimits {
    std::size_t max_streams{64};
    // Client DATA accepted but not yet written to backends, all streams.
    std::size_t uplink_bytes{16U << 20};
    // Relay frames queued for the client (DATA, WINDOW, CLOSE).
    std::size_t downlink_bytes{4U << 20};
    // Largest downlink batch (one HTTPS body or one WebSocket message).
    std::size_t batch_bytes{2U << 20};
    // Closed stream ids remembered so late frames of a close race are ignored.
    std::size_t tombstones{4096};
    // v2 messages to the client are padded to buckets up to this (0 = off).
    std::size_t pad_bucket_max{0};
    // Largest DATA payload of one downlink frame (striped sessions use small
    // frames, so a message can stay below a socket's volume limit).
    std::size_t data_frame{kMaxRelayData};
    // v2 uplink batches that arrive ahead of the next one are kept up to this
    // many bytes until the gap fills (striped sessions: batches travel over
    // several sockets). 0 = strict order, a gap is a protocol error.
    std::size_t reorder_bytes{0};
};

// Carrier protocol v2 message kinds (WebSocket, bridge <-> server only).
inline constexpr std::uint8_t kMessageBatch = 0x01;
inline constexpr std::uint8_t kMessageAck = 0x02;
inline constexpr std::size_t kMessageBatchHeader = 19;  // kind, seq, ack, pad
inline constexpr std::size_t kMessageAckHeader = 11;    // kind, ack, pad
// Padding buckets: a message shorter than `bucket_max` grows to the next
// power of two (at least kPadMinBucket, at most bucket_max); 0 = none.
inline constexpr std::size_t kPadMinBucket = 128;
inline constexpr std::size_t kPadMaxBucket = 16384;
std::size_t padding_for(std::size_t length, std::size_t bucket_max) noexcept;

class Session {
public:
    // open(stream) creates the stream's backend; false refuses the stream
    // (CLOSE goes back, the session continues). closed(stream) drops the
    // backend after a client CLOSE or session end.
    // write(stream, data): optional; writes client DATA straight to the
    // stream's backend when nothing is queued before it and returns how much
    // went out (the rest is queued). Credit is returned as for queued bytes.
    struct Hooks {
        std::function<bool(std::uint32_t)> open;
        std::function<void(std::uint32_t)> closed;
        std::function<std::size_t(std::uint32_t, std::span<const std::uint8_t>)> write;
    };

    enum class Uplink { ok, retry, fail };

    Session(SessionLimits limits, Hooks hooks);
    ~Session();
    Session(const Session&) = delete;
    Session& operator=(const Session&) = delete;

    // Applies a batch of client frames (an HTTPS body or a WebSocket message).
    // All-or-nothing: `retry` when the DATA would not fit the uplink budget
    // (nothing applied), `fail` on any protocol violation (the session must
    // end). HELLO is accepted only through create().
    Uplink apply(std::span<const std::uint8_t> batch);

    // HTTPS uplink with sequence numbers: seq == last+1 applies; seq == last
    // with the identical body is acknowledged again (a retry whose response
    // was lost); anything else fails.
    Uplink apply_sequenced(std::uint64_t seq, std::span<const std::uint8_t> body);
    std::uint64_t last_up_seq() const { return last_up_seq_; }

    // --- backend side -----------------------------------------------------
    // Client bytes waiting for the stream's backend. Valid until the next
    // apply*(), drain_early() or end of the stream; uplink_written() keeps
    // the unwritten rest in place.
    std::span<const std::uint8_t> uplink(std::uint32_t stream) const;
    // `n` of them reached the backend: the credit goes back to the client.
    void uplink_written(std::uint32_t stream, std::size_t n);
    // How much backend output may be read for the stream now (client credit
    // and downlink room), at most kMaxRelayData.
    std::size_t downlink_room(std::uint32_t stream) const;
    // Backend output; at most downlink_room(stream) bytes.
    void push_downlink(std::uint32_t stream, std::span<const std::uint8_t> data);
    // The backend ended: CLOSE goes to the client, the stream is forgotten.
    void backend_closed(std::uint32_t stream);
    bool live(std::uint32_t stream) const { return streams_.count(stream) != 0; }
    std::vector<std::uint32_t> streams() const;
    std::size_t stream_count() const { return streams_.size(); }

    // --- downlink -----------------------------------------------------------
    bool has_downlink() const;
    // WebSocket: the next batch of whole frames (empty when nothing queued).
    std::vector<std::uint8_t> take_batch();
    // The same batch appended to `out` (no intermediate buffer).
    void append_batch(std::vector<std::uint8_t>& out);

    struct Down {
        enum class Kind { batch, wait, bad } kind{Kind::wait};
        std::uint64_t cursor{0};                // value for X-Down-Cursor
        std::span<const std::uint8_t> body;     // valid until the next call
    };
    // HTTPS downlink poll with the client's cursor. `batch`: a new batch or the
    // byte-identical replay of the unacknowledged one; `wait`: nothing queued
    // (park, then answer 204 with `cursor` or call again); `bad`: a cursor the
    // session never issued.
    Down poll_down(std::uint64_t cursor);

    // --- resumable WebSocket (carrier protocol v2) --------------------------
    // Each WebSocket message is BATCH (kind 0x01 | seq:u64 | ack:u64 |
    // pad:u16 | relay frames | pad bytes) or ACK (kind 0x02 | ack:u64 |
    // pad:u16 | pad bytes), big-endian; padding is ignored. `seq` numbers the
    // sender's batches from 1; `ack` is the last batch received from the
    // peer. Unacknowledged downlink batches stay in a journal and count
    // against the downlink budget, so a new WebSocket of the session can
    // replay them (resume()); the bridge resends its own unacknowledged
    // batches, and the ones already applied are skipped here.

    // One client message. `retry`: nothing applied (hold it and call again);
    // `fail`: the session must end. A batch past the next one is a protocol
    // error unless limits.reorder_bytes keeps it (then it is applied once the
    // gap fills; one that does not fit is dropped unacknowledged, and the
    // client sends it again).
    Uplink apply_message(std::span<const std::uint8_t> message);
    // The next BATCH (journaled) appended to `out`; call when has_downlink().
    void append_message(std::vector<std::uint8_t>& out);
    // For carriers that send directly from the replay journal.
    void journal_message();
    // An ACK of the uplink is owed: at least `min_bytes` of client batch
    // bytes applied since the last acknowledgment (0: any).
    bool ack_due(std::size_t min_bytes) const;
    // A standalone ACK (always valid, also as a heartbeat).
    void append_ack(std::vector<std::uint8_t>& out);
    // A new WebSocket of the session: the client has every batch up to
    // `client_ack` (or up to a higher ack it sent before). False when it
    // acknowledges a batch never sent (the session must end); otherwise
    // journal() holds what to send again, in order.
    bool resume(std::uint64_t client_ack);
    std::size_t journal_size() const { return journal_.size(); }
    std::span<const std::uint8_t> journal(std::size_t i) const { return journal_[i].bytes; }
    std::uint64_t journal_sequence(std::size_t i) const { return journal_[i].seq; }
    std::size_t journal_bytes() const { return journal_bytes_; }
    // The oldest unacknowledged batch: what the peer waits for next.
    std::size_t journal_head_bytes() const { return journal_.empty() ? 0 : journal_.front().bytes.size(); }
    std::uint64_t last_down_seq() const { return down_seq_; }

    // --- striped sessions (several WebSockets at once) ------------------------
    // Every journaled batch remembers the carrier (a socket id, never 0) it
    // last went out on and when. A carrier that goes away leaves its
    // unacknowledged batches orphaned (carrier 0) until they go out again.
    using TimePoint = std::chrono::steady_clock::time_point;
    // The next BATCH, at most `max_bytes` of relay frames (one frame always
    // goes), journaled as sent on `carrier` at `now`.
    void append_message(std::vector<std::uint8_t>& out, std::uint64_t carrier, TimePoint now,
                        std::size_t max_bytes);
    // Unacknowledged bytes last sent on `carrier`.
    std::size_t inflight(std::uint64_t carrier) const;
    void orphan(std::uint64_t carrier);
    bool has_orphans() const { return orphans_ != 0; }
    // Size of the orphan resend_orphan() would send next (0: none).
    std::size_t next_orphan_bytes() const;
    // The oldest orphan sent again on `carrier` (call when has_orphans()).
    void resend_orphan(std::vector<std::uint8_t>& out, std::uint64_t carrier, TimePoint now);
    // The oldest unacknowledged batch: what the client waits for first.
    struct Head {
        std::uint64_t carrier{0};  // 0: orphaned
        TimePoint at{};
    };
    std::optional<Head> oldest_unacked() const;
    // Applies kept-ahead uplink batches that the gap no longer blocks.
    Uplink drain_early();
    std::size_t early_bytes() const { return early_bytes_; }

    // Ends every stream (hooks.closed for each).
    void close_all();
    // Idle phase of a resumable session (web.idle_grace_seconds): ends every
    // stream (hooks.closed for each), drops queued and early data, and keeps
    // only the sequence state. Every unacknowledged batch keeps its seq with
    // no relay frames (the bridge accepts only seq == last + 1), and one more
    // batch CLOSEs the streams the client may still think open. False, with
    // nothing changed, if more than `max_journal` batches are unacknowledged
    // or the pending CLOSE ids would exceed the tombstone budget.
    bool shed(std::size_t max_journal);
    void set_batch_limits(std::size_t batch_bytes, std::size_t data_frame) noexcept {
        limits_.batch_bytes = batch_bytes;
        limits_.data_frame = data_frame;
    }
    std::size_t uplink_pending() const { return uplink_pending_; }
    std::size_t downlink_pending() const { return downlink_pending_; }
    std::size_t queue_bytes() const {
        return uplink_pending_ + downlink_pending_ + early_bytes_ + journal_bytes_ +
               (unacked_ ? unacked_->size() : 0);
    }

private:
    friend struct SessionProbe;  // tests: uplink storage (web_cases_uplink.cpp)

    struct Stream {
        std::vector<std::uint8_t> up;     // client DATA not yet written
        std::size_t up_offset{0};
        std::uint64_t recv_credit{kInitialCredit};  // client may still send
        std::uint64_t send_credit{kInitialCredit};  // relay may still send
        std::uint32_t window_due{0};      // credit to return in WINDOW
        std::size_t down_queued{0};       // its DATA bytes in urgent_down_ + bulk_down_
        std::size_t bulk_frames{0};       // its DATA frames currently in bulk_down_
    };
    struct Queued {
        std::vector<std::uint8_t> bytes;
        FrameType type{FrameType::data};
        std::uint32_t stream{0};
    };

    void remember_closed(std::uint32_t stream);
    bool tombstoned(std::uint32_t stream) const { return closed_.count(stream) != 0; }
    void queue_frame(FrameType type, std::uint32_t stream, std::span<const std::uint8_t> payload, bool bulk = false);
    void flush_windows();
    std::vector<std::uint8_t> build_batch();
    void build_batch_into(std::vector<std::uint8_t>& out, std::size_t max_bytes = 0);
    void begin_message(std::vector<std::uint8_t>& out, std::size_t& start);
    void end_message(std::vector<std::uint8_t>& out, std::size_t start, std::uint64_t carrier, TimePoint at,
                     bool journal_only = false);
    void track(std::uint64_t carrier, std::size_t bytes, bool add);

    SessionLimits limits_;
    Hooks hooks_;
    std::unordered_map<std::uint32_t, Stream> streams_;
    std::set<std::uint32_t> closed_;
    std::deque<std::uint32_t> closed_order_;
    std::deque<Queued> urgent_down_;
    std::deque<Queued> bulk_down_;
    std::map<std::uint32_t, std::uint32_t> windows_due_;  // ordered for determinism
    std::size_t uplink_pending_{0};
    std::size_t downlink_pending_{0};
    std::uint64_t last_up_seq_{0};
    std::array<std::uint8_t, 32> last_up_digest_{};
    // HTTPS downlink: the unacknowledged batch and the cursor values around it.
    std::uint64_t down_cursor_{0};
    std::optional<std::vector<std::uint8_t>> unacked_;
    // Resumable WebSocket: sent batches the client has not acknowledged.
    struct Sent {
        std::uint64_t seq{0};
        std::vector<std::uint8_t> bytes;  // the whole message
        std::uint64_t carrier{0};         // striped: the socket it last went on (0: none)
        TimePoint at{};
        bool orphaned{false};             // its socket went away before the ack
    };
    bool release_acked(std::uint64_t ack);
    std::deque<Sent> journal_;
    std::size_t journal_bytes_{0};
    std::unordered_map<std::uint64_t, std::size_t> inflight_;  // carrier -> unacked bytes
    std::size_t orphans_{0};
    // Uplink batches (their relay frames) received ahead of the next one.
    std::map<std::uint64_t, std::vector<std::uint8_t>> early_;
    std::size_t early_bytes_{0};
    std::uint64_t down_seq_{0};         // last BATCH sent
    std::uint64_t down_acked_{0};       // highest ack from the client
    std::uint64_t up_acked_sent_{0};    // last uplink seq we acknowledged
    std::size_t up_unacked_bytes_{0};   // client batch bytes applied since then
};

}  // namespace mtdd::web
