#pragma once

// One WEB proxy relay session (docs/web-proxy.md): the client-side shared
// frames of protocol v1, per-stream credit in both directions, the HTTPS
// carrier's uplink sequence and replayable downlink cursor. No sockets: the
// gateway moves bytes between the session and each stream's backend.

#include "mtdd/web.hpp"

#include <array>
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
};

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
    // Client bytes waiting for the stream's backend.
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

    // Ends every stream (hooks.closed for each).
    void close_all();
    std::size_t uplink_pending() const { return uplink_pending_; }
    std::size_t downlink_pending() const { return downlink_pending_; }

private:
    struct Stream {
        std::vector<std::uint8_t> up;     // client DATA not yet written
        std::size_t up_offset{0};
        std::uint64_t recv_credit{kInitialCredit};  // client may still send
        std::uint64_t send_credit{kInitialCredit};  // relay may still send
        std::uint32_t window_due{0};      // credit to return in WINDOW
    };
    struct Queued {
        std::vector<std::uint8_t> bytes;
        FrameType type{FrameType::data};
        std::uint32_t stream{0};
    };

    void remember_closed(std::uint32_t stream);
    bool tombstoned(std::uint32_t stream) const { return closed_.count(stream) != 0; }
    void queue_frame(FrameType type, std::uint32_t stream, std::span<const std::uint8_t> payload);
    void flush_windows();
    std::vector<std::uint8_t> build_batch();
    void build_batch_into(std::vector<std::uint8_t>& out);

    SessionLimits limits_;
    Hooks hooks_;
    std::unordered_map<std::uint32_t, Stream> streams_;
    std::set<std::uint32_t> closed_;
    std::deque<std::uint32_t> closed_order_;
    std::deque<Queued> down_;
    std::map<std::uint32_t, std::uint32_t> windows_due_;  // ordered for determinism
    std::size_t uplink_pending_{0};
    std::size_t downlink_pending_{0};
    std::uint64_t last_up_seq_{0};
    std::array<std::uint8_t, 32> last_up_digest_{};
    // HTTPS downlink: the unacknowledged batch and the cursor values around it.
    std::uint64_t down_cursor_{0};
    std::optional<std::vector<std::uint8_t>> unacked_;
};

}  // namespace mtdd::web
