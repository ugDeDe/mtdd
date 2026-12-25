#include "internal.hpp"
#include "random.hpp"
#include "retry.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <mutex>
#include <optional>
#include <span>
#include <utility>
#include <vector>

namespace mtdd {

void Runtime::Impl::on_me_ready(MeConn& me, Time now) {
    if (me.state == MeConn::State::ready) return;
    // Socket events run before deadline dispatch. Never promote a waiter
    // whose budget expired in the same round, or send its queued requests.
    for (auto* client = me.first_client; client;) {
        auto* next = client->me_next;
        if (client->deadline_kind == Client::DeadlineKind::wait_me &&
            deadlines_.expired(client->token, now)) {
            on_client_deadline(*client, now);
        }
        client = next;
    }
    me.state = MeConn::State::ready;
    me.candidate = 0;
    me.attempt = 0;
    deadlines_.erase(me.token);
    note_me_dial_result(me, true, now);
    // Successor-first replacement: publish this generation as the serving one
    // BEFORE any victim starts draining. Readiness and client routing therefore
    // never observe a gap: the previous generation keeps taking clients and
    // counting for /v1/ready until this very moment.
    if (!me.draining) {
        if (const auto found = me_pool_.find(me.dc); found != me_pool_.end()) {
            DcPool& pool = found->second;
            if (me.generation > pool.serving_generation) {
                pool.serving_generation = me.generation;
            }
            if (me.generation < pool.serving_generation) {
                // A superseded generation must never become the serving one.
                me.revoke_endpoint_drain();
                me.draining = true;
                me.draining_deadline = now + detail::me_drain_deadline();
            } else {
                drain_me_generations_below(pool, pool.serving_generation, now);
            }
        }
    }
    publish_me_pool(me.dc);
    for (auto* client = me.first_client; client; client = client->me_next) {
        if (client->deadline_kind == Client::DeadlineKind::wait_me) {
            client->deadline_kind = Client::DeadlineKind::idle;
            deadlines_.set(client->token, client->last_activity + config_.idle_timeout);
        }
    }
    recompute_ready();
    pump_me_out(me);
    pump_me_ready_queue(me, now);
    update_me_interest(me);
    // Start a fresh keepalive window for this TCP connection.
    me.reset_ping_history();
    me.unanswered_pings = 0;
    if (me.stall_probe_until == Time{}) {
        schedule_me_ping(me, now);
    } else if (now < me.stall_probe_until) {
        send_me_ping(me, now);
    }
}

bool Runtime::Impl::push_me_bytes(MeConn& me, std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return true;
    try {
        std::vector<std::uint8_t> frame(bytes.begin(), bytes.end());
        return push_me_frame(me, std::move(frame));
    } catch (const std::bad_alloc&) {
        // Same treatment as a full writer: this ME connection cannot accept the
        // frame, but the reactor itself must not see an exception.
        return false;
    }
}

bool Runtime::Impl::push_me_frame(MeConn& me, std::vector<std::uint8_t>&& frame) {
    if (frame.empty()) return true;
    if (me.frame_bytes + frame.size() > me_frame_capacity()) return false;
    // Stage first, then charge: a bad_alloc from the deque must surface as an
    // admission failure of this ME connection (the caller defers a failure or
    // fails the session), never as an exception escaping into run().
    try {
        me.stage_frame(std::move(frame));
    } catch (const std::bad_alloc&) {
        return false;
    }
    reaccount(me);
    pump_me_out(me);
    return true;
}

void Runtime::Impl::pump_me_out(MeConn& me) {
    if (!me.out) return;
    if (me.ring_send_pending) return;
    if (!seal_me_out(me)) {
        defer_me_failure(me);
        return;
    }
    if (ring_ && ring_->direct_relay && me.fd.valid() && me.state == MeConn::State::ready) {
        if (!me.fast_out.empty() || !me.out->empty()) {
            if (start_ring_me_send(me)) {
                reaccount(me);
                update_me_interest(me);
                return;
            }
        }
    }
    if (!me.fast_out.empty()) {
        // CBC stream order: fast_out, then out, then frames. Keep the
        // unsent suffix in place across EPOLLOUT, even on repeated EAGAIN.
        if (me.fd.valid()) {
            const auto tail = std::span<const std::uint8_t>(me.fast_out).subspan(me.fast_offset);
            const ssize_t sent = ::send(me.fd.get(), tail.data(), tail.size(),
                                        MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0) {
                me.fast_offset += static_cast<std::size_t>(sent);
                me.tx_bytes += static_cast<std::size_t>(sent);
                if (me.first_reply_writes != 0) note_me_first_writes(me);
            } else if (sent < 0 && errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                defer_me_failure(me);
                return;
            }
        }
        if (me.fast_offset != me.fast_out.size()) {
            if (me.fast_offset >= me.fast_out.capacity() / 4) {
                me.compact_fast_out();
            }
            reaccount(me);
            update_me_interest(me);
            return;
        }
        me.fast_offset = 0;
        me.fast_out.clear();
        const std::size_t keep = std::min(me.out->max_bytes(), std::size_t{1U << 20});
        if (me.fast_out.capacity() > keep) me.clear_fast_out();
    }
    while (!me.frames.empty()) {
        StagedFrame& frame = me.frames.front();
        const std::size_t space = me.out->max_bytes() - me.out->bytes();
        if (space == 0) break;
        const std::size_t remaining = frame.bytes.size() - frame.offset;
        const std::size_t take = std::min(space, remaining);
        const auto status = me.out->append(
            std::span<const std::uint8_t>(frame.bytes).subspan(frame.offset, take));
        if (status != io::AppendStatus::ok) {
            if (status == io::AppendStatus::allocation_failure) defer_me_failure(me);
            return;
        }
        frame.offset += take;
        if (frame.offset == frame.bytes.size()) {
            me.frame_bytes -= frame.bytes.size();
            me.frame_capacity -= frame.bytes.capacity();
            me.frames.pop_front();
        } else {
            break;
        }
    }
    if (me.fd.valid() && !me.out->empty()) {
        // Requests of a whole reactor iteration are written at once.
        const auto result =
            me.out->flush_to(me.fd.get(), std::max(detail::kWriteBatch, me.out->bytes()));
        if (result.status == io::FlushStatus::error) {
            defer_me_failure(me);
            return;
        }
        me.tx_bytes += result.bytes_written;
        if (result.bytes_written != 0 && me.first_reply_writes != 0) {
            note_me_first_writes(me);
        }
    }
    reaccount(me);
    update_me_interest(me);
}

void Runtime::Impl::sample_me_first_reply(MeConn& me, Client& client, Time now) noexcept {
    using Event = control::MeFirstReplyEvent;
    client.first_reply_slot = detail::kMeFirstReplyUnsampled;
    if (!me.budget_paused && client.last_me_payload == Time{} && !client.close_requested) {
        for (std::uint8_t index = 0; index < detail::kMeFirstReplySlots; ++index) {
            auto& sample = me.first_replies[index];
            if (sample.token != 0) {
                if (now - sample.since < detail::kMeFirstReplyMaxAge) continue;
                stats_.me_first_reply(worker_index_, me.dc, Event::censored);
            }
            // Both paths start with an empty overflow queue. Any
            // newly staged overflow therefore has offset zero in that queue.
            sample = {client.token, me.tx_bytes + me.pending_out_bytes() + me.frame_bytes, now};
            me.first_reply_writes |= 1U << index;
            client.first_reply_slot = index;
            stats_.me_first_reply(worker_index_, me.dc, Event::sampled);
            return;
        }
    }
    stats_.me_first_reply(worker_index_, me.dc, Event::skipped);
}

void Runtime::Impl::note_me_first_writes(MeConn& me) noexcept {
    using Event = control::MeFirstReplyEvent;
    Time now{};
    for (auto pending = me.first_reply_writes; pending != 0; pending &= pending - 1) {
        const auto index = static_cast<std::size_t>(std::countr_zero(pending));
        auto& sample = me.first_replies[index];
        if (sample.write_end > me.tx_bytes) continue;
        if (now == Time{}) now = Clock::now();
        me.first_reply_writes &= ~(1U << index);
        if (now - sample.since >= detail::kMeFirstReplyMaxAge) {
            sample = {};
            stats_.me_first_reply(worker_index_, me.dc, Event::censored);
            continue;
        }
        sample.write_end = 0;
        sample.since = now;
        stats_.me_first_reply(worker_index_, me.dc, Event::sent);
    }
}

void Runtime::Impl::finish_me_first_reply(MeConn& me, Client& client, Time reply_at) noexcept {
    using Event = control::MeFirstReplyEvent;
    const auto index = client.first_reply_slot;
    client.first_reply_slot = detail::kMeFirstReplyUnsampled;
    auto& sample = me.first_replies[index];
    if (sample.token != client.token) return;  // forgotten or reused slot
    me.first_reply_writes &= ~(1U << index);
    auto event = Event::censored;
    const auto elapsed = reply_at - sample.since;
    if (reply_at != Time{} && sample.write_end == 0 &&
        elapsed < detail::kMeFirstReplyMaxAge && elapsed >= Clock::duration::zero()) {
        if (elapsed < std::chrono::seconds{1}) {
            event = Event::reply_lt_1s;
            me.last_fast_first_reply = reply_at;
        } else if (elapsed < std::chrono::seconds{3}) event = Event::reply_1_to_3s;
        else if (elapsed < std::chrono::seconds{7}) event = Event::reply_3_to_7s;
        else event = Event::reply_ge_7s;
    }
    sample = {};
    stats_.me_first_reply(worker_index_, me.dc, event);
}

void Runtime::Impl::clear_me_first_replies(MeConn& me) noexcept {
    if (me.dc >= 0) return;
    const auto count = std::ranges::count_if(me.first_replies,
                                            [](const auto& sample) { return sample.token != 0; });
    me.first_replies = {};
    me.first_reply_writes = 0;
    me.last_fast_first_reply = Time{};
    stats_.me_first_reply(worker_index_, me.dc, control::MeFirstReplyEvent::censored,
                          static_cast<std::uint64_t>(count));
}

Runtime::Impl::MeRequestStage Runtime::Impl::stage_me_request(
    MeConn& me, Client& client, std::span<const std::uint8_t> payload, bool quick_ack, Time now) {
    using Session = protocol::MiddleEndSession;
    // fast_out takes the request in the clear, flush_pending_me() encrypts it.
    // The other queues hold encrypted bytes only, all of them behind fast_out:
    // filling them now would encrypt this connection on its own.
    const bool fast = me.prepare_fast_out(payload.size() + detail::kMeEncodeOverhead);
    if (!fast && me.fast_plain != 0) return MeRequestStage::full;
    auto& output = fast ? me.fast_out : me_encode_buffer_;
    if (!fast) output.clear();
    const std::size_t before = output.size();
    try {
        const auto status = me.session->encode_client_message(
            client.conn_id, payload, client.peer_wire, client.tls->proto_tag(), quick_ack, output,
            client.active_ad_tag(), fast ? Session::Sealing::later : Session::Sealing::now);
        if (status != protocol::Status::Ok) {
            if (fast) reaccount(me);
            return me.session->state() == Session::State::Failed ? MeRequestStage::failed
                                                                 : MeRequestStage::refused;
        }
    } catch (const std::exception&) {
        if (fast) reaccount(me);
        return MeRequestStage::failed;
    }
    if (fast) {
        me.fast_plain += output.size() - before;
    } else if (!stage_me_bytes(me, output)) {
        return MeRequestStage::failed;
    }
    note_staged_me_request(me, client, now);
    schedule_me_flush(me);
    return MeRequestStage::staged;
}

bool Runtime::Impl::seal_me_out(MeConn& me) noexcept {
    if (me.fast_plain == 0) return true;
    const protocol::MiddleEndSession::Unsealed one = me.unsealed();
    protocol::MiddleEndSession::seal({&one, 1});
    return me.note_sealed();
}

void Runtime::Impl::seal_me_out(std::span<const std::uint64_t> tokens) noexcept {
    std::array<protocol::MiddleEndSession::Unsealed, detail::kMeSealBatch> batch;
    std::array<MeConn*, detail::kMeSealBatch> owners;
    std::size_t count = 0;
    const auto seal = [&] {
        protocol::MiddleEndSession::seal(std::span(batch).first(count));
        for (std::size_t i = 0; i < count; ++i) (void)owners[i]->note_sealed();
        count = 0;
    };
    for (const std::uint64_t token : tokens) {
        MeConn* me = find_me(token);
        if (me == nullptr || me->fast_plain == 0 || me->failure_deferred) continue;
        owners[count] = me;
        batch[count] = me->unsealed();
        if (++count == batch.size()) seal();
    }
    seal();
}

bool Runtime::Impl::stage_me_bytes(MeConn& me, std::span<const std::uint8_t> bytes) {
    if (bytes.empty()) return true;
    if (!me.out) return false;
    if (!me.fast_out.empty() && me.prepare_fast_out(bytes.size())) {
        me.fast_out.insert(me.fast_out.end(), bytes.begin(), bytes.end());
        return true;
    }
    std::size_t moved = 0;
    if (me.frames.empty()) {
        // FIFO: bytes go to `out` only while nothing is waiting in `frames`.
        const std::size_t space = me.out->max_bytes() - me.pending_out_bytes();
        moved = std::min(space, bytes.size());
        if (moved != 0 && me.out->append(bytes.first(moved)) != io::AppendStatus::ok) return false;
    }
    if (moved == bytes.size()) return true;
    // The output queue is full: the remainder waits in `frames`, which also
    // stops pump_c2s/pump_me_ready_queue until EPOLLOUT drains it.
    try {
        const auto rest = bytes.subspan(moved);
        me.stage_frame(std::vector<std::uint8_t>(rest.begin(), rest.end()));
    } catch (const std::bad_alloc&) {
        return false;
    }
    return true;
}

Runtime::Impl::MeCloseStage Runtime::Impl::stage_me_close(MeConn& me,
                                                           const detail::ConnId& conn_id,
                                                           bool fail_after_encode_for_test) {
    if (!me.session || me.state != MeConn::State::ready || !me.out) return MeCloseStage::skipped;
    // encode_close() advances write_seq/CBC, so the frame size is admitted
    // BEFORE encoding: a frame that cannot be staged is skipped instead of
    // desynchronising the shared ME stream.
    if (me.frame_bytes + detail::kEncodedCloseFrameBytes > me_frame_capacity()) {
        return MeCloseStage::skipped;
    }
    // Same FIFO as the requests: the frame goes behind everything encoded
    // before it, so the ME sees the stream in encode order.
    using Sealing = protocol::MiddleEndSession::Sealing;
    const bool fast = me.prepare_fast_out(detail::kEncodedCloseFrameBytes);
    if (!fast && !seal_me_out(me)) return MeCloseStage::failed;
    auto& output = fast ? me.fast_out : me_close_buffer_;
    if (!fast) output.clear();
    const std::size_t before = output.size();
    try {
        if (me.session->encode_close(conn_id, output, fast ? Sealing::later : Sealing::now) !=
            protocol::Status::Ok) {
            return MeCloseStage::skipped;
        }
    } catch (const std::exception&) {
        return MeCloseStage::failed;  // seq/CBC may already have advanced
    }
    if (fast) me.fast_plain += output.size() - before;
    if (fail_after_encode_for_test || (!fast && !stage_me_bytes(me, output))) {
        return MeCloseStage::failed;
    }
    reaccount(me);
    schedule_me_flush(me);
    return MeCloseStage::staged;
}

void Runtime::Impl::schedule_me_flush(MeConn& me) {
    if (me.flush_pending) return;
    try {
        me_flush_tokens_.push_back(me.token);
    } catch (const std::bad_alloc&) {
        pump_me_out(me);  // cannot defer: write now
        return;
    }
    me.flush_pending = true;
}

void Runtime::Impl::flush_pending_me(Time now) {
    // A flush resumes clients waiting in ready_clients (their requests were
    // held while the connection was full), which stages more. Each round
    // encrypts what all connections staged before it, then writes. A few rounds
    // settle it; what is left goes on after the next events, or on EPOLLOUT or
    // the ready wake where the socket is blocked.
    constexpr int kRounds = 4;
    for (int round = 0; round <= kRounds && !me_flush_tokens_.empty(); ++round) {
        me_flush_batch_.clear();
        me_flush_batch_.swap(me_flush_tokens_);
        seal_me_out(me_flush_batch_);
        for (const std::uint64_t token : me_flush_batch_) {
            MeConn* me_ptr = find_me(token);
            if (me_ptr == nullptr) continue;
            MeConn& me = *me_ptr;
            if (!me.flush_pending) continue;
            me.flush_pending = false;
            if (me.failure_deferred) continue;
            try {
                pump_me_out(me);
                const bool resume = me.state == MeConn::State::ready && !me.failure_deferred &&
                                    !me.ready_clients.empty();
                if (resume && round < kRounds) {
                    pump_me_ready_queue(me, now);
                } else if (resume && !me.has_pending_out()) {
                    schedule_me_flush(me);  // keeps the reactor from sleeping
                } else {
                    arm_me_ready_wake(me, now);
                }
                update_me_interest(me);
            } catch (const std::exception&) {
                try {
                    fail_me(me, now);
                } catch (...) {
                }
            }
        }
    }
    me_flush_batch_.clear();
}

void Runtime::Impl::publish_me_queue(MeConn& me) {
    // The public gauges are per signed DC, so aggregate every connection in
    // this reactor's pool. A MeConn created directly by a unit test (absent
    // from the pool) is reported on its own so the audit tests keep their old
    // semantics. snapshot() sums the reactors, so the DC total is the sum of
    // the per-reactor pool aggregates.
    std::uint64_t depth = 0;
    std::uint64_t clients = 0;
    std::uint64_t frames = 0;
    std::uint64_t out_bytes = 0;
    bool pooled = false;
    if (const auto found = me_pool_.find(me.dc); found != me_pool_.end()) {
        for (const auto& connection : found->second.conns) {
            if (!connection) continue;
            pooled = true;
            depth += static_cast<std::uint64_t>(connection->ready_clients.size());
            clients += static_cast<std::uint64_t>(connection->queued_clients);
            frames += static_cast<std::uint64_t>(connection->frame_bytes);
            out_bytes += static_cast<std::uint64_t>(connection->pending_out_bytes());
        }
    }
    if (!pooled) {
        depth = static_cast<std::uint64_t>(me.ready_clients.size());
        clients = static_cast<std::uint64_t>(me.queued_clients);
        frames = static_cast<std::uint64_t>(me.frame_bytes);
        out_bytes = static_cast<std::uint64_t>(me.pending_out_bytes());
    }
    stats_.me_queue(worker_index_, me.dc, depth, clients, frames, out_bytes);
}

void Runtime::Impl::pump_me_ready_queue(MeConn& me, Time now) {
    if (me.state != MeConn::State::ready || !me.session) return;
    if (me.ready_clients.empty()) return;
    std::size_t processed = 0;
    std::size_t scanned = 0;
    constexpr std::size_t kMaxScan = detail::kMeReadyBatch * 8;
    while (!me.ready_clients.empty() && processed < detail::kMeReadyBatch && scanned < kMaxScan) {
        ++scanned;
        const std::uint64_t token = me.ready_clients.front();
        me.ready_clients.pop_front();
        Client* live = find_client(token);
        if (live == nullptr) continue; // closed client: lazy drop
        Client& client = *live;
        if (client.me != &me) {
            // A live client can only be a member of its own signed-DC queue.
            // Never touch its flag here: its owning queue still owns it.
            continue;
        }
        if (client.in_me_queue) {
            client.in_me_queue = false;
            if (me.queued_clients > 0) --me.queued_clients;
        }
        const std::size_t staged_before = me.fast_plain;
        pump_c2s(client, now);
        if (find_client(token) == nullptr) continue;
        // Exactly one re-enqueue, through the single owner. No second push.
        enqueue_ready(client);
        ++processed;
        if (me.failure_deferred) break;
        if (!me.frames.empty()) break;
        if (client.in_me_queue) {
            // The connection is full until its flush. A client that got nothing
            // staged keeps its turn: a large request must not wait forever
            // behind small ones that still fit.
            if (me.fast_plain == staged_before) {
                me.ready_clients.pop_back();
                me.ready_clients.push_front(token);
            }
            break;
        }
        if (me.out && me.pending_out_bytes() >= me.out->max_bytes()) break;
    }
    publish_me_queue(me);
    arm_me_ready_wake(me, now);
}

void Runtime::Impl::arm_me_ready_wake(MeConn& me, Time now) {
    if (me.state != MeConn::State::ready || !me.session || me.failure_deferred) return;
    if (me.ready_clients.empty()) return;
    // While a frame is staged or the output queue is full, EPOLLOUT is the
    // readiness source: arming a timer here would poll a non-writable socket
    // and burn CPU. Wake only when the writer can actually make progress.
    if (!me.frames.empty()) return;
    if (me.out && me.pending_out_bytes() >= me.out->max_bytes()) return;
    deadlines_.set(me.token, now + detail::kMeReadyWakeDelay);
}

void Runtime::Impl::schedule_me_ping(MeConn& me, Time now) {
    if (me.ping_token == 0 || me.state != MeConn::State::ready) return;
    const auto interval = std::max<std::int64_t>(ping_tuning_.interval.count(), 1);
    const auto jitter = std::max<std::int64_t>(ping_tuning_.jitter.count(), 0);
    std::int64_t offset = 0;
    if (jitter != 0) {
        // 64-bit modulus: a test hook may pass a jitter above 2^31 and must not
        // be truncated into a smaller window than requested.
        const std::uint64_t span = static_cast<std::uint64_t>(2 * jitter) + 1ULL;
        offset = static_cast<std::int64_t>(static_cast<std::uint64_t>(detail::random_u32(random_)) % span) -
                 jitter;
    }
    const auto delay = std::max<std::int64_t>(interval + offset, 1);
    deadlines_.set(me.ping_token, now + std::chrono::milliseconds{delay});
}

void Runtime::Impl::on_me_ping_deadline(MeConn& me, Time now) {
    if (me.stall_probe_until != Time{} && now >= me.stall_probe_until) return;
    if (me.state != MeConn::State::ready || !me.session || !me.session->ready()) {
        // L1: the deadline token is single-shot. Re-arming (instead of dropping
        // the wake) keeps keepalive alive for a connection whose session is
        // still converging instead of losing the ping forever.
        if (me.ping_token != 0 && me.state == MeConn::State::ready) {
            deadlines_.set(me.ping_token, now + detail::kPingBusyRetry);
        }
        return;
    }
    if (me.unanswered_pings >= std::max<std::size_t>(ping_tuning_.max_unanswered, 1)) {
        if (me.budget_paused) {
            // Inbound silence is self-inflicted: EPOLLIN is disarmed by the
            // buffer budget, so the peer's PONG could not have been read. Failing
            // the shared session here would drop every client bound to it for a
            // local resource shortage. Restart the window; it is judged again
            // once reads resume.
            me.unanswered_pings = 0;
            me.reset_ping_history();
            me.ping_window_rx = me.rx_bytes;
            schedule_me_ping(me, now);
            return;
        }
        if (me.rx_bytes != me.ping_window_rx) {
            // The peer kept sending inbound traffic during the whole window:
            // it is alive even though it ignored or delayed PONG. A missing
            // PONG alone is a metric, never a reason to close live clients.
            stats_.me_ping_stall(me.dc);
            me.unanswered_pings = 0;
            me.reset_ping_history();
            me.ping_window_rx = me.rx_bytes;
            schedule_me_ping(me, now);
            return;
        }
        // Not a single inbound byte over K ping intervals: the connection is
        // dead. Its clients cannot receive anything either, so failing it is the
        // honest outcome; the reason is visible as ping_timeouts_total.
        stats_.me_ping_timeout(me.dc);
        fail_me(me, now, control::MeEvent::ping_timeout);
        return;
    }
    send_me_ping(me, now);
}

void Runtime::Impl::send_me_ping(MeConn& me, Time now) {
    if (me.state != MeConn::State::ready || !me.session || !me.session->ready()) return;
    // Never encode a ping that cannot be staged: encode_ping advances
    // write_seq/CBC, so a rejected frame would desynchronise the shared stream.
    const bool writer_full =
        me.frame_bytes + detail::kEncodedPingFrameBytes > me_frame_capacity() ||
        (me.out && me.pending_out_bytes() >= me.out->max_bytes());
    if (writer_full) {
        // Retry shortly instead of polling aggressively while the writer drains.
        deadlines_.set(me.ping_token, now + detail::kPingBusyRetry);
        return;
    }
    std::vector<std::uint8_t> frame;
    try {
        if (!seal_me_out(me) ||
            me.session->encode_ping(me.next_ping_id, frame) != protocol::Status::Ok) {
            if (me.session->state() == protocol::MiddleEndSession::State::Failed) {
                defer_me_failure(me);
            }
            return;
        }
    } catch (const std::exception&) {
        defer_me_failure(me);
        return;
    }
    // Pre-admission above makes this failure only possible after state has
    // advanced, so it must fail the whole shared session rather than be dropped.
    if (!push_me_frame(me, std::move(frame))) {
        defer_me_failure(me);
        return;
    }
    if (me.unanswered_pings == 0) {
        // A new liveness window starts here: remember how many inbound bytes
        // this connection had seen so far.
        me.ping_window_rx = me.rx_bytes;
    }
    if (me.pending_pings.size() >= std::max(detail::kMePingHistory, ping_tuning_.max_unanswered)) {
        if (me.untimed_ping_floor == 0) me.untimed_ping_floor = me.pending_pings.front().first;
        me.pending_pings.pop_front();
    }
    me.pending_pings.emplace_back(me.next_ping_id, now);
    ++me.next_ping_id;
    ++me.unanswered_pings;
    stats_.me_ping_sent(me.dc);
    if (me.stall_probe_until == Time{}) schedule_me_ping(me, now);
}

void Runtime::Impl::handle_me_pong(MeConn& me, std::int64_t ping_id, Time now) {
    if (me.pending_pings.empty()) return;
    if (me.untimed_ping_floor != 0 && ping_id >= me.untimed_ping_floor &&
        ping_id < me.pending_pings.front().first) {
        const auto next = ping_id + 1;
        me.untimed_ping_floor = next == me.pending_pings.front().first ? 0 : next;
        me.unanswered_pings = 0;
        stats_.me_ping_pong(me.dc, static_cast<std::uint64_t>(std::max(me.rtt_ema_us, 0.0)));
        return;
    }
    const auto found = std::find_if(me.pending_pings.begin(), me.pending_pings.end(),
                                    [ping_id](const auto& item) { return item.first == ping_id; });
    if (found == me.pending_pings.end()) return;
    const double sample_us =
        std::chrono::duration<double, std::micro>(now - found->second).count();
    // Ping ids are monotonically increasing. A PONG for id N also proves that
    // the peer processed every earlier ping, so drop the whole prefix.
    me.pending_pings.erase(me.pending_pings.begin(), std::next(found));
    me.untimed_ping_floor = 0;
    me.unanswered_pings = 0;
    me.rtt_last_us = static_cast<std::uint64_t>(sample_us < 0.0 ? 0.0 : sample_us);
    if (!me.rtt_valid) {
        me.rtt_valid = true;
        me.rtt_ema_us = sample_us;
    } else {
        me.rtt_ema_us = (me.rtt_ema_us * 7.0 + sample_us) / 8.0;
    }
    const auto rtt_us = static_cast<std::uint64_t>(me.rtt_ema_us < 0.0 ? 0.0 : me.rtt_ema_us);
    stats_.me_ping_pong(me.dc, rtt_us);
    // The DC gauge is the aggregate of the ready pool members, not the last
    // connection that happened to answer.
    publish_me_rtt(me.dc);
}

void Runtime::Impl::deliver_payload(MeConn& me, const detail::ConnId& id,
                                    std::span<const std::uint8_t> payload, Time now) {
    ++me.ans_received;
    me.last_answer_at = now;
    me.answer_seen = true;
    stats_.me_answer(worker_index_, me.dc, control::MeAnswerResult::received);
    if (!me.session || !me.session->ready()) {
        ++me.ans_dropped_other;
        stats_.me_answer_dropped(worker_index_, me.dc, control::MeAnswerResult::dropped_other,
                                 payload.size());
        return;
    }
    const auto found = clients_by_conn_.find(id);
    if (found == clients_by_conn_.end() || found->second == nullptr) {
        ++me.ans_dropped_unknown;
        stats_.me_answer_dropped(worker_index_, me.dc, control::MeAnswerResult::dropped_unknown,
                                 payload.size());
        // The conn id is unknown to this proxy, so the remote mapping is
        // orphaned: release it with a bounded RPC_CLOSE_CONN (queued, flushed
        // after the decoder callback returns).
        queue_remote_close(me, id, now);
        return;
    }
    Client& client = *found->second;
    if (client.me != &me || client.phase != Client::Phase::relay || !client.tls ||
        client.close_requested) {
        // A live id owned by another writer (or already closing locally) must
        // never be closed through this ME connection.
        ++me.ans_dropped_other;
        stats_.me_answer_dropped(worker_index_, me.dc, control::MeAnswerResult::dropped_other,
                                 payload.size());
        return;
    }

    // Cheap admission check before allocating the transient framed wire copy.
    const std::size_t required = payload.size() * 2 + 64U * 1024U;
    if (!budget_allows(required)) {
        stats_.me_output(worker_index_, me.dc, control::MeOutputEvent::budget_rejected);
        stats_.add_backpressure(control::Direction::server_to_client);
        note_close(client, control::RelayCloseReason::backpressure);
        defer_close(client.token);
        return;
    }
    constexpr auto framed_read = detail::kMeReadBatch + 4096;
    const std::size_t normal =
        std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
    const std::size_t direct_limit = std::min(framed_read, normal);
    // Conservative upper bound for framing + TLS record headers of this answer.
    const std::size_t answer_wire_bound =
        payload.size() + 64U + (payload.size() / protocol::kFakeTlsServerRecordBody + 2U) * 5U;
    try {
        if (!client.s2c_batch_empty() && client.s2c_batch_size() >= detail::kS2cBatchFlushBytes &&
            (answer_wire_bound > direct_limit ||
             client.s2c_batch_size() > direct_limit - answer_wire_bound)) {
            // Flush the deferred batch before appending another answer so
            // s2c_batch never grows past queue_me_tail()'s single-batch normal
            // bound before hitting finish_s2c_batch().
            if (!finish_s2c_batch(client, false, now)) {
                return;
            }
        }
        acquire_s2c_batch(client);
        auto& burst = acquire_burst(client);
        if (client.pending_quick_ack) {
            // Same open record as the answer below: the ack is never a record
            // of its own (see Client::pending_quick_ack).
            frame_buffer_.clear();
            protocol::encode_quick_ack(client.tls->proto_tag(), *client.pending_quick_ack,
                                       frame_buffer_);
            client.pending_quick_ack.reset();
            if (client.tls->send(frame_buffer_, burst.s2c_batch, &burst.s2c_open_record) !=
                protocol::Status::Ok) {
                defer_close(client.token);
                return;
            }
        }
        // Fused transport framing + TLS record encoding: the intermediate
        // transport header/padding is written directly into the TLS record body
        // (byte-identical wire for the same random stream), so no separate
        // frame buffer and no second full-payload copy are needed.
        // Answers decoded in the same ME read are appended to one open TLS
        // record per client and written once by flush_s2c_batches().
        if (client.tls->send_transport_message(client.tls->proto_tag(), payload,
                                               burst.s2c_batch, s2c_pad_random_,
                                               &burst.s2c_open_record) !=
            protocol::Status::Ok) {
            defer_close(client.token);
            return;
        }
        if (!client.in_s2c_batch) {
            client.in_s2c_batch = true;
            s2c_batch_tokens_.push_back(client.token);
        }
        if (burst.s2c_batch.size() >= detail::kS2cBatchFlushBytes) {
            // A writable socket can take one ME read straight from the encoded
            // batch at end-of-read. Avoid copying it into the output queue and
            // draining it in 64 KiB writes. Stay within queue_me_tail()'s normal
            // bound so an EAGAIN never rejects the unsent suffix as oversized.
            if (burst.s2c_batch.size() <= direct_limit && client.out &&
                client.out->max_bytes() >= detail::kMeReadBatch && !client_wants_write(client) &&
                !client.pipe && client.chop_left == 0 && !client.has_user_rate_limit &&
                client.rate_down() == 0) {
                reaccount(client);
            } else if (!finish_s2c_batch(client, false, now)) {
                return;
            }
        }
    } catch (const std::bad_alloc&) {
        // R4: allocation/framing failure for ONE logical client must not tear
        // down the shared DC. Close that conn id and let the session continue.
        defer_close(client.token);
        detail::trim_scratch(wire_buffer_);
        reaccount_shared();
        return;
    } catch (...) {
        // The ME frame was already decoded and accepted, and the shared
        // session's cipher and sequence are untouched by this client's
        // encoder. A payload that encoder rejects (empty, unaligned, too
        // large) is a fault of this answer only: close that conn id and keep
        // the shared writer and every other client multiplexed on it.
        ++me.ans_dropped_other;
        stats_.me_answer_dropped(worker_index_, me.dc, control::MeAnswerResult::dropped_other,
                                 payload.size());
        defer_close(client.token);
        detail::trim_scratch(wire_buffer_);
        reaccount_shared();
        return;
    }
    // Only a payload successfully staged for a live client is progress.
    // Unknown, closing and unencodable replies still count as wire traffic.
    me.note_staged_reply(now);
    add_payload(client, control::Direction::server_to_client, payload.size());
    note_activity(client, payload.size());
    note_ip_payload(client, payload.size());
    me.last_staged_answer = now;
    // ME shares one socket across users, so s2c cannot be gated at the source.
    // Charge the bucket anyway: an overdrawn bucket pauses this client's c2s
    // reads (see update_client_interest), which throttles request-driven
    // downloads. A single answer can still exceed the rate momentarily.
    if (client.rate_down() != 0) {
        charge_rate(client, control::Direction::server_to_client, payload.size(), now);
        // An ME answer arrives whole: the request's advance has now paid for
        // what it was for, and the unused rest goes back at once. Held for
        // the next request instead, the rest of 128 KiB after a small photo
        // would keep shared budgets overdrawn by every waiting connection.
        refund_precharge(client);
    }
    client.awaiting_reply = false;
    if (client.first_reply_slot < detail::kMeFirstReplySlots) {
        finish_me_first_reply(me, client, Clock::now());
    }
    client.last_me_payload = now;
    ++me.ans_delivered;
    stats_.me_answer(worker_index_, me.dc, control::MeAnswerResult::delivered);
}

void Runtime::Impl::deliver_quick_ack(MeConn& me, const detail::ConnId& id,
                                      std::array<std::uint8_t, 4> confirm, Time now) {
    // This ACK is only buffered. Its matching payload will mark progress.
    if (!me.session || !me.session->ready()) return;
    const auto found = clients_by_conn_.find(id);
    if (found == clients_by_conn_.end() || found->second == nullptr) {
        queue_remote_close(me, id, now);
        return;
    }
    Client& client = *found->second;
    if (client.me != &me || client.phase != Client::Phase::relay || !client.tls ||
        client.close_requested) {
        // Ownership mismatch: never close another writer's logical connection.
        return;
    }
    // Held until the next answer to this client (deliver_payload) so it is
    // never a TLS record of its own.
    client.pending_quick_ack = confirm;
}

void Runtime::Impl::MeSink::on_proxy_payload(const detail::ConnId& id,
                                             std::span<const std::uint8_t> payload) {
    try {
        const Time now = impl->me_read_now_ != Time{} ? impl->me_read_now_ : Clock::now();
        impl->deliver_payload(*me, id, payload, now);
    } catch (const std::bad_alloc&) {
        impl->defer_close_conn(id);
    } catch (...) {
        impl->defer_me_failure(*me);
    }
}

void Runtime::Impl::MeSink::on_quick_ack(const detail::ConnId& id,
                                         std::array<std::uint8_t, 4> confirm) {
    try {
        const Time now = impl->me_read_now_ != Time{} ? impl->me_read_now_ : Clock::now();
        impl->deliver_quick_ack(*me, id, confirm, now);
    } catch (const std::bad_alloc&) {
        impl->defer_close_conn(id);
    } catch (...) {
        impl->defer_me_failure(*me);
    }
}

void Runtime::Impl::MeSink::on_remote_close(const detail::ConnId& id) {
    try {
        const auto found = impl->clients_by_conn_.find(id);
        if (found == impl->clients_by_conn_.end() || found->second == nullptr) return;
        Client& client = *found->second;
        if (client.me != me || client.phase != Client::Phase::relay || client.close_requested) {
            return;
        }
        // Stop accepting answers for this id. The end-of-read flush can still
        // write answers decoded before this close, outside the ME decoder.
        note_close(client, control::RelayCloseReason::remote_close);
        impl->defer_close(client.token);
        if (!client.in_s2c_batch &&
            (client.ring_send_pending || impl->client_wants_write(client))) {
            // A close can arrive on its own after an earlier read left bytes
            // queued. This client still needs the end-of-read flush.
            impl->s2c_batch_tokens_.push_back(client.token);
            client.in_s2c_batch = true;
        }
    } catch (...) {
    }
}

void Runtime::Impl::MeSink::on_pong(std::int64_t ping_id) {
    // Pure bookkeeping (deque + atomics); no allocation and no re-entry into the
    // shared session. A failure here cannot invalidate the transport.
    const Time now = impl->me_read_now_ != Time{} ? impl->me_read_now_ : Clock::now();
    impl->handle_me_pong(*me, ping_id, now);
}

void Runtime::Impl::MeSink::on_seal_needed() { (void)impl->seal_me_out(*me); }

} // namespace mtdd
