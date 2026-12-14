#include "internal.hpp"
#include "random.hpp"

#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <exception>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace mtdd {

void Runtime::Impl::attach_to_me(Client& client, MeConn& me) {
    detail::ConnId id{};
    bool unique = false;
    for (int attempt = 0; attempt < 8 && !unique; ++attempt) {
        random_(id);
        unique = clients_by_conn_.find(id) == clients_by_conn_.end();
    }
    if (!unique) {
        // Deterministic fallback with a per-process counter, still checked for
        // collision. Random collisions are already astronomically unlikely.
        std::uint64_t counter = next_token_;
        ++next_token_;
        for (std::size_t i = 0; i < id.size(); ++i) {
            id[i] = static_cast<std::uint8_t>(counter >> (8 * (7 - i)));
        }
        while (clients_by_conn_.find(id) != clients_by_conn_.end()) {
            ++counter;
            for (std::size_t i = 0; i < id.size(); ++i) {
                id[i] = static_cast<std::uint8_t>(counter >> (8 * (7 - i)));
            }
        }
    }
    client.conn_id = id;
    clients_by_conn_.emplace(id, &client);
    client.conn_registered = true;
    client.me = &me;
    ++me.clients;
}

bool Runtime::Impl::client_wants_write(const Client& client) const noexcept {
    if (client.s2c_offset < client.s2c_wire.size()) return true;
    return client.out && !client.out->empty();
}

bool Runtime::Impl::push_client_wire(Client& client, std::span<const std::uint8_t> wire,
                                     bool rearm_interest) {
    if (wire.empty()) return true;
    if (!client.out) return false;
    const std::size_t staged = client.s2c_wire.size() - client.s2c_offset;
    const std::size_t cap_limit =
        std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
    if (staged + wire.size() > cap_limit) return false;

    if (staged == 0) {
        const std::size_t space = client.out->max_bytes() - client.out->bytes();
        std::size_t taken = 0;
        if (space > 0) {
            taken = std::min(space, wire.size());
            const auto status = client.out->append(wire.first(taken));
            if (status == io::AppendStatus::allocation_failure) return false;
            if (status != io::AppendStatus::ok) taken = 0;
        }
        if (taken < wire.size()) {
            client.s2c_wire.assign(wire.begin() + static_cast<std::ptrdiff_t>(taken),
                                   wire.end());
            client.s2c_offset = 0;
        }
    } else {
        // Drop the prefix already copied into `out` before appending, so the
        // retained wire stays bounded by logically pending bytes instead of
        // growing with every insert.
        if (client.s2c_offset > 0) {
            client.s2c_wire.erase(
                client.s2c_wire.begin(),
                client.s2c_wire.begin() + static_cast<std::ptrdiff_t>(client.s2c_offset));
            client.s2c_offset = 0;
        }
        client.s2c_wire.insert(client.s2c_wire.end(), wire.begin(), wire.end());
    }
    reaccount(client);
    if (rearm_interest) update_client_interest(client);
    return true;
}

io::FlushResult Runtime::Impl::flush_client_out(Client& client) {
    const int fd = client.fd.get();
    const bool split = config_.server_hello_split != Config::ServerHelloSplit::off;
    if (client.chop_left == 0 || (!split && config_.server_hello_chop_bytes == 0)) {
        return client.out->flush_to(fd, detail::kWriteBatch);
    }
    if (split && client.chop_left == detail::kChopUndecided) {
        // server_hello_split: the first bytes of the first answer decide
        // where its one cut goes.
        std::array<std::uint8_t, 5> head{};
        const std::size_t seen = client.out->peek(head);
        const std::size_t piece = detail::server_hello_first_piece(
            config_.server_hello_split, std::span<const std::uint8_t>(head).first(seen), client.out->bytes(),
            detail::random_u32(random_));
        client.chop_left = static_cast<std::uint32_t>(piece);
        if (client.watched) {
            const std::size_t record =
                seen == head.size() && head[0] == 0x16 ? 5 + ((std::size_t{head[3]} << 8) | head[4]) : 0;
            watch_log(client, "split", "first=" + std::to_string(piece) + " record=" + std::to_string(record) +
                                           " queued=" + std::to_string(client.out->bytes()));
        }
        if (piece == 0) return client.out->flush_to(fd, detail::kWriteBatch);
    }
    // One send() per piece with MSG_EOR: the kernel neither appends the next
    // piece to this skb nor autocorks it, so each leaves as its own segment.
    // server_hello_split sends its one piece the same way (a partial write
    // keeps the rest of it in chop_left for the next flush).
    io::FlushResult result;
    bool stopped = false;
    int eintr_retries = 0;
    std::size_t segments = 0;
    constexpr int kMaxEintrRetries = 8;
    constexpr std::size_t kMaxChopSegments = 32;
    const std::size_t piece_max = split ? std::size_t{client.chop_left} : config_.server_hello_chop_bytes;
    const std::size_t budget = std::min<std::size_t>(
        {client.out->bytes(), static_cast<std::size_t>(client.chop_left), detail::kWriteBatch});
    result.bytes_written = client.out->drain_to(
        [&](std::span<const std::uint8_t> data) {
            std::size_t done = 0;
            while (done < data.size() && client.chop_left != 0) {
                if (segments >= kMaxChopSegments) {
                    result.status = io::FlushStatus::budget_exhausted;
                    stopped = true;
                    break;
                }
                const std::size_t piece =
                    std::min({piece_max, data.size() - done, static_cast<std::size_t>(client.chop_left)});
                const ssize_t sent = ::send(fd, data.data() + done, piece, MSG_NOSIGNAL | MSG_DONTWAIT | MSG_EOR);
                if (sent < 0) {
                    if (errno == EINTR) {
                        if (++eintr_retries > kMaxEintrRetries) {
                            result.status = io::FlushStatus::would_block;
                            stopped = true;
                            break;
                        }
                        continue;
                    }
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        result.status = io::FlushStatus::would_block;
                    } else {
                        result.status = io::FlushStatus::error;
                        result.error = errno;
                    }
                    stopped = true;
                    break;
                }
                if (sent == 0) {
                    result.status = io::FlushStatus::would_block;
                    stopped = true;
                    break;
                }
                ++segments;
                done += static_cast<std::size_t>(sent);
                client.chop_left -= static_cast<std::uint32_t>(sent);
                if (static_cast<std::size_t>(sent) < piece) {
                    result.status = io::FlushStatus::would_block;
                    stopped = true;
                    break;
                }
            }
            return done;
        },
        budget);
    if (stopped || client.out->empty()) return result;
    // The chopped prefix is out; the rest of the queue goes as usual.
    auto rest = client.out->flush_to(fd, detail::kWriteBatch);
    rest.bytes_written += result.bytes_written;
    return rest;
}

void Runtime::Impl::pump_client_out(Client& client, Time now) {
    if (!client.out) return;
    while (client.s2c_offset < client.s2c_wire.size()) {
        const std::size_t space = client.out->max_bytes() - client.out->bytes();
        if (space == 0) break;
        const std::size_t remaining = client.s2c_wire.size() - client.s2c_offset;
        const std::size_t take = std::min(space, remaining);
        const auto status =
            client.out->append(std::span<const std::uint8_t>(client.s2c_wire)
                                   .subspan(client.s2c_offset, take));
        if (status != io::AppendStatus::ok) {
            if (status == io::AppendStatus::allocation_failure) {
                close_client(client.token);
            }
            return;
        }
        client.s2c_offset += take;
    }
    if (client.s2c_offset == client.s2c_wire.size()) {
        if (client.s2c_wire.capacity() != 0) {
            if (client.s2c_wire.capacity() > detail::kIdleRetainedBytes) {
                std::vector<std::uint8_t>().swap(client.s2c_wire);
            } else {
                client.s2c_wire.clear();
            }
        }
        client.s2c_offset = 0;
    }
    if (!client.out->empty() && client.pipe) {
        // A socketless WEB stream: as much as the client's credit allows
        // goes straight into its session; the rest waits for output_ready().
        auto& port = *client.pipe->port;
        const std::size_t moved = client.out->drain_to(
            [&port](std::span<const std::uint8_t> data) {
                const std::size_t take = std::min(port.room(), data.size());
                if (take != 0) port.push(data.first(take));
                return take;
            },
            client.out->bytes());
        if (moved > 0) touch(client, now != Time{} ? now : Clock::now());
    } else if (!client.out->empty()) {
        const auto result = flush_client_out(client);
        if (result.status == io::FlushStatus::error) {
            close_client(client.token, result.error == ETIMEDOUT
                                           ? control::RelayCloseReason::client_timeout
                                           : control::RelayCloseReason::client_error);
            return;
        }
        if (result.bytes_written > 0) touch(client, now != Time{} ? now : Clock::now());
    }
    reaccount(client);
    update_client_interest(client);
}

void Runtime::Impl::acquire_s2c_batch(Client& client) noexcept {
    if (client.s2c_batch.capacity() != 0 || s2c_batch_pool_.empty()) return;
    client.s2c_batch = std::move(s2c_batch_pool_.back());
    s2c_batch_pool_.pop_back();
    const std::size_t cap = client.s2c_batch.capacity();
    s2c_batch_pool_bytes_ = cap > s2c_batch_pool_bytes_ ? 0 : s2c_batch_pool_bytes_ - cap;
    client.s2c_batch.clear();
}

void Runtime::Impl::release_s2c_batch(Client& client) noexcept {
    const std::size_t cap = client.s2c_batch.capacity();
    if (cap == 0) return;
    client.s2c_batch.clear();
    if (cap <= kS2cBatchPoolMaxBuf && s2c_batch_pool_.size() < kS2cBatchPoolMax) {
        try {
            s2c_batch_pool_.push_back(std::move(client.s2c_batch));
            client.s2c_batch = {};
            s2c_batch_pool_bytes_ += cap;
            return;
        } catch (...) {
        }
    }
    std::vector<std::uint8_t>().swap(client.s2c_batch);
}

bool Runtime::Impl::finish_s2c_batch(Client& client, bool write_now, Time now) {
    // A mid-read hand-off keeps the client listed so the end-of-read flush
    // still writes what was queued here.
    if (write_now) client.in_s2c_batch = false;
    client.s2c_open_record = protocol::FakeTlsConnection::kNoOpenRecord;
    const std::uint64_t token = client.token;
    const Time stamp = now != Time{} ? now : Clock::now();
    bool fast_path_blocked = false;
    bool fast_path_sent_all = false;
    if (!client.s2c_batch.empty()) {
        const auto release = [this, &client] { release_s2c_batch(client); };
        if (client.close_requested || !client.out) {
            release();
            reaccount(client);
            return false;
        }
        std::span<const std::uint8_t> pending(client.s2c_batch);
        if (write_now && client.out->empty() && client.s2c_offset >= client.s2c_wire.size() &&
            client.pipe) {
            auto& port = *client.pipe->port;
            const std::size_t take = std::min(port.room(), pending.size());
            if (take != 0) {
                port.push(pending.first(take));
                pending = pending.subspan(take);
                touch(client, stamp);
            }
            if (pending.empty()) fast_path_sent_all = true;
            else fast_path_blocked = true;
        } else if (write_now && client.out->empty() && client.s2c_offset >= client.s2c_wire.size() &&
                   client.chop_left == 0) {
            // Nothing queued ahead: send straight from the batch instead of
            // copying every byte into the queue first. Only the unsent tail
            // (EAGAIN/partial write) is queued, and EPOLLOUT covers it.
            const ssize_t sent = ::send(client.fd.get(), pending.data(), pending.size(),
                                        MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0) {
                pending = pending.subspan(static_cast<std::size_t>(sent));
                touch(client, stamp);
                if (pending.empty()) fast_path_sent_all = true;
                else fast_path_blocked = true;
            } else if (sent == 0 || errno == EAGAIN || errno == EWOULDBLOCK) {
                fast_path_blocked = true;
            } else if (errno != EINTR) {
                const int error = errno;
                release();
                close_client(token, error == ETIMEDOUT
                                        ? control::RelayCloseReason::client_timeout
                                        : control::RelayCloseReason::client_error);
                return false;
            }
        }
        if (fast_path_sent_all) {
            release();
            reaccount(client);
            if ((client.armed & EPOLLOUT) != 0) update_client_interest(client);
            return true;
        }
        const bool queued = pending.empty() || push_client_wire(client, pending, false);
        release();
        if (!queued) {
            stats_.add_backpressure(control::Direction::server_to_client);
            note_close(client, control::RelayCloseReason::backpressure);
            defer_close(token);
            reaccount(client);
            return false;
        }
    }
    if (!write_now || client.close_requested) {
        reaccount(client);
        return !client.close_requested;
    }
    if (fast_path_blocked) {
        reaccount(client);
        update_client_interest(client);
        return true;
    }
    // Write now instead of arming EPOLLOUT and waiting for the next epoll
    // round: the socket is normally writable, so this saves two epoll_ctl
    // transitions and a wakeup per answered client. EPOLLOUT is armed by
    // pump_client_out() only when the kernel buffer is full.
    pump_client_out(client, stamp);
    return clients_.find(token) != clients_.end();
}

void Runtime::Impl::flush_s2c_batches(Time now) {
    if (s2c_batch_tokens_.empty()) return;
    const Time stamp = now != Time{} ? now : Clock::now();
    // Swap out first: a flush can close clients but never appends answers, so
    // the list cannot grow while it is being processed.
    std::vector<std::uint64_t> tokens;
    tokens.swap(s2c_batch_tokens_);
    for (const std::uint64_t token : tokens) {
        const auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        (void)finish_s2c_batch(*found->second, true, stamp);
    }
    tokens.clear();
    if (s2c_batch_tokens_.empty()) s2c_batch_tokens_.swap(tokens);
    reaccount_shared();
}

void Runtime::Impl::enqueue_ready(Client& client) {
    // Single owner of queue membership: flag, unique counter and push happen
    // together and only here. A client may therefore appear at most once in its
    // own signed-DC ready queue.
    if (client.me == nullptr || client.c2s.empty() || client.in_me_queue ||
        client.close_requested || client.rate_pause_s2c) {
        return;
    }
    MeConn& me = *client.me;
    // Work may arrive before the ME session is ready (connecting/handshaking or
    // retry backoff). It must stay queued and is drained by on_me_ready or the
    // next retry; only a deferred failure means this DC is about to be torn
    // down and no membership should be created.
    if (me.failure_deferred) return;
    client.in_me_queue = true;
    ++me.queued_clients;
    me.ready_clients.push_back(client.token);
    // Membership changed: publish the queue gauges now, not only on the next
    // pump/tick, so a pre-ready backlog is visible (and testable) immediately.
    publish_me_queue(me);
}

void Runtime::Impl::pump_c2s(Client& client, Time now) {
    if (client.route == Client::Route::direct) {
        pump_direct_c2s(client);
        return;
    }
    if (client.c2s.empty() || client.me == nullptr) return;
    // Rate limit: hold the client's next requests while its download share or
    // a shared download budget is overdrawn. Downloads are request-driven, so
    // answers slow down without any data being buffered here.
    if (client.rate_pause_s2c) return;
    if (client.rate_down != 0 && rate_gate(client, control::Direction::server_to_client, now)) {
        return;
    }
    MeConn& me = *client.me;
    if (me.state != MeConn::State::ready || me.session == nullptr) return;
    const std::uint64_t token = client.token;
    bool forwarded = false;
    while (!client.c2s.empty()) {
        if (me.state != MeConn::State::ready || me.failure_deferred || !me.frames.empty()) break;
        const auto& message = client.c2s.front();
        const std::size_t estimate = message.data.size() + detail::kMeEncodeOverhead;
        if (me.frame_bytes + estimate > me_frame_capacity()) break;
        if (!budget_allows(estimate)) {
            // Documented fail-closed policy: an already-decoded message that no
            // longer fits the relay budget closes only this logical client
            // instead of sitting silently in a queue.
            stats_.add_backpressure(control::Direction::client_to_server);
            close_client(token, control::RelayCloseReason::backpressure);
            return;
        }
        try {
            // Encoded into a reused buffer and staged straight into the ME
            // output queue: no vector per request, and the socket write is
            // deferred to flush_pending_me() (one sendmsg per ME socket per
            // reactor iteration instead of one per request).
            me_encode_buffer_.clear();
            const auto status = me.session->encode_client_message(
                client.conn_id, message.data,
                std::span<const std::uint8_t, 20>(client.peer_wire), client.tls->proto_tag(),
                message.quick_ack, me_encode_buffer_,
                client.has_ad_tag ? &client.ad_tag : nullptr);
            if (status != protocol::Status::Ok) {
                if (me.session->state() == protocol::MiddleEndSession::State::Failed) {
                    fail_me(me, now);
                } else {
                    close_client(token);
                }
                return;
            }
        } catch (const std::exception&) {
            fail_me(me, now);
            return;
        }
        if (!stage_me_bytes(me, me_encode_buffer_)) {
            defer_me_failure(me);
            return;
        }
        stats_.me_request(worker_index_, me.dc, control::MeResult::success);
        client.awaiting_reply = true;
        client.last_forward_at = now;
        if (me.unanswered_since == Time{}) me.unanswered_since = now;
        client.c2s_capacity -= message.data.capacity();
        client.c2s.pop_front();
        forwarded = true;
        schedule_me_flush(me);
        // A media request pre-pays its answer; once that overdraws a shared
        // budget, the rest waits (pause_rate set rate_pause_s2c).
        if (precharge_media_request(client, now)) break;
    }
    if (forwarded) {
        reaccount(client);
        reaccount(me);
    }
    // A rare large request must not pin a multi-megabyte scratch buffer.
    if (me_encode_buffer_.capacity() > detail::kScratchShrinkBytes) {
        detail::trim_scratch(me_encode_buffer_);
        reaccount_shared();
    }
    // This is the path that drains c2s: resume a paused client here, without
    // waiting for a timer.
    if (client.c2s_backpressured) update_c2s_backpressure(client);
    // Queue membership is the caller's job (enqueue_ready). pump_c2s only
    // drains; this is what removed the base tree's double re-enqueue.
}

// Pauses/resumes client reads on the upstream backlog, with hysteresis.
//
// One read event admits at most kReadBatch wire bytes, and FakeTLS emits only
// whole records, so it can additionally complete one record buffered by an
// earlier event: the plaintext produced is below kReadBatch +
// kFakeTlsMaxRecordBody. On the ME route the transport decoder can also
// complete a message whose bytes it buffered earlier, so its buffered() bytes
// are added. Reading is allowed only while backlog <= high with
// high <= hard_limit - slack, so an admitted event can never push the backlog
// past the hard limit that feed_client_tls() enforces (that close is only a
// backstop). Reads resume at high / 2.
void Runtime::Impl::update_c2s_backpressure(Client& client) {
    std::size_t backlog = 0;
    std::size_t hard_limit = 0;
    std::size_t target = 0;
    std::size_t slack = detail::kReadBatch + protocol::kFakeTlsMaxRecordBody;
    if (client.route == Client::Route::direct) {
        if (!client.direct_view().out) return;
        backlog = client.direct_view().out->bytes();
        hard_limit = client.direct_view().out->max_bytes();
        target = hard_limit;
    } else {
        backlog = client.c2s_capacity;
        hard_limit = std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
        target = config_.connection_queue_bytes;
        if (client.decoder) slack += client.decoder->buffered();
    }
    const std::size_t high = std::min(target, hard_limit > slack ? hard_limit - slack : 0);
    if (!client.c2s_backpressured) {
        if (backlog <= high) return;
        client.c2s_backpressured = true;
        stats_.add_backpressure(control::Direction::client_to_server);
    } else {
        if (backlog > high / 2) return;
        client.c2s_backpressured = false;
    }
    update_client_interest(client);
}

void Runtime::Impl::schedule_client_deadline(Client& client, Time now) {
    if (client.route == Client::Route::direct) {
        client.deadline_kind = Client::DeadlineKind::idle;
        deadlines_.set(client.token, client.last_activity + config_.idle_timeout);
        return;
    }
    if (client.phase != Client::Phase::relay) {
        client.deadline_kind = Client::DeadlineKind::handshake;
        deadlines_.set(client.token, now + config_.handshake_timeout);
    } else if (client.me == nullptr || client.me->state != MeConn::State::ready) {
        client.deadline_kind = Client::DeadlineKind::wait_me;
        deadlines_.set(client.token, now + config_.handshake_timeout);
    } else {
        client.deadline_kind = Client::DeadlineKind::idle;
        deadlines_.set(client.token, client.last_activity + config_.idle_timeout);
    }
}

void Runtime::Impl::on_client_deadline(Client& client, Time now) {
    const std::uint64_t token = client.token;
    if (client.deadline_kind == Client::DeadlineKind::server_hello_delay) {
        if (client.paced_drop) {
            // hello_pace_*: no turn within wait_max; never answered.
            // Counted in mtdd_hello_paced_total only: not a reject and not a
            // failed handshake (the client did nothing wrong).
            client.held_server_hello.clear();
            close_client(token, false);
            return;
        }
        release_server_hello(client, now);
        return;
    }
    if (client.deadline_kind == Client::DeadlineKind::hello_hold) {
        release_hello_hold(client, now);
        return;
    }
    if (client.deadline_kind == Client::DeadlineKind::fallback_idle) {
        on_fallback_deadline(client, now);
        return;
    }
    if (client.deadline_kind == Client::DeadlineKind::hello_masking) {
        if (client.phase == Client::Phase::tls_hello && masking_enabled()) {
            // A silent or partial ClientHello: hand what arrived to the real
            // site, whose own timeouts and close the visitor then sees. A
            // fixed close by the proxy itself would set it apart from that
            // site.
            if (client.watched) {
                watch_log(client, "masking",
                          "reason=hello_timeout bytes=" + std::to_string(client.hello.size()));
            }
            const auto partial = std::move(client.hello);
            client.hello.clear();
            (void)start_fallback(client, partial, now, partial);
            return;
        }
        // Still reading a PROXY header (or masking switched off): the
        // ordinary handshake deadline from accept.
        client.deadline_kind = Client::DeadlineKind::handshake;
        deadlines_.set(client.token, client.accepted_at + config_.handshake_timeout);
        return;
    }
    if (client.deadline_kind == Client::DeadlineKind::handshake) {
        if (client.phase == Client::Phase::tls_front) {
            if (client.tls_front_own) {
                stats_.own_tls(control::WebTlsResult::tls_failed);
            } else {
                stats_.web_tls(control::WebTlsResult::tls_failed);
            }
            close_client(token, false);
        } else if (client.phase != Client::Phase::relay) {
            if (client.handshake_budget_stalled) ++budget_handshake_stalls_;
            reject_close(client,
                         client.handshake_budget_stalled
                             ? control::RejectReason::handshake_budget_stall
                             : control::RejectReason::handshake_timeout,
                         control::HandshakeResult::timeout);
        } else {
            reject_close(client, control::RejectReason::other, std::nullopt);
        }
        return;
    }
    if (client.deadline_kind == Client::DeadlineKind::wait_me) {
        if (client.me != nullptr && client.me->state == MeConn::State::ready) {
            client.deadline_kind = Client::DeadlineKind::idle;
            deadlines_.set(token, client.last_activity + config_.idle_timeout);
        } else {
            reject_close(client, control::RejectReason::me_unavailable, std::nullopt);
        }
        return;
    }
    const auto idle = config_.idle_timeout;
    if (now - client.last_activity < idle) {
        deadlines_.set(token, client.last_activity + idle);
    } else if (client.rate_pause_c2s || client.rate_pause_s2c) {
        // Silent because the proxy itself holds it to its rate share (a large
        // answer at a small share can take longer than idle_timeout): not the
        // peer's idleness. Check again a full period after the pause.
        deadlines_.set(token, now + idle);
    } else {
        close_client(token, control::RelayCloseReason::idle_timeout);
    }
}

void Runtime::Impl::record_handshake(Client& client, control::HandshakeResult result) {
    if (!client.handshake_pending) return;
    release_handshake_slot(client);
    stats_.handshake(worker_index_, result);
}

void Runtime::Impl::release_handshake_slot(Client& client) {
    if (!client.handshake_pending) return;
    client.handshake_pending = false;
    if (handshake_count_ > 0) --handshake_count_;
    shared_->release_handshake();
}

void Runtime::Impl::reject_close(Client& client, control::RejectReason reason,
                                 std::optional<control::HandshakeResult> handshake) {
    if (handshake && client.handshake_pending) record_handshake(client, *handshake);
    stats_.connection_rejected(reason);
    if (client.watched) watch_log(client, "reject", std::string("reason=") + control::to_string(reason));
    close_client(client.token);
}

void Runtime::Impl::close_client(std::uint64_t token, control::RelayCloseReason reason) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return;
    note_close(*found->second, reason);
    close_client(token);
}

void Runtime::Impl::close_client(std::uint64_t token, bool record_pending_handshake) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return;
    Client& client = *found->second;
    const Time close_now =
        (config_.suspects || client.device_registered) ? Clock::now() : Time{};
    if (config_.suspects) suspect_close(client, close_now);
    if (client.watched) watch_close(client);
    if (client.phase == Client::Phase::relay) stats_.relay_closed(worker_index_, client.close_reason);

    if (client.handshake_pending) {
        if (record_pending_handshake && client.phase != Client::Phase::tls_front) {
            record_handshake(client, control::HandshakeResult::failure);
        } else {
            release_handshake_slot(client);
        }
    }

    MeConn* const bound_me = client.me;
    if (bound_me != nullptr && bound_me->session &&
        bound_me->state == MeConn::State::ready && !bound_me->failure_deferred) {
        // Best-effort per-logical close. It must not close the shared transport;
        // it is written together with the other frames of this iteration.
        if (stage_me_close(*bound_me, client.conn_id) == MeCloseStage::failed) {
            defer_me_failure(*bound_me);  // any post-encode loss desynchronises seq/CBC
        }
    }
    if (client.device_registered) release_device(client, close_now);
    if (client.conn_registered) {
        clients_by_conn_.erase(client.conn_id);
        client.conn_registered = false;
    }
    if (client.backend_token() != 0) close_fallback_backend(client);

    deadlines_.erase(token);
    // No EPOLL_CTL_DEL: close() below removes the descriptor from the epoll
    // set (it is never dup'ed), and stale events of this batch are dropped by
    // the targets_ lookup once remove_target() ran. Saves one syscall per close.
    client.armed = 0;
    if (client.in_me_queue) {
        // Lazy removal: the token stays in the deque and is dropped by the next
        // pump. Clearing the flag keeps the unique-client gauge truthful and
        // stops a recycled Client object from inheriting membership.
        client.in_me_queue = false;
        if (bound_me != nullptr) {
            if (bound_me->queued_clients > 0) --bound_me->queued_clients;
            publish_me_queue(*bound_me);
        }
    }
    if (bound_me != nullptr) {
        // The client set belongs to exactly one connection. Decrement before
        // clearing the pointer so draining/retirement sees the true load.
        if (bound_me->clients > 0) --bound_me->clients;
        client.me = nullptr;
    }
    if (client.direct_link) {
        auto& direct = *client.direct_link;
        if (direct.token != 0) {
            deadlines_.erase(direct.token);
            remove_target(direct.token);
            direct.token = 0;
        }
        direct.fd.close();
    }
    remove_target(token);
    // TCP_USER_TIMEOUT also governs the orphaned socket after close(): with
    // 90 s a client that never ACKs our FIN kept FIN_WAIT1 for 90 s instead of
    // the host's tcp_orphan_retries bound. Restore the kernel default first.
    // A peer that sent its own FIN (read_eof) is alive and ACKs ours promptly,
    // so the reset is only needed for the remaining (dead/aborted) closes.
    if (client.fd.valid() && config_.client_ack_timeout.count() > 0 && !client.read_eof) {
        (void)io::set_tcp_user_timeout(client.fd.get(), 0);
    }
    client.fd.close();
    if (client.pipe) {
        // The port hears about it at the end of this iteration; until then
        // calls on the stream are no-ops.
        client.pipe->dead = true;
        dead_pipes_.push_back(std::move(client.pipe));
    }
    if (client.ip_counted) decrement_client_unique_ip(client);
    release_pool_tag(client);
    refund_precharge(client);
    set_counted_active(client, false);
    // Every close (reject, policy sweep, error, shutdown via finalize()) runs
    // here exactly once, before the recycle below drops `metrics`: the batched
    // payload is added to the user's totals now, and zeroed, so it is neither
    // lost nor counted twice.
    flush_payload(client);
    if (client.policy_tracked) untrack_policy(client);
    if (client.metrics_counted && client.metrics) client.metrics->connection_closed();
    if (client.connection_counted) {
        stats_.connection_closed(worker_index_);
        shared_->release_connection();
    }
    if (client.route == Client::Route::direct) {
        if (const auto dc_it = direct_active_counts_.find(client.route_dc);
            dc_it != direct_active_counts_.end() && dc_it->second > 0) {
            --dc_it->second;
        }
    }
    release_s2c_batch(client);
    forget_client_gauges(client);
    forget_accounting(client.accounted);
    if (client_count_ > 0) --client_count_;
    // Detach ownership first: the recycle path may delete or pool the object,
    // and it must run after every external reference (targets_, clients_by_conn_,
    // deadlines_, ip sets, metrics) has been removed above.
    std::unique_ptr<Client> retired = std::move(found->second);
    clients_.erase(found);
    recycle_client(std::move(retired));
    accept_fd_paused_until_ = Time{};
    update_listener_interest();
}

void Runtime::Impl::trim_idle_client(Client& client) {
    client.c2s.release_idle();
    if (client.out) client.out->release_idle();
    // The Direct upstream queue holds one retained 16 KiB block after its first
    // append (the 64-byte obfuscated2 header). Without this it would stay
    // charged to the global budget for every idle Direct connection.
    if (client.direct_link && client.direct_link->out) {
        client.direct_link->out->release_idle();
    }
    if (auto* c2b = client.c2b()) c2b->release_idle();
    if (client.tls) client.tls->release_idle();
    if (client.decoder) client.decoder->release_idle();
    // Staged TLS wire is only releasable when every staged byte was already
    // moved into `out`; a partial stage is real pending output.
    if (client.s2c_offset >= client.s2c_wire.size()) {
        client.s2c_wire.clear();
        if (client.s2c_wire.capacity() != 0) {
            std::vector<std::uint8_t>().swap(client.s2c_wire);
        }
        client.s2c_offset = 0;
    }
    if (client.s2c_batch.empty() && client.s2c_batch.capacity() != 0) {
        std::vector<std::uint8_t>().swap(client.s2c_batch);
    }
    reaccount(client);
    client.idle_trimmed = true;
}

} // namespace mtdd
