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

namespace {

constexpr auto kMeOutputProgressAge = std::chrono::milliseconds{50};
constexpr std::size_t kMeOutputProgressBytes = 32U << 10;

constexpr std::size_t me_output_compact_prefix(std::size_t capacity) noexcept {
    return (capacity + 3) / 4;
}

} // namespace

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
    clients_by_conn_.try_emplace(id, &client);
    client.conn_registered = true;
    me.link_client(client);
}

bool Runtime::Impl::client_wants_write(const Client& client) const noexcept {
    if (client.has_s2c_wire()) return true;
    return client.out && !client.out->empty();
}

bool Runtime::Impl::me_output_progress_allowed(const Client& client) const noexcept {
    return config_.me_output_progress && client.me_output_burst && client.route == Client::Route::me &&
           client.phase == Client::Phase::relay && client.chop_left == 0 &&
           client.fd.valid() && !client.pipe && !client.web_stream && client.me &&
           client.me->dc < 0 && client.me->state == MeConn::State::ready &&
           !client.me->draining && !client.me->failure_deferred && !client.me->budget_paused &&
           !stopping_ && !client.close_requested && !client.draining && !client.fin_pending &&
           !client.read_eof && !client.budget_paused && !client.rate_pause_c2s &&
           !client.rate_pause_s2c && !client.me_output_policy_changed &&
           !client.has_user_rate_limit && client.rate_up() == 0 && client.rate_down() == 0 &&
           (!client.rate || (client.rate->policy_up == 0 && client.rate->policy_down == 0)) &&
           !client.policy_tracked &&
           !client.canary && !client.me_flush_policy_canary &&
           !shared_->media_shaping_active.load(std::memory_order_relaxed);
}

void Runtime::Impl::note_me_output_progress(Client& client, std::size_t written, Time now) noexcept {
    auto& burst = acquire_burst(client);
    const auto shaping_revision = shared_->media_shaping_revision.load(std::memory_order_acquire);
    const auto users_revision = users_snapshot_->revision;
    if (shaping_revision != burst.me_output_progress_shaping_revision ||
        users_revision != burst.me_output_progress_users_revision) {
        burst.me_output_progress_at = Time{};
        burst.me_output_progress_started_at = Time{};
        burst.me_output_progress_bytes = 0;
        burst.me_output_progress_shaping_revision = shaping_revision;
        burst.me_output_progress_users_revision = users_revision;
    }

    // A single qualifying write starts a fresh window. For small writes the
    // evidence stays valid only while the whole group is inside the window.
    if (written >= kMeOutputProgressBytes) {
        burst.me_output_progress_at = now;
        burst.me_output_progress_started_at = Time{};
        burst.me_output_progress_bytes = 0;
        return;
    }
    if (burst.me_output_progress_bytes == 0 ||
        now - burst.me_output_progress_started_at > kMeOutputProgressAge) {
        burst.me_output_progress_started_at = now;
        burst.me_output_progress_bytes = 0;
    }
    burst.me_output_progress_bytes += written;
    if (burst.me_output_progress_bytes >= kMeOutputProgressBytes) {
        burst.me_output_progress_at = burst.me_output_progress_started_at;
        burst.me_output_progress_started_at = Time{};
        burst.me_output_progress_bytes = 0;
    }
}

void Runtime::Impl::release_me_output_extra_staging(Client& client) noexcept {
    if (!client.burst) return;
    auto& burst = *client.burst;
    burst.me_output_progress_at = Time{};
    burst.me_output_progress_started_at = Time{};
    burst.me_output_progress_bytes = 0;
    me_output_extra_staging_bytes_ -= std::exchange(burst.me_output_extra_staging, 0);
}

void Runtime::Impl::note_me_output_burst_drained(Client& client) noexcept {
    client.me_output_burst = false;
    const bool extended = client.me_output_extended_burst;
    client.me_output_extended_burst = false;
    if (!client.me) return;
    stats_.me_output(worker_index_, client.me->dc, control::MeOutputEvent::burst_drained);
    if (extended) {
        stats_.me_output_extension(worker_index_, client.me->dc, control::MeOutputExtensionEvent::drained);
    }
}

bool Runtime::Impl::reject_me_output_limit(Client& client, control::MeOutputLimitReason reason) noexcept {
    using UserEvent = control::UserMeOutputEvent;
    if (client.me) {
        stats_.me_output_limit_rejected(worker_index_, client.me->dc, reason);
        if (client.metrics) {
            client.metrics->add_me_output(client.rate_pause_s2c
                ? UserEvent::rate_paused_rejected : UserEvent::limit_rejected);
        }
    }
    return false;
}

// Only the unsent tail of a live ME relay may use the burst allowance.
// The ordinary queue, protocol frame bound and admission budgets stay independent.
bool Runtime::Impl::queue_me_tail(Client& client, std::span<const std::uint8_t> wire) {
    using Event = control::MeOutputEvent;
    using Reason = control::MeOutputLimitReason;
    const auto reject = [&](Event event) {
        if (client.me) stats_.me_output(worker_index_, client.me->dc, event);
        return false;
    };
    const std::size_t staged = client.burst ? (client.burst->s2c_wire.size() - client.burst->s2c_offset) : 0;
    const std::size_t normal =
        std::max(config_.connection_queue_bytes, config_.max_frame_bytes + 4096);
    const bool fits_normal = staged <= normal && wire.size() <= normal - staged;
    const bool has_extended_buffer = client.me_output_extra_staging() != 0;
    if (fits_normal && (!has_extended_buffer || staged == 0)) {
        return push_client_wire(client, wire, false) || reject(Event::allocation_rejected);
    }
    auto& burst = acquire_burst(client);
    // A burst can cover three extra queue lengths, up to 768 KiB and at
    // most half the regular staging limit. Never enlarge a single answer.
    const std::size_t extra = std::min<std::size_t>(
        {config_.connection_queue_bytes * 3, 768U << 10, normal / 2});
    const std::size_t burst_limit = normal + extra;
    // Attribute the first failed check in the existing short-circuit order.
    if (!fits_normal) {
        if (!client.me || !client.out || client.pipe || client.phase != Client::Phase::relay ||
            client.close_requested || client.budget_paused) {
            return reject_me_output_limit(client, Reason::admission_ineligible);
        }
        if (client.rate_pause_s2c) return reject_me_output_limit(client, Reason::rate_paused);
        if (client.chop_left != 0) return reject_me_output_limit(client, Reason::admission_ineligible);
        if (staged == 0 || wire.size() > normal) {
            return reject_me_output_limit(client, Reason::answer_too_large);
        }
    }
    std::size_t limit = burst_limit;
    std::size_t extra_staging = 0;
    const bool needs_extended_limit = staged > limit || wire.size() > limit - staged;
    if (needs_extended_limit) {
        // A scheduled socket flush must have moved bytes while the burst
        // still had a staged tail. A blocked or empty pump cannot renew it.
        constexpr std::size_t kMaxStaging = (5U << 20) + (16U << 10);
        const auto queue = client.out->max_bytes();
        if (burst.me_output_progress_at == Time{}) {
            return reject_me_output_limit(client, Reason::no_progress);
        }
        if (queue >= kMaxStaging || burst_limit >= kMaxStaging - queue) {
            return reject_me_output_limit(client, Reason::staging_headroom);
        }
        limit = kMaxStaging - queue;
        // Leave at least a quarter of the vector as headroom above the old
        // limit. Then an append that fits the old limit can always compact
        // at physical exhaustion without violating the same copy bound.
        if (limit - burst_limit < me_output_compact_prefix(limit)) {
            return reject_me_output_limit(client, Reason::staging_headroom);
        }
        if (staged > limit || wire.size() > limit - staged || burst.s2c_wire.capacity() > limit) {
            return reject_me_output_limit(client, Reason::staging_limit);
        }
        const std::shared_lock shaping{shared_->media_shaping_mutex, std::try_to_lock};
        if (!shaping) return reject_me_output_limit(client, Reason::shaping_busy);
        if (!me_output_progress_allowed(client)) {
            return reject_me_output_limit(client, Reason::progress_ineligible);
        }
        if (Clock::now() - burst.me_output_progress_at > kMeOutputProgressAge) {
            return reject_me_output_limit(client, Reason::progress_expired);
        }
        if (burst.me_output_progress_shaping_revision !=
            shared_->media_shaping_revision.load(std::memory_order_acquire)) {
            return reject_me_output_limit(client, Reason::shaping_revision);
        }
        if (!users_snapshot_ ||
            burst.me_output_progress_users_revision != users_snapshot_->revision ||
            users_.snapshot().get() != users_snapshot_.get()) {
            return reject_me_output_limit(client, Reason::users_revision);
        }
        if (!has_extended_buffer) {
            // Charge the whole incremental allowance, including any growth
            // needed when the existing vector is smaller than the burst cap.
            extra_staging = limit - std::min(burst_limit, burst.s2c_wire.capacity());
            const auto quota = config_.global_buffer_bytes / 16;
            if (extra_staging > quota || me_output_extra_staging_bytes_ > quota - extra_staging) {
                return reject(Event::budget_rejected);
            }
        }
    }
    // Budget the full replacement while the old vector is still alive.
    // Avoid geometric growth at this boundary. Retire the vector on drain
    // via the usual pump, without a new timer, copy queue or retry.
    auto& buffer = burst.s2c_wire;
    const bool grow = buffer.capacity() < (needs_extended_limit ? limit : staged + wire.size());
    if (!fits_normal) {
        reaccount_shared();
        reaccount(client);
        const auto ceiling = config_.global_buffer_bytes / 2;
        if (budget_used_ >= ceiling || (grow && limit > ceiling - budget_used_)) {
            return reject(Event::budget_rejected);
        }
    }
    try {
        if (grow) buffer.reserve(limit);
    } catch (const std::bad_alloc&) {
        return reject(Event::allocation_rejected);
    }
    // Keep using the reserved capacity when the backlog drops below either
    // old limit. In the expanded buffer, erase at most once per quarter of
    // capacity drained. At that boundary the remaining copy is at most
    // three times the drained prefix.
    if (burst.s2c_offset != 0 &&
        ((!has_extended_buffer && (!client.me_output_burst || buffer.size() > limit - wire.size())) ||
         wire.size() > buffer.capacity() - buffer.size())) {
        if (has_extended_buffer && needs_extended_limit &&
            burst.s2c_offset < me_output_compact_prefix(buffer.capacity())) {
            return reject_me_output_limit(client, Reason::compaction);
        }
        buffer.erase(buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(burst.s2c_offset));
        burst.s2c_offset = 0;
    }
    if (fits_normal) burst.me_output_shaping_revision = 0;
    buffer.insert(buffer.end(), wire.begin(), wire.end());
    if (extra_staging != 0) {
        burst.me_output_extra_staging = extra_staging;
        me_output_extra_staging_bytes_ += extra_staging;
        if (!client.me_output_extended_burst) {
            client.me_output_extended_burst = true;
            stats_.me_output_extension(worker_index_, client.me->dc, control::MeOutputExtensionEvent::entered);
        }
    }
    if (!client.me_output_burst) {
        client.me_output_burst = true;
        stats_.me_output(worker_index_, client.me->dc, Event::burst_entered);
    }
    reaccount(client);
    return true;
}

bool Runtime::Impl::push_client_wire(Client& client, std::span<const std::uint8_t> wire,
                                     bool rearm_interest) {
    if (wire.empty()) return true;
    if (!client.out) return false;
    // Generic output can include a hello or other control bytes. Only the
    // ME batch hand-off can certify the contents of the resulting queue.
    if (client.burst) client.burst->me_output_shaping_revision = 0;
    const std::size_t staged = client.burst ? (client.burst->s2c_wire.size() - client.burst->s2c_offset) : 0;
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
            auto& burst = acquire_burst(client);
            burst.s2c_wire.assign(wire.begin() + static_cast<std::ptrdiff_t>(taken),
                                  wire.end());
            burst.s2c_offset = 0;
        }
    } else {
        auto& burst = acquire_burst(client);
        // Drop the prefix already copied into `out` only when the tail no
        // longer fits the retained capacity (matching queue_me_tail()).
        if (burst.s2c_offset > 0 &&
            wire.size() > burst.s2c_wire.capacity() - burst.s2c_wire.size()) {
            burst.s2c_wire.erase(
                burst.s2c_wire.begin(),
                burst.s2c_wire.begin() + static_cast<std::ptrdiff_t>(burst.s2c_offset));
            burst.s2c_offset = 0;
        }
        burst.s2c_wire.insert(burst.s2c_wire.end(), wire.begin(), wire.end());
    }
    reaccount(client);
    if (rearm_interest) update_client_interest(client);
    return true;
}

io::FlushResult Runtime::Impl::flush_client_out(Client& client) {
    const int fd = client.fd.get();
    const bool split = config_.server_hello_split != Config::ServerHelloSplit::off;
    if (client.chop_left == 0 || (!split && config_.server_hello_chop_bytes == 0)) {
        // A non-WEB ME relay owns a TCP socket accepted by the proxy listener.
        // Handshake and shutdown keep the regular write size.
        if (client.out->bytes() >= 2 * detail::kWriteBatch &&
            client.last_large_me_flush_round() != wait_round_ && client.chop_left == 0 &&
            client.phase == Client::Phase::relay && client.route == Client::Route::me &&
            fd >= 0 && !client.pipe && !client.web_stream && client.me && client.me->dc < 0 &&
            client.me->state == MeConn::State::ready && !client.me->failure_deferred &&
            !client.me->budget_paused && !stopping_ && !client.draining &&
            !client.read_eof && !client.fin_pending && !client.close_requested &&
            !client.budget_paused && !client.c2s_backpressured && !client.rate_pause_c2s &&
            !client.rate_pause_s2c && !client.me_output_policy_changed) {
            // Count attempts before writing. Even with EAGAIN or a short write,
            // each socket gets one larger flush and the worker at most four.
            constexpr std::size_t kMaxLargeFlushes = 4;
            constexpr std::size_t kLargeWrite = 256U << 10;
            // Check live shaping only for the rare write that would use a slot.
            if ((large_me_flush_round_ != wait_round_ || large_me_flushes_ < kMaxLargeFlushes) &&
                ((!client.has_user_rate_limit && client.rate_up() == 0 &&
                  client.rate_down() == 0 && !rate_limited(client)) ||
                 (!client.canary && !client.me->draining &&
                  profiled_me_flush_allowed(client, kLargeWrite)))) {
                if (large_me_flush_round_ != wait_round_) {
                    large_me_flush_round_ = wait_round_;
                    large_me_flushes_ = 0;
                }
                ++large_me_flushes_;
                acquire_burst(client).last_large_me_flush_round = wait_round_;
                const auto result = client.out->flush_to(fd, kLargeWrite);
                if (result.bytes_written > detail::kWriteBatch && client.metrics) {
                    client.metrics->add_me_output(control::UserMeOutputEvent::large_write);
                }
                return result;
            }
        }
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
    if (!client.out || client.ring_send_pending) return;
    if (client.burst) {
        auto& burst = *client.burst;
        while (burst.s2c_offset < burst.s2c_wire.size()) {
            const std::size_t space = client.out->max_bytes() - client.out->bytes();
            if (space == 0) break;
            const std::size_t remaining = burst.s2c_wire.size() - burst.s2c_offset;
            const std::size_t take = std::min(space, remaining);
            const auto status =
                client.out->append(std::span<const std::uint8_t>(burst.s2c_wire)
                                       .subspan(burst.s2c_offset, take));
            if (status != io::AppendStatus::ok) {
                if (status == io::AppendStatus::allocation_failure) {
                    close_client(client.token);
                }
                return;
            }
            burst.s2c_offset += take;
        }
        if (burst.s2c_offset == burst.s2c_wire.size()) {
            if (burst.s2c_wire.capacity() != 0) {
                if (burst.s2c_wire.capacity() > detail::kIdleRetainedBytes) {
                    std::vector<std::uint8_t>().swap(burst.s2c_wire);
                } else {
                    burst.s2c_wire.clear();
                }
            }
            burst.s2c_offset = 0;
            if (client.me_output_burst) release_me_output_extra_staging(client);
        }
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
        if (result.bytes_written > 0) {
            const bool progress = client.has_s2c_wire() &&
                me_output_progress_allowed(client) && users_snapshot_;
            const Time stamp = progress || now == Time{} ? Clock::now() : now;
            touch(client, now != Time{} ? now : stamp);
            if (progress) note_me_output_progress(client, result.bytes_written, stamp);
        }
    }
    if (!client_wants_write(client)) {
        client.me_output_policy_changed = false;
        if (client.me_output_burst) note_me_output_burst_drained(client);
    }
    reaccount(client);
    update_client_interest(client);
}

void Runtime::Impl::acquire_s2c_batch(Client& client) noexcept {
    if (client.burst && client.burst->s2c_batch.capacity() != 0) return;
    if (s2c_single_batch_.capacity() != 0) {
        auto& burst = acquire_burst(client);
        burst.s2c_batch = std::move(s2c_single_batch_);
        s2c_single_batch_ = {};
        burst.s2c_batch.clear();
        return;
    }
    if (s2c_batch_pool_.empty()) return;
    auto& burst = acquire_burst(client);
    burst.s2c_batch = std::move(s2c_batch_pool_.back());
    s2c_batch_pool_.pop_back();
    const std::size_t cap = burst.s2c_batch.capacity();
    s2c_batch_pool_bytes_ = cap > s2c_batch_pool_bytes_ ? 0 : s2c_batch_pool_bytes_ - cap;
    burst.s2c_batch.clear();
}

void Runtime::Impl::release_s2c_batch(Client& client) noexcept {
    if (!client.burst) return;
    auto& burst = *client.burst;
    const std::size_t cap = burst.s2c_batch.capacity();
    if (cap == 0) return;
    burst.s2c_batch.clear();
    if (s2c_single_batch_.capacity() == 0 && cap <= kS2cBatchPoolMaxBuf &&
        s2c_batch_pool_bytes_ <= kS2cBatchPoolBytes - cap) {
        s2c_single_batch_ = std::move(burst.s2c_batch);
        burst.s2c_batch = {};
        return;
    }
    const std::size_t pooled = s2c_batch_pool_bytes_ + s2c_single_batch_.capacity();
    if (cap <= kS2cBatchPoolMaxBuf && s2c_batch_pool_.size() < kS2cBatchPoolMax &&
        pooled <= kS2cBatchPoolBytes && pooled <= kS2cBatchPoolBytes - cap) {
        try {
            s2c_batch_pool_.push_back(std::move(burst.s2c_batch));
            burst.s2c_batch = {};
            s2c_batch_pool_bytes_ += cap;
            return;
        } catch (...) {
        }
    }
    protocol::UninitBytes().swap(burst.s2c_batch);
}

bool Runtime::Impl::finish_s2c_batch(Client& client, bool write_now, Time now) {
    // A mid-read hand-off keeps the client listed so the end-of-read flush
    // still writes what was queued here.
    if (write_now) client.in_s2c_batch = false;
    if (client.burst) client.burst->s2c_open_record = protocol::FakeTlsConnection::kNoOpenRecord;
    const std::uint64_t token = client.token;
    const Time stamp = now != Time{} ? now : Clock::now();
    const bool flush_remote_tail = write_now && client.close_requested &&
        client.close_reason == control::RelayCloseReason::remote_close;
    if (flush_remote_tail && client.ring_send_pending) {
        // The writes below must follow the send still in the ring: take its
        // result now, which puts any unsent tail back at the head of the queue.
        if (ring_) {
            const auto send = ring_->client_send_tag.find(token);
            if (send != ring_->client_send_tag.end()) {
                (void)settle_ring_send_now(send->second, stamp);
            }
        }
        if (find_client(token) == nullptr) return false;
        if (client.ring_send_pending) {
            // Not even submitted. Cut the stream here rather than reorder it.
            client.me_output_extended_burst = false;
            release_s2c_batch(client);
            reaccount(client);
            return true;
        }
    }
    if (flush_remote_tail && !client.pipe && client.out && client.chop_left == 0) {
        // A reassembled ME frame can exceed one ME read. Drain only the bytes
        // already buffered for this client, in order, and stop on a short
        // write or EAGAIN. The queue bounds the work and deferred close never
        // waits for a new writable event.
        const int fd = client.fd.get();
        auto result = client.out->flush_to(fd);
        std::span<const std::uint8_t> staged;
        std::span<const std::uint8_t> batch;
        if (client.burst) {
            staged = std::span(client.burst->s2c_wire).subspan(client.burst->s2c_offset);
            batch = client.burst->s2c_batch;
        }
        bool flushed = result.drained() && staged.empty() && batch.empty();
        if (result.drained() && (!staged.empty() || !batch.empty())) {
            std::array<iovec, 2> pieces{{
                {const_cast<std::uint8_t*>(staged.data()), staged.size()},
                {const_cast<std::uint8_t*>(batch.data()), batch.size()},
            }};
            msghdr message{};
            message.msg_iov = pieces.data();
            message.msg_iovlen = pieces.size();
            const ssize_t sent = ::sendmsg(fd, &message, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (sent > 0) {
                const auto bytes = static_cast<std::size_t>(sent);
                flushed = bytes == staged.size() + batch.size();
                if (client.burst) client.burst->s2c_offset += std::min(staged.size(), bytes);
                result.bytes_written += bytes;
            } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                result.status = io::FlushStatus::error;
                result.error = errno;
            }
        }
        // A pending EPOLLOUT can still drain the retained output before the
        // deferred close. It cannot deliver any batch bytes discarded here.
        if (!flushed && !batch.empty()) {
            client.me_output_extended_burst = false;
        }
        release_s2c_batch(client);
        if (result.status == io::FlushStatus::error) {
            close_client(token, result.error == ETIMEDOUT
                                    ? control::RelayCloseReason::client_timeout
                                    : control::RelayCloseReason::client_error);
            return false;
        }
        if (flushed && client.me_output_burst) {
            if (client.me_output_extra_staging() != 0) {
                std::vector<std::uint8_t>().swap(client.burst->s2c_wire);
                client.burst->s2c_offset = 0;
            }
            release_me_output_extra_staging(client);
            note_me_output_burst_drained(client);
        }
        if (result.bytes_written != 0) touch(client, stamp);
        reaccount(client);
        return true;
    }
    bool fast_path_blocked = false;
    bool fast_path_sent_all = false;
    if (!client.s2c_batch_empty()) {
        const auto release = [this, &client] { release_s2c_batch(client); };
        if ((client.close_requested && !flush_remote_tail) || !client.out) {
            release();
            reaccount(client);
            return false;
        }
        std::span<const std::uint8_t> pending(client.burst->s2c_batch);
        if (write_now && client.out->empty() && !client.has_s2c_wire() &&
            client.pipe) {
            // room() is capped per call (one relay frame, 64 KiB), not by
            // the stream's credit: push until the batch is out or the credit
            // or session budget is spent. Each round takes at least one byte,
            // so the batch bounds the loop. A remote close discards whatever
            // stays here, which used to be everything past the first 64 KiB.
            auto& port = *client.pipe->port;
            bool moved = false;
            while (!pending.empty()) {
                const std::size_t take = std::min(port.room(), pending.size());
                if (take == 0) break;
                port.push(pending.first(take));
                pending = pending.subspan(take);
                moved = true;
            }
            if (moved) touch(client, stamp);
            if (pending.empty()) fast_path_sent_all = true;
            else fast_path_blocked = true;
        } else if (write_now && client.out->empty() && !client.has_s2c_wire() &&
                   client.chop_left == 0 && ring_ && ring_->direct_relay &&
                   !client.ring_send_pending && client.fd.valid() && !client.pipe &&
                   !client.web_stream && !flush_remote_tail) {
            if (start_ring_send(client, stamp)) {
                reaccount(client);
                return true;
            }
            // Fall through to synchronous ::send if ring slot/SQ unavailable.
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
        } else if (write_now && client.out->empty() && !client.has_s2c_wire() &&
                   client.chop_left == 0 && !client.ring_send_pending) {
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
        // A logical remote close permits the last nonblocking write but does
        // not extend the socket lifetime when a delayed write would be needed.
        if (fast_path_sent_all || (flush_remote_tail && fast_path_blocked)) {
            release();
            reaccount(client);
            if (fast_path_sent_all && (client.armed & EPOLLOUT) != 0) {
                update_client_interest(client);
            }
            return fast_path_sent_all;
        }
        const bool had_output = client_wants_write(client);
        auto shaping_revision = client.me_output_shaping_rev();
        if (!had_output) {
            shaping_revision = client.has_user_rate_limit
                ? shared_->media_shaping_revision.load(std::memory_order_acquire) : 0;
        }
        const bool queued = pending.empty() || queue_me_tail(client, pending);
        if (queued && !pending.empty()) {
            // The decoder can queue before accounting its last answer, but
            // it cannot write until that callback has returned.
            if (!had_output) client.me_output_policy_changed = false;
            if (shaping_revision != 0 || client.burst) {
                acquire_burst(client).me_output_shaping_revision = shaping_revision;
            }
        }
        release();
        if (!queued) {
            // A pending EPOLLOUT can drain older bytes before deferred close.
            // The rejected batch was discarded and cannot count as drained.
            client.me_output_extended_burst = false;
            stats_.add_backpressure(control::Direction::server_to_client);
            note_close(client, control::RelayCloseReason::backpressure);
            defer_close(token);
            reaccount(client);
            return false;
        }
    }
    if (!write_now || (client.close_requested && !flush_remote_tail)) {
        reaccount(client);
        return !client.close_requested;
    }
    // When a prior batch already hit backpressure (or an async ring send is in
    // flight), do not probe the socket synchronously before completion.
    if (fast_path_blocked || client.ring_send_pending ||
        (!client.pipe && (client.armed & EPOLLOUT) != 0)) {
        reaccount(client);
        update_client_interest(client);
        return true;
    }
    // Write now instead of arming EPOLLOUT and waiting for the next epoll
    // round: the socket is normally writable, so this saves two epoll_ctl
    // transitions and a wakeup per answered client. EPOLLOUT is armed by
    // pump_client_out() only when the kernel buffer is full.
    pump_client_out(client, stamp);
    return find_client(token) != nullptr;
}

void Runtime::Impl::flush_s2c_batches(Time now) {
    if (s2c_batch_tokens_.empty()) return;
    const Time stamp = now != Time{} ? now : Clock::now();
    // Swap out first: a flush can close clients but never appends answers, so
    // the list cannot grow while it is being processed.
    s2c_flush_batch_.clear();
    s2c_flush_batch_.swap(s2c_batch_tokens_);
    for (const std::uint64_t token : s2c_flush_batch_) {
        Client* client = find_client(token);
        if (client == nullptr) continue;
        (void)finish_s2c_batch(*client, true, stamp);
    }
    s2c_flush_batch_.clear();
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
    // Dead tokens are normally dropped by the ready pump. During a long
    // outage that pump is asleep, so bound stale entries as well as clients.
    if (me.state != MeConn::State::ready && me.ready_clients.size() >= 2U * config_.me_wait_limit) {
        std::erase_if(me.ready_clients, [this](auto token) { return find_client(token) == nullptr; });
    }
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
    if (client.rate_down() != 0 && rate_gate(client, control::Direction::server_to_client, now)) {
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
        const bool use_fast_out = me.prepare_fast_out(estimate);
        auto& output = use_fast_out ? me.fast_out : me_encode_buffer_;
        if (!use_fast_out) output.clear();
        try {
            const auto status = me.session->encode_client_message(
                client.conn_id, message.data, client.peer_wire, client.tls->proto_tag(),
                message.quick_ack, output, client.active_ad_tag());
            if (status != protocol::Status::Ok) {
                if (use_fast_out) reaccount(me);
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
        if (!use_fast_out && !stage_me_bytes(me, me_encode_buffer_)) {
            defer_me_failure(me);
            return;
        }
        note_staged_me_request(me, client, now);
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
    std::size_t slack = client_relay_read_batch(client) + protocol::kFakeTlsMaxRecordBody;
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
            if (client.hs) client.hs->held_server_hello.clear();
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
        if (ring_ && client.ring_read) {
            // A receive can race this deadline. Let the completion deliver
            // any bytes it took before switching the socket to fallback.
            if (!client.ring_expiring) {
                client.ring_expiring = true;
                ring_->io.cancel(token);
                deadlines_.set(token, client.accepted_at + config_.handshake_timeout);
            } else {
                close_client(token);
            }
            return;
        }
        if (client.phase == Client::Phase::tls_hello && masking_enabled()) {
            // A silent or partial ClientHello: hand what arrived to the real
            // site, whose own timeouts and close the visitor then sees. A
            // fixed close by the proxy itself would set it apart from that
            // site.
            if (client.watched) {
                watch_log(client, "masking",
                          "reason=hello_timeout bytes=" + std::to_string(client.hello_view().size()));
            }
            std::vector<std::uint8_t> partial;
            if (client.hs) {
                partial = std::move(client.hs->hello);
                client.hs->hello.clear();
            }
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
            if (client.me) stats_.me_event(client.me->dc, control::MeEvent::wait_timeout);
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

void Runtime::Impl::close_client(std::uint64_t token, control::RelayCloseReason reason,
                                 control::MeLostCause me_lost_cause) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return;
    note_close(*found->second, reason);
    close_client(token, true, me_lost_cause);
}

void Runtime::Impl::close_client(std::uint64_t token, bool record_pending_handshake,
                                 control::MeLostCause me_lost_cause) {
    const auto found = clients_.find(token);
    if (found == clients_.end()) return;
    Client& client = *found->second;
    const Time close_now =
        (config_.suspects || client.device_registered) ? Clock::now() : Time{};
    if (config_.suspects) suspect_close(client, close_now);
    if (client.watched) watch_close(client);
    if (client.phase == Client::Phase::relay) {
        if (client.close_reason == control::RelayCloseReason::me_lost) {
            stats_.relay_closed_me_lost(client.me ? client.me->dc : client.route_dc, me_lost_cause);
        } else {
            stats_.relay_closed(worker_index_, client.close_reason);
        }
    }

    if (client.handshake_pending) {
        if (record_pending_handshake && client.phase != Client::Phase::tls_front) {
            record_handshake(client, control::HandshakeResult::failure);
        } else {
            release_handshake_slot(client);
        }
    }

    MeConn* const bound_me = client.me;
    if (bound_me && client.first_reply_slot < detail::kMeFirstReplySlots) {
        finish_me_first_reply(*bound_me, client, Time{});
    }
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
    if (bound_me != nullptr) bound_me->unlink_client(client);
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
    if (ring_) retire_client_ring_ops(client);
    client.fd.close();
    if (client.pipe) {
        // The port hears about it at the end of this iteration; until then
        // calls on the stream are no-ops.
        client.pipe->dead = true;
        dead_pipes_.push_back(std::move(client.pipe));
    }
    if (client.ip_counted) decrement_client_unique_ip(client);
    release_pool_tag(client);
    if (client.rate_pause_c2s || client.rate_pause_s2c) rate_clients_.erase(token);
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
    release_me_output_extra_staging(client);
    release_hs(client);
    release_burst(client);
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
    if (client.burst) {
        auto& burst = *client.burst;
        if (burst.s2c_offset >= burst.s2c_wire.size()) {
            burst.s2c_wire.clear();
            if (burst.s2c_wire.capacity() != 0) {
                std::vector<std::uint8_t>().swap(burst.s2c_wire);
            }
            burst.s2c_offset = 0;
        }
        if (burst.s2c_batch.empty() && burst.s2c_batch.capacity() != 0) {
            protocol::UninitBytes().swap(burst.s2c_batch);
        }
        if (burst.s2c_wire.empty() && burst.s2c_batch.empty() &&
            burst.me_output_extra_staging == 0 && burst.me_output_progress_at == Time{} &&
            burst.me_output_progress_bytes == 0 && burst.me_output_shaping_revision == 0 &&
            !client.in_s2c_batch) {
            release_burst(client);
        }
    }
    reaccount(client);
    client.idle_trimmed = true;
}

} // namespace mtdd
