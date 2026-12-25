#include "internal.hpp"
#include "random.hpp"
#include "retry.hpp"

#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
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

namespace detail {
namespace {
std::atomic<int> g_remote_close_push_failure{0};
std::mutex g_me_ping_tuning_mutex;
std::optional<MePingTuning> g_me_ping_tuning;
std::mutex g_me_drain_mutex;
std::optional<std::chrono::seconds> g_me_drain_deadline;
} // namespace

void set_me_ping_tuning_for_test(std::optional<MePingTuning> value) {
    const std::lock_guard lock{g_me_ping_tuning_mutex};
    g_me_ping_tuning = value;
}

MePingTuning me_ping_tuning() {
    const std::lock_guard lock{g_me_ping_tuning_mutex};
    return g_me_ping_tuning.value_or(MePingTuning{});
}

void set_me_drain_deadline_for_test(std::optional<std::chrono::seconds> value) {
    const std::lock_guard lock{g_me_drain_mutex};
    g_me_drain_deadline = value;
}

std::chrono::seconds me_drain_deadline() {
    const std::lock_guard lock{g_me_drain_mutex};
    return g_me_drain_deadline.value_or(kMeDrainDeadline);
}

void set_remote_close_push_failure_for_test(int count) {
    g_remote_close_push_failure.store(count, std::memory_order_relaxed);
}

bool consume_remote_close_push_failure_for_test() {
    int current = g_remote_close_push_failure.load(std::memory_order_relaxed);
    while (current > 0) {
        if (g_remote_close_push_failure.compare_exchange_weak(
                current, current - 1, std::memory_order_relaxed)) {
            return true;
        }
    }
    return false;
}
} // namespace detail


std::optional<protocol::Endpoint>
Runtime::Impl::to_protocol_endpoint(const io::Endpoint& endpoint) {
    std::array<std::uint8_t, 16> bytes{};
    if (::inet_pton(AF_INET, endpoint.address.c_str(), bytes.data()) == 1) {
        return protocol::Endpoint::v4({bytes[0], bytes[1], bytes[2], bytes[3]}, endpoint.port);
    }
    if (::inet_pton(AF_INET6, endpoint.address.c_str(), bytes.data()) == 1) {
        return protocol::Endpoint::v6(bytes, endpoint.port);
    }
    return std::nullopt;
}

namespace {
// Metadata hosts are numeric (parse_me_config), so a colon means IPv6.
bool me_host_is_v6(const std::string& host) noexcept {
    return host.find(':') != std::string::npos;
}
} // namespace

bool Runtime::Impl::me_candidates(std::int16_t dc, std::vector<MeEndpoint>& out) const {
    out.clear();
    if (!metadata_snapshot_ || metadata_snapshot_->secret.empty()) return false;
    for (const auto& endpoint : metadata_snapshot_->endpoints) {
        if (endpoint.dc == dc) out.push_back(endpoint);
    }
    if (config_.me_ipv6 != Config::MeIpv6::off) {
        for (const auto& endpoint : metadata_snapshot_->endpoints_v6) {
            if (endpoint.dc == dc) out.push_back(endpoint);
        }
    }
    return !out.empty();
}

bool Runtime::Impl::me_dial_candidates(std::int16_t dc, Time now, std::vector<MeEndpoint>& out) {
    if (!me_candidates(dc, out)) return false;
    if (config_.me_ipv6 == Config::MeIpv6::off) return true;
    // Preferred family: IPv4 for "auto", IPv6 for "on"; the other one while the
    // pool's failover window is open. A family the DC has no endpoint in is
    // never chosen, so a DC listed only in one list always dials that one.
    bool want_v6 = config_.me_ipv6 == Config::MeIpv6::on;
    if (const auto found = me_pool_.find(dc);
        found != me_pool_.end() && now < found->second.family_fallback_until) {
        want_v6 = !want_v6;
    }
    const auto chosen_end = std::stable_partition(
        out.begin(), out.end(),
        [want_v6](const MeEndpoint& endpoint) { return me_host_is_v6(endpoint.host) == want_v6; });
    if (chosen_end != out.begin()) out.erase(chosen_end, out.end());
    return true;
}

void Runtime::Impl::note_me_dial_result(MeConn& me, bool success, Time now) {
    if (config_.me_ipv6 == Config::MeIpv6::off) return;
    const auto found = me_pool_.find(me.dc);
    if (found == me_pool_.end()) return;
    DcPool& pool = found->second;
    const bool preferred_v6 = config_.me_ipv6 == Config::MeIpv6::on;
    // Only the preferred family steers the failover: a fallback dial that
    // fails says nothing about whether the preferred one recovered.
    if (me.dialed_v6 != preferred_v6) return;
    if (success) {
        pool.family_failures = 0;
        return;
    }
    if (now < pool.family_fallback_until) return;
    if (++pool.family_failures < detail::kMeFamilyFailover) return;
    pool.family_failures = 0;
    std::vector<MeEndpoint> candidates;
    (void)me_candidates(me.dc, candidates);
    const bool other_family = std::any_of(
        candidates.begin(), candidates.end(), [preferred_v6](const MeEndpoint& endpoint) {
            return me_host_is_v6(endpoint.host) != preferred_v6;
        });
    if (!other_family) return;
    pool.family_fallback_until = now + detail::kMeFamilyFallbackWindow;
    stats_.me_family_fallback(me.dc);
}

std::size_t Runtime::Impl::me_frame_capacity() const noexcept {
    const std::size_t base =
        std::min<std::size_t>(config_.max_frame_bytes + detail::kMeFrameOverhead, 64U * 1024U * 1024U);
    return base * 2 + 64U * 1024U;
}

std::size_t Runtime::Impl::me_generation_count(const DcPool& pool,
                                              std::uint64_t generation) const noexcept {
    std::size_t count = 0;
    for (const auto& connection : pool.conns) {
        if (!connection || connection->draining) continue;
        if (connection->generation == generation) ++count;
    }
    return count;
}

void Runtime::Impl::erase_me_from_pool(DcPool& pool, MeConn* me) noexcept {
    auto& connections = pool.conns;
    connections.erase(
        std::remove_if(connections.begin(), connections.end(),
                       [me](const std::unique_ptr<MeConn>& connection) {
                           return connection.get() == me;
                       }),
        connections.end());
}

bool Runtime::Impl::MeConn::first_reply_stalled(Time now) const noexcept {
    if (dc >= 0 || state != State::ready || draining || budget_paused || failure_deferred) {
        return false;
    }
    unsigned delayed = 0;
    for (const auto& sample : first_replies) {
        const auto age = now - sample.since;
        if (sample.token != 0 && sample.write_end == 0 &&
            age >= detail::kMeFirstReplySlowAge && age < detail::kMeFirstReplyMaxAge &&
            ++delayed == 2) {
            return true;
        }
    }
    return false;
}

Runtime::Impl::MeConn* Runtime::Impl::pick_me(std::int16_t dc, bool new_client) noexcept {
    const auto found = me_pool_.find(dc);
    if (found == me_pool_.end()) return nullptr;
    // Rank ready connections above connecting/handshaking ones, and those above
    // retry backoff. Among equals, least-loaded wins: live clients first (a
    // client is a hard protocol binding), then queued bytes/frames.
    const auto rank = [](const MeConn& connection) {
        if (connection.state == MeConn::State::ready) return 0;
        if (connection.state == MeConn::State::connecting ||
            connection.state == MeConn::State::handshaking) {
            return 1;
        }
        return 2;
    };
    const auto less_loaded = [](const MeConn& left, const MeConn& right) {
        if (left.clients != right.clients) return left.clients < right.clients;
        const auto left_queue = left.pending_out_bytes();
        const auto right_queue = right.pending_out_bytes();
        if (left_queue != right_queue) return left_queue < right_queue;
        return left.frame_bytes < right.frame_bytes;
    };
    enum class Quality { responsive, relaying, slow, stalled };
    Time now{};
    const auto slow_rtt = ping_tuning_.slow_rtt;
    const auto slow_rtt_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(slow_rtt).count());
    const auto quality = [&](const MeConn& connection) {
        // Paused readers may still be the least loaded. Prefer a comparable
        // alternative until the local budget permits socket reads again.
        if (connection.budget_paused) return Quality::slow;
        const bool late_rtt = connection.rtt_last_us >= slow_rtt_us;
        const bool pending = !connection.pending_pings.empty();
        if (!late_rtt && !pending && connection.slow_since == Time{}) {
            return Quality::responsive;
        }
        if (now == Time{}) now = Clock::now();
        const bool late_ping = pending && now - connection.pending_pings.front().second >= slow_rtt;
        if (!late_rtt && !late_ping && connection.slow_since == Time{}) {
            return Quality::responsive;
        }
        if (late_ping && connection.last_staged_answer != Time{} &&
            connection.last_staged_answer >= connection.pending_pings.front().second &&
            now - connection.last_staged_answer < slow_rtt) {
            // Some writers continue relaying payloads while ignoring PING.
            return Quality::relaying;
        }
        const bool second_late_ping = connection.pending_pings.size() >= 2 &&
            now - connection.pending_pings[1].second >= slow_rtt;
        return late_ping && (late_rtt || second_late_ping) ? Quality::stalled : Quality::slow;
    };

    MeConn* best = nullptr;
    MeConn* rejecting = nullptr;
    MeConn* responsive = nullptr;
    MeConn* relaying = nullptr;
    MeConn* fast_first_reply = nullptr;
    int best_rank = 0;
    auto best_quality = Quality::responsive;
    const auto queue_pressure = config_.connection_queue_bytes * 3 / 4;
    for (const auto& connection : found->second.conns) {
        // A deferred failure has no usable future for a new client.
        // Leave maintenance calls and all existing bindings untouched.
        if (!connection || connection->draining) continue;
        if (new_client && connection->failure_deferred) {
            // If all writers have failed, preserve the caller's existing
            // me_unavailable rejection rather than reporting a missing route.
            if (!rejecting) rejecting = connection.get();
            continue;
        }
        const int member_rank = rank(*connection);
        const auto member_quality = member_rank == 0 ? quality(*connection) : Quality::responsive;
        if (best == nullptr || member_rank < best_rank ||
            (member_rank == best_rank && less_loaded(*connection, *best))) {
            best = connection.get();
            best_rank = member_rank;
            best_quality = member_quality;
        }
        // Use the same queue pressure threshold as pool scaling when diverting
        // new sessions. A writer can have low RTT and still be busy sending.
        if (member_rank != 0 || connection->budget_paused ||
            (member_quality != Quality::responsive && member_quality != Quality::relaying) ||
            connection->frame_bytes + connection->pending_out_bytes() >= queue_pressure) continue;
        auto*& sibling = member_quality == Quality::responsive ? responsive : relaying;
        if (sibling == nullptr || less_loaded(*connection, *sibling)) sibling = connection.get();
        if (new_client && dc < 0 && member_quality == Quality::responsive &&
            !connection->failure_deferred && connection->last_fast_first_reply != Time{}) {
            if (now == Time{}) now = Clock::now();
            if (now - connection->last_fast_first_reply >= detail::kMeFirstReplyFastProofAge) {
                connection->last_fast_first_reply = Time{};
            } else if ((fast_first_reply == nullptr || less_loaded(*connection, *fast_first_reply)) &&
                       !connection->first_reply_stalled(now)) {
                fast_first_reply = connection.get();
            }
        }
    }
    if (!best) return rejecting;
    // Two late ping observations permit up to twice the load on a responsive
    // sibling. A single observation or a sibling with recent payload evidence
    // gets the smaller margin. Compare the excess to avoid overflow.
    const auto within_margin = [](const MeConn* sibling, const MeConn& selected,
                                  std::size_t margin) {
        return sibling && (sibling->clients <= selected.clients ||
            sibling->clients - selected.clients - 1 <= margin);
    };
    MeConn* selected = best;
    // A low RTT alone cannot make space in a full local send queue.
    // Use the ordinary small diversion margin and preserve the fallback.
    const bool media_pressure = new_client && dc < 0 && best_rank == 0 &&
        best->frame_bytes + best->pending_out_bytes() >= queue_pressure;
    if (best_quality != Quality::responsive || media_pressure) {
        const auto small_margin = best->clients / 4;
        if (within_margin(responsive, *best,
                          best_quality == Quality::stalled ? best->clients : small_margin)) {
            selected = responsive;
        } else if (best_quality != Quality::relaying && best_quality != Quality::responsive &&
                   within_margin(relaying, *best, small_margin)) {
            selected = relaying;
        }
    }
    // Keep the ordinary choice when every writer is delayed or no sibling has
    // recent evidence of serving the start of a new logical connection.
    if (selected && fast_first_reply && fast_first_reply != selected && selected->first_reply_stalled(now) &&
        within_margin(fast_first_reply, *selected, selected->clients / 4)) {
        stats_.me_first_reply(worker_index_, dc, control::MeFirstReplyEvent::preferred_sibling);
        return fast_first_reply;
    }
    return selected;
}

void Runtime::Impl::publish_me_pool(std::int16_t dc) noexcept {
    std::uint64_t total = 0;
    std::uint64_t ready = 0;
    std::uint64_t clients = 0;
    std::uint64_t waiting = 0;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        const auto& pool = found->second;
        for (const auto& connection : found->second.conns) {
            if (!connection) continue;
            ++total;
            clients += connection->clients;
            if (connection->state != MeConn::State::ready) waiting += connection->clients;
            // Draining connections still exist as sockets but are not a
            // readiness source: new clients never attach to them. They only
            // start draining after a successor of the same DC is ready, so the
            // pool keeps at least one ready non-draining member throughout a
            // replacement.
            if (!connection->draining && connection->state == MeConn::State::ready) ++ready;
        }
        stats_.me_pool_scaling(worker_index_, dc,
            pool.desired_generation ? pool.scale_target : 0, clients,
            pool.scale_up_total, pool.scale_down_total, pool.creation_failures_total);
    }
    stats_.me_pool(worker_index_, dc, total, ready, waiting);
    stats_.me_connected(worker_index_, dc, ready > 0);
    publish_me_rtt(dc);
    publish_me_control(dc);
}

void Runtime::Impl::publish_me_io(std::int16_t dc) noexcept {
    // Cumulative per DC: the base holds bytes folded from replaced or failed
    // connections, plus the mirrors of the live ones. Summing the live members
    // alone would reset the series on every pool rotation.
    std::uint64_t rx = 0;
    std::uint64_t tx = 0;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        const DcPool& pool = found->second;
        rx = pool.rx_bytes;
        tx = pool.tx_bytes;
        for (const auto& connection : pool.conns) {
            if (!connection) continue;
            rx += connection->rx_bytes;
            tx += connection->tx_bytes;
        }
    }
    stats_.me_io(worker_index_, dc, rx, tx);
}

void Runtime::Impl::publish_me_worker_diagnostics(std::int16_t dc, Time now) noexcept {
    control::MeWorkerSnapshot values;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        const DcPool& pool = found->second;
        values.budget_pauses_total = pool.budget_pauses;
        values.budget_resumes_total = pool.budget_resumes;
        values.max_pause_age_ms = pool.budget_pause_max_ms;
        values.slow_evictions_total = pool.slow_evictions_total;
        for (const auto& connection : pool.conns) {
            if (!connection) continue;
            ++values.connections;
            const bool serving =
                !connection->draining &&
                connection->state == MeConn::State::ready;
            if (serving) ++values.ready_connections;
            // Actual interest mask, not an inferred "should be armed" value:
            // the read gate removes EPOLLIN, which is the symptom under test.
            if ((connection->armed & EPOLLIN) != 0) {
                ++values.read_armed_connections;
            }
            values.budget_pauses_total += connection->budget_pauses;
            values.budget_resumes_total += connection->budget_resumes;
            values.max_pause_age_ms = std::max(values.max_pause_age_ms,
                                              connection->budget_pause_max_ms);
            if (serving) {
                std::uint64_t worst = connection->rtt_last_us;
                if (!connection->pending_pings.empty() &&
                    now > connection->pending_pings.front().second) {
                    worst = std::max(
                        worst,
                        static_cast<std::uint64_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(
                                now - connection->pending_pings.front().second)
                                .count()));
                }
                values.worst_writer_rtt_us =
                    std::max(values.worst_writer_rtt_us, worst);
                if (connection->slow_since != Time{}) ++values.slow_writers;
            }
            // A failed member in backoff keeps the relay flag until
            // housekeeping clears it, but has no socket: not a paused read.
            if (!connection->budget_paused || !connection->fd.valid() ||
                connection->state != MeConn::State::ready) {
                continue;
            }
            ++values.budget_paused_connections;
            values.bound_clients_on_paused += connection->clients;
            if (connection->budget_paused_at == Time{} ||
                now <= connection->budget_paused_at) {
                continue;
            }
            const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 now - connection->budget_paused_at)
                                 .count();
            const auto age_ms =
                static_cast<std::uint64_t>(age > 0 ? age : 0);
            values.current_pause_age_ms =
                std::max(values.current_pause_age_ms, age_ms);
            // A running pause is part of the maximum: a pause that never
            // resumes must be visibly growing, not frozen at zero.
            values.max_pause_age_ms =
                std::max(values.max_pause_age_ms, age_ms);
        }
    }
    stats_.me_worker(worker_index_, dc, values);
}

void Runtime::Impl::publish_me_answer_age(std::int16_t dc, Time now) noexcept {
    bool seen = false;
    Time last_answer{};
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        for (const auto& connection : found->second.conns) {
            if (!connection || !connection->answer_seen) continue;
            if (!seen || connection->last_answer_at > last_answer) {
                seen = true;
                last_answer = connection->last_answer_at;
            }
        }
    }
    if (!seen) {
        // Empty pool, or every live member is a fresh replacement that has not
        // answered yet. Publishing "absent" is the honest health signal; the
        // previous value must not freeze at "0 s ago" for a dead ME.
        stats_.me_last_answer_clear(worker_index_, dc);
        return;
    }
    const auto age = now > last_answer
                         ? std::chrono::duration_cast<std::chrono::seconds>(
                               now - last_answer)
                               .count()
                         : 0;
    stats_.me_last_answer_age(worker_index_, dc,
                              static_cast<std::uint64_t>(age > 0 ? age : 0));
}

void Runtime::Impl::publish_me_rtt(std::int16_t dc) noexcept {
    // A per-DC gauge must not be "last writer wins" across pool members: the
    // last PONG would otherwise hide a degraded member and oscillate between
    // connections. Publish the mean EMA of the ready members with a sample.
    double sum = 0.0;
    std::size_t samples = 0;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        for (const auto& connection : found->second.conns) {
            if (!connection || connection->draining) continue;
            if (connection->state != MeConn::State::ready || !connection->rtt_valid) continue;
            sum += connection->rtt_ema_us;
            ++samples;
        }
    }
    if (samples == 0) {
        // A newly ready writer may not have answered its first PING yet.
        // Do not resurrect the previous writer's gauge from a lifetime counter.
        stats_.clear_me_ping_rtt(worker_index_, dc);
        return;
    }
    const double mean = sum / static_cast<double>(samples);
    stats_.me_ping_rtt(worker_index_, dc,
                       static_cast<std::uint64_t>(mean < 0.0 ? 0.0 : mean + 0.5));
}

void Runtime::Impl::publish_me_control(std::int16_t dc) noexcept {
    // Cumulative per DC: the base holds counters folded from replaced
    // connections, plus the mirrored counters of the live ones. Numbers never
    // move backwards when a pool member is closed or replaced.
    std::uint64_t close_conn = 0;
    std::uint64_t close_ext = 0;
    std::uint64_t unknown = 0;
    std::uint64_t malformed = 0;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        const DcPool& pool = found->second;
        close_conn = pool.control_close_conn;
        close_ext = pool.control_close_ext;
        unknown = pool.control_unknown;
        malformed = pool.control_malformed;
        for (const auto& connection : pool.conns) {
            if (!connection) continue;
            close_conn += connection->control_close_conn;
            close_ext += connection->control_close_ext;
            unknown += connection->control_unknown;
            malformed += connection->control_malformed;
        }
    }
    stats_.me_control(worker_index_, dc, close_conn, close_ext, unknown, malformed);
}

void Runtime::Impl::fold_me_control(MeConn& me) noexcept {
    if (const auto found = me_pool_.find(me.dc); found != me_pool_.end()) {
        DcPool& pool = found->second;
        pool.control_close_conn += me.control_close_conn;
        pool.control_close_ext += me.control_close_ext;
        pool.control_unknown += me.control_unknown;
        pool.control_malformed += me.control_malformed;
    }
    me.control_close_conn = 0;
    me.control_close_ext = 0;
    me.control_unknown = 0;
    me.control_malformed = 0;
}

void Runtime::Impl::end_me_budget_pause(MeConn& me, Time now, bool resumed) noexcept {
    if (me.budget_paused_at == Time{}) return;
    const auto age = now > me.budget_paused_at
                         ? std::chrono::duration_cast<std::chrono::milliseconds>(
                               now - me.budget_paused_at)
                               .count()
                         : 0;
    me.budget_pause_max_ms =
        std::max(me.budget_pause_max_ms, static_cast<std::uint64_t>(age > 0 ? age : 0));
    me.budget_paused_at = Time{};
    if (resumed) ++me.budget_resumes;
}

void Runtime::Impl::fold_me_counters(MeConn& me) noexcept {
    fold_me_control(me);
    if (const auto found = me_pool_.find(me.dc); found != me_pool_.end()) {
        found->second.rx_bytes += me.rx_bytes;
        found->second.tx_bytes += me.tx_bytes;
        // Budget-pause history must survive a pool replacement, otherwise the
        // diagnostic counters would reset exactly when a stuck worker rotates.
        found->second.budget_pauses += me.budget_pauses;
        found->second.budget_resumes += me.budget_resumes;
        found->second.budget_pause_max_ms =
            std::max(found->second.budget_pause_max_ms, me.budget_pause_max_ms);
    }
    me.rx_bytes = 0;
    me.tx_bytes = 0;
    me.budget_pauses = 0;
    me.budget_resumes = 0;
    me.budget_pause_max_ms = 0;
    // The keepalive liveness window compares rx_bytes growth; keep its
    // baseline in sync with the reset mirror (a new window seeds it again).
    me.ping_window_rx = 0;
}

void Runtime::Impl::advance_me_generation(std::int16_t dc, Time now, bool secret_changed) {
    std::vector<MeEndpoint> candidates;
    const bool route_exists = me_candidates(dc, candidates);
    const auto found = me_pool_.find(dc);
    if (found == me_pool_.end()) {
        if (route_exists) (void)ensure_me(dc, now);
        return;
    }
    DcPool& pool = found->second;
    if (!route_exists) {
        // The DC disappeared from the metadata: draining without a successor is
        // the only legitimate case, and it is bounded by the hard deadline.
        drain_me_pool(dc, now);
        return;
    }
    // Successor first: the current working generation keeps accepting clients
    // and stays a readiness source until the new generation reaches ready.
    pool.desired_generation = ++next_me_generation_;
    pool.endpoint_only = !secret_changed;
    pool.media_demand_samples = 0;
    const Time deadline = now + detail::me_drain_deadline();
    std::vector<MeConn*> obsolete;
    for (const auto& connection : pool.conns) {
        if (!connection) continue;
        if (connection->stall_probe_until != Time{}) {
            obsolete.push_back(connection.get());
            continue;
        }
        // Only the most recent endpoint replacement can earn extra time.
        // Another change (including a rekey) must not renew an older drain.
        if (secret_changed || connection->draining) connection->revoke_endpoint_drain();
        if (connection->scale_draining && connection->generation != pool.serving_generation) {
            connection->scale_draining = false;
            connection->draining_deadline = deadline;
        }
        if (connection->draining) continue;
        if (connection->generation == pool.serving_generation) continue;
        obsolete.push_back(connection.get());
    }
    for (MeConn* connection : obsolete) {
        if (connection->clients == 0) {
            // Never-ready intermediate generation: nothing can be served by it,
            // so it is closed immediately instead of accumulating sockets.
            retire_me(*connection, now);
        } else {
            // Clients are already bound to it (cold start only): keep them, but
            // never give it new clients.
            connection->draining = true;
            connection->scale_draining = false;
            connection->draining_deadline = deadline;
        }
    }
    (void)ensure_me(dc, now);
}

void Runtime::Impl::drain_me_generations_below(DcPool& pool, std::uint64_t keep, Time now) {
    const auto grace = detail::me_drain_deadline();
    for (auto& connection : pool.conns) {
        if (!connection || connection->generation >= keep) continue;
        // A ready sibling must not restart this clock or lengthen a slow drain.
        if (connection->draining && !connection->scale_draining) continue;
        const bool eligible = pool.endpoint_only && !connection->draining &&
            connection->state == MeConn::State::ready && connection->meta &&
            metadata_snapshot_ && !metadata_snapshot_->secret.empty() &&
            connection->meta->secret == metadata_snapshot_->secret && grace.count() > 0;
        if (!eligible) {
            connection->revoke_endpoint_drain();
        } else if (!connection->endpoint_drain) {
            // Spread final cutoffs across writers. A fallback and subsequent
            // cutover share this same budget, even if the successor flaps.
            const auto span = std::chrono::duration_cast<std::chrono::milliseconds>(grace);
            const auto spread = std::chrono::milliseconds{detail::random_u32(random_) % span.count()};
            connection->endpoint_drain = MeConn::EndpointDrain{now + grace, now + 2 * grace + spread};
        }
        connection->draining = true;
        connection->scale_draining = false;
        connection->draining_deadline = connection->endpoint_drain
            ? connection->endpoint_drain->original_deadline : now + grace;
    }
}

bool Runtime::Impl::restore_me_serving_generation() {
    const auto now = Clock::now();
    // poll_metadata() publishes the snapshot before advancing individual
    // DCs. Another pool can trigger this check in the middle of a rekey.
    const auto restorable = [this, now](const auto& connection) {
        return connection && connection->draining && !connection->scale_draining &&
               connection->endpoint_drain && now < connection->draining_deadline &&
               connection->state == MeConn::State::ready && !connection->failure_deferred &&
               connection->meta && metadata_snapshot_ &&
               connection->meta->secret == metadata_snapshot_->secret;
    };
    bool restored = false;
    for (auto& [dc, pool] : me_pool_) {
        if (!pool.endpoint_only) continue;
        bool found = false;
        std::uint64_t generation = 0;
        for (const auto& connection : pool.conns) {
            // A ready sibling still serves this signed DC, even if a different
            // writer in the successor generation failed.
            if (connection && !connection->draining &&
                connection->state == MeConn::State::ready) {
                found = false;
                break;
            }
            if (!restorable(connection)) continue;
            if (!found || connection->generation > generation) {
                generation = connection->generation;
                found = true;
            }
        }
        if (!found) continue;
        // Only look up endpoints for an actual rollback. A removed route
        // must stay draining even before poll_metadata advances this pool.
        std::vector<MeEndpoint> candidates;
        if (!me_candidates(dc, candidates)) continue;
        bool promoted = false;
        for (auto& connection : pool.conns) {
            if (!restorable(connection) || connection->generation != generation) continue;
            connection->draining = false;
            connection->draining_deadline = Time{};
            promoted = true;
        }
        if (!promoted) continue;
        pool.serving_generation = generation;
        publish_me_pool(dc);
        restored = true;
    }
    return restored;
}

void Runtime::Impl::drain_me_pool(std::int16_t dc, Time now) {
    const auto found = me_pool_.find(dc);
    if (found == me_pool_.end()) return;
    DcPool& pool = found->second;
    // A reappearing DC must start from a fresh generation.
    pool.desired_generation = 0;
    pool.endpoint_only = false;
    pool.scale_target = 1;
    pool.next_scale = Time{};
    pool.low_load_since = Time{};
    pool.pressure_samples = 0;
    pool.media_demand_samples = 0;
    const Time deadline = now + detail::me_drain_deadline();
    for (auto& connection : pool.conns) {
        if (!connection) continue;
        connection->revoke_endpoint_drain();
        if (connection->draining && !connection->scale_draining) {
            connection->draining_deadline = std::min(connection->draining_deadline, deadline);
            continue;
        }
        connection->draining = true;
        connection->scale_draining = false;
        connection->draining_deadline = deadline;
    }
    publish_me_pool(dc);
    recompute_ready();
}

Runtime::Impl::MeConn* Runtime::Impl::ensure_me(std::int16_t dc, Time now, MeConn* stalled_writer,
                                               bool new_client, bool media_spare) {
    // Admission only needs the route count to spread new writers. The
    // actual dial builds its own family-ordered list in me_dial_candidates.
    if (!metadata_snapshot_ || metadata_snapshot_->secret.empty()) return nullptr;
    const auto count_routes = [dc](const auto& endpoints) {
        return static_cast<std::size_t>(std::count_if(
            endpoints.begin(), endpoints.end(), [dc](const auto& ep) { return ep.dc == dc; }));
    };
    auto routes = count_routes(metadata_snapshot_->endpoints);
    if (config_.me_ipv6 != Config::MeIpv6::off) routes += count_routes(metadata_snapshot_->endpoints_v6);
    if (routes == 0) return nullptr;

    auto [slot, inserted] = me_pool_.try_emplace(dc);
    (void)inserted;
    DcPool& pool = slot->second;
    if (pool.desired_generation == 0) pool.desired_generation = ++next_me_generation_;
    const std::uint64_t generation = pool.desired_generation;

    const std::size_t target = std::clamp<std::size_t>(
        stalled_writer || media_spare ? 2 : pool.scale_target, 1, config_.me_connections_per_dc);
    // Bound sockets and fixed session overhead even when metadata lists many
    // DCs. Reserve one slot for successor-first metadata replacement.
    std::size_t reactor_writers = 0;
    // Members already dialling or handshaking for this generation. The pool
    // target is reached as a batch, so this is what keeps a cold pool from
    // opening all missing writers in one burst.
    std::size_t pending = 0;
    std::size_t members = me_generation_count(pool, generation);
    if (members >= target && pool.serving_generation == generation) {
        // A normal client attachment changes neither readiness nor pool
        // membership. Bound-client gauges are refreshed by the 1 Hz pass.
        auto* writer = pick_me(dc, new_client);
        if (writer && writer->state == MeConn::State::ready) return writer;
    }
    if (members < target) {
        for (const auto& [other_dc, other_pool] : me_pool_) {
            (void)other_dc;
            reactor_writers += other_pool.conns.size();
        }
        for (const auto& member : pool.conns) {
            if (!member || member->draining || member->generation != generation) continue;
            if (member->state == MeConn::State::connecting ||
                member->state == MeConn::State::handshaking) {
                ++pending;
            }
        }
    }
    const bool successor = pool.serving_generation != 0 &&
                           generation != pool.serving_generation;
    const std::size_t reactor_limit = successor ? 64 : 63;
    // Process-wide writer cap (me_connections_per_dc_total, 0 = none). Two
    // kinds of dial are exempt and always take their slot:
    //  - the floor: the first writer of the generation in this pool, so every
    //    reactor keeps one writer per DC it serves however many reactors
    //    share the cap;
    //  - one-for-one replacement: while older generations of the pool still
    //    hold writers (successor-first metadata replacement), the successor
    //    may grow up to their number. The pool never exceeds its size before
    //    the replacement, and the overshoot ends when the old writers drain
    //    (zero clients or the drain deadline). Reserving headroom instead
    //    would idle capacity all the time, or stall replacement at the cap.
    const std::uint64_t cap =
        shared_->me_connections_per_dc_total.load(std::memory_order_relaxed);
    std::atomic<std::uint64_t>* writers = nullptr;
    // Fill the slots of the requested generation only. The working generation
    // may still be present (successor-first replacement), so counting every
    // non-draining slot would suppress the successor entirely.
    std::size_t dialed = 0;
    while (members < target &&
           pool.conns.size() < 2U * config_.me_connections_per_dc &&
           reactor_writers < reactor_limit &&
           pending < detail::kMePendingBatch &&
           dialed < detail::kMeDialBatch) {
        if (members > 0 && !budget_allows(65536)) {
            note_budget_refusal(control::BudgetRefusal::me_dial);
            break;
        }
        std::size_t older = 0;
        for (const auto& member : pool.conns) {
            if (member && member->generation < generation) ++older;
        }
        const bool exempt = !media_spare && (members == 0 || members < older);
        if (!exempt && cap != 0 && now < pool.cap_retry_at) break;
        if (writers == nullptr) writers = &shared_->me_writer_counter(dc);
        if (!detail::SharedState::reserve_me_writer(*writers, exempt ? 0 : cap)) {
            pool.cap_retry_at = now + detail::kMeCapRetry;
            stats_.me_writer_cap_refused(dc);
            break;
        }
        // Owns the reserved slot from here: a throw below releases it with
        // the local, a later retire or rollback with the pool member.
        detail::MeWriterSlot reserved(*writers, stats_, dc);
        MeConn* connection = nullptr;
        try {
            auto owned = std::make_unique<MeConn>();
            owned->slot = std::move(reserved);
            owned->dc = dc;
            owned->generation = generation;
            owned->meta = metadata_snapshot_;
            // A new media spare can admit clients after its handshake, but
            // may justify evicting an existing writer only after its own PONG.
            owned->stall_reserve = media_spare;
            owned->out.emplace(config_.connection_queue_bytes);
            // Spread pool members over the DC endpoint list instead of dialling
            // the same address from every slot (candidate rotates on failure).
            owned->candidate = pool.conns.size() % routes;
            // unique_ptr keeps the address stable across vector growth. The
            // object is owned by the pool before any target/me_by_token_ entry
            // is created, so a throw here cannot leave a dangling registration.
            pool.conns.push_back(std::move(owned));
            // Only publish the rollback pointer after the vector owns it.
            connection = pool.conns.back().get();
            ++reactor_writers;
            connection->token = add_target(Target{Kind::me, connection});
            connection->ping_token = add_target(Target{Kind::me_ping, connection});
            me_by_token_[connection->token] = connection;
            if (stalled_writer) stalled_writer->last_stall_probe = stalled_writer->slow_since;
            connect_me(*connection, now);
        } catch (const std::exception&) {
            ++pool.creation_failures_total;
            // One unusable ME slot (allocation or metadata copy failure) is not
            // a reactor failure: roll the partial registration back and let the
            // next metadata poll or retry deadline rebuild the slot.
            if (connection != nullptr) {
                if (connection->ping_token != 0) {
                    deadlines_.erase(connection->ping_token);
                    remove_target(connection->ping_token);
                    connection->ping_token = 0;
                }
                if (connection->token != 0) {
                    deadlines_.erase(connection->token);
                    remove_target(connection->token);
                    me_by_token_.erase(connection->token);
                    connection->token = 0;
                }
                erase_me_from_pool(pool, connection);
            }
            break;
        }
        if (stalled_writer) {
            if (connection->state == MeConn::State::connecting) {
                connection->stall_probe_until = now + config_.handshake_timeout;
                connection->draining = true;
            } else {
                // A synchronous dial failure may already have scheduled a
                // retry. Retire outside any event dispatch and release the slot.
                retire_me(*connection, now);
            }
            break;
        }
        ++dialed;
        ++members;
        // A successful attempt is now a concurrent handshake and counts against
        // the pool bound; a synchronous failure leaves a backoff member, which
        // does not occupy a dial slot.
        if (connection->state == MeConn::State::connecting ||
            connection->state == MeConn::State::handshaking) {
            ++pending;
        }
    }
    publish_me_pool(dc);
    recompute_ready();
    // The caller only needs an attachable conn. A null result means metadata
    // lost the route entirely, which is the same outcome as a missing DC.
    return pick_me(dc, new_client);
}

void Runtime::Impl::close_idle_me_drains(Time now) {
    // At most one sweep per due housekeeping tick, even when many DCs turn
    // over together. PONGs, orphan answers and other clients cannot buy time.
    const auto grace = detail::me_drain_deadline();
    std::vector<std::uint64_t> idle;
    for (const auto& [token, client] : clients_) {
        const auto* me = client->me;
        if (!me || !me->draining || !me->endpoint_drain || now < me->draining_deadline ||
            now >= me->endpoint_drain->limit) continue;
        if (client->last_me_payload == Time{} || now - client->last_me_payload >= grace) {
            idle.push_back(token);
        }
    }
    for (const auto token : idle) {
        close_client(token, control::RelayCloseReason::me_lost, control::MeLostCause::endpoint_idle);
    }
}

void Runtime::Impl::reap_me_pool(Time now) {
    bool swept = false;
    for (auto& [dc, pool] : me_pool_) {
        (void)dc;
        std::vector<MeConn*> dead;
        for (const auto& connection : pool.conns) {
            if (!connection || !connection->draining) continue;
            if (connection->stall_probe_until != Time{}) {
                if (connection->state == MeConn::State::backoff ||
                    now >= connection->stall_probe_until || config_.me_connections_per_dc < 2 ||
                    connection->generation != pool.desired_generation || stopping_) {
                    dead.push_back(connection.get());
                }
                continue;
            }
            const bool queues_empty = connection->ready_clients.empty() &&
                connection->remote_close.pending_size() == 0 &&
                !connection->has_pending_out();
            if (connection->scale_draining ? (connection->clients == 0 && queues_empty)
                                           : (connection->clients == 0 || now >= connection->draining_deadline)) {
                if (connection->clients != 0 && connection->endpoint_drain &&
                    now < connection->endpoint_drain->limit) {
                    if (!swept) {
                        close_idle_me_drains(now);
                        swept = true;
                    }
                    connection->draining_deadline = std::min(
                        connection->endpoint_drain->limit, now + detail::me_drain_deadline());
                    if (connection->clients != 0) continue;
                }
                dead.push_back(connection.get());
            }
        }
        for (MeConn* connection : dead) retire_me(*connection, now);
    }
    // A successor may have failed just as an old writer became due. Retry
    // promotion now that clients with recent replies have earned more time.
    if (swept) recompute_ready();
}

void Runtime::Impl::evict_slow_me_writers(Time now) {
    const auto& tuning = ping_tuning_;
    const auto slow_rtt_us = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::microseconds>(tuning.slow_rtt).count());
    for (auto& [dc, pool] : me_pool_) {
        MeConn* worst = nullptr;
        std::size_t healthy = 0;
        for (const auto& connection : pool.conns) {
            if (!connection || connection->draining ||
                connection->state != MeConn::State::ready) {
                continue;
            }
            MeConn& me = *connection;
            if (me.budget_paused) {
                me.slow_since = Time{};
                continue;
            }
            std::uint64_t pending_age_us = 0;
            if (!me.pending_pings.empty() && now > me.pending_pings.front().second) {
                pending_age_us = static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(
                        now - me.pending_pings.front().second)
                        .count());
            }
            const bool slow =
                pending_age_us >= slow_rtt_us || me.rtt_last_us >= slow_rtt_us;
            if (!slow) {
                me.slow_since = Time{};
                if (!me.stall_reserve || me.rtt_valid) {
                    ++healthy;
                }
                continue;
            }
            if (me.slow_since == Time{}) me.slow_since = now;
        }
        // Never retire the last working writer or inspect its clients during
        // a pool-wide slowdown or a replacement cooldown.
        if (healthy == 0 || now < pool.next_slow_evict) continue;
        const auto cutoff = now - tuning.slow_evict_after;
        for (const auto& connection : pool.conns) {
            if (!connection || connection->draining || connection->budget_paused ||
                connection->state != MeConn::State::ready) {
                continue;
            }
            MeConn& me = *connection;
            // PONG delay alone is insufficient. Verify a live request has
            // waited an entire window without useful progress on this writer.
            if (me.slow_since != Time{} && me.slow_since <= cutoff &&
                me.unanswered_since != Time{} && me.unanswered_since <= cutoff &&
                (worst == nullptr || me.slow_since < worst->slow_since) &&
                me.has_stalled_client(cutoff)) {
                worst = &me;
            }
        }
        if (worst == nullptr) continue;
        pool.next_slow_evict = now + tuning.slow_evict_gap;
        ++pool.slow_evictions_total;
        // Stop new admissions and bound the wait of the clients already bound:
        // their conn ids cannot migrate, and on a stalled stream they are not
        // being served anyway. The next scale tick dials the replacement.
        worst->revoke_endpoint_drain();
        worst->draining = true;
        worst->scale_draining = false;
        worst->draining_deadline = now + tuning.slow_drain;
        publish_me_pool(dc);
        recompute_ready();
        (void)ensure_me(dc, now);
    }
}

bool Runtime::Impl::persistent_me_stall(MeConn& me, Time now) {
    const Time cutoff = now - ping_tuning_.slow_rtt;
    return me.state == MeConn::State::ready && !me.draining && !me.budget_paused &&
        !me.failure_deferred && me.slow_since != Time{} && me.slow_since <= cutoff &&
        !me.pending_pings.empty() && me.pending_pings.front().second <= cutoff &&
        me.unanswered_since != Time{} && me.unanswered_since <= cutoff &&
        me.has_stalled_client(cutoff);
}

bool Runtime::Impl::promote_me_stall_probe(MeConn& me, Time now) {
    if (!me.rtt_valid) return false;
    const auto found = me_pool_.find(me.dc);
    if (found == me_pool_.end()) return false;
    auto& pool = found->second;
    if (stopping_ || now >= me.stall_probe_until || config_.me_connections_per_dc < 2 ||
        pool.scale_target != 1 || pool.conns.size() != 2 ||
        me.generation != pool.desired_generation || me.generation != pool.serving_generation) {
        return false;
    }
    auto& writer = pool.conns.front().get() == &me ? pool.conns.back() : pool.conns.front();
    if (!writer || writer->generation != me.generation || !persistent_me_stall(*writer, now)) {
        return false;
    }
    me.draining = false;
    me.stall_probe_until = Time{};
    me.stall_reserve = true;
    ++pool.scale_target;
    ++pool.scale_up_total;
    pool.low_load_since = Time{};
    publish_me_pool(me.dc);
    schedule_me_ping(me, now);
    return true;
}

void Runtime::Impl::scale_me_pool(std::int16_t dc, Time now) {
    const auto found = me_pool_.find(dc);
    if (found == me_pool_.end()) return;
    DcPool& pool = found->second;
    if (pool.desired_generation == 0) return;
    // A shortfall against the current target is filled on every tick, not only
    // on the 10 s scaling decision. ensure_me() owns the batch bounds, so the
    // pool ramps quickly after a restart without opening all writers at once.
    if (me_generation_count(pool, pool.desired_generation) < pool.scale_target) {
        (void)ensure_me(dc, now);
    }
    if (now < pool.next_scale) return;
    pool.next_scale = now + std::chrono::seconds(10);

    std::size_t clients = 0;
    std::size_t active = 0;
    bool pressure = false;
    bool connecting = false;
    const bool media_spare_allowed = config_.me_media_spare && dc < 0 &&
                                     config_.me_connections_per_dc >= 2;
    const MeConn* media_writer = nullptr;
    MeConn* probe = nullptr;
    for (const auto& connection : pool.conns) {
        if (!connection) continue;
        clients += connection->clients;
        if (connection->stall_probe_until != Time{} && now < connection->stall_probe_until &&
            connection->generation == pool.desired_generation &&
            connection->state != MeConn::State::backoff && !connection->failure_deferred) {
            probe = connection.get();
        }
        if (connection->draining || connection->generation != pool.desired_generation) continue;
        ++active;
        connecting |= connection->state != MeConn::State::ready;
        if (media_spare_allowed && connection->state == MeConn::State::ready &&
            !connection->budget_paused && !connection->failure_deferred) {
            media_writer = connection.get();
        }
        const std::size_t queued = connection->frame_bytes + connection->pending_out_bytes();
        pressure |= connection->queued_clients > 0 &&
                    queued >= config_.connection_queue_bytes * 3 / 4;
    }
    pool.pressure_samples = pressure ? std::min(pool.pressure_samples + 1, 2U) : 0;
    // Fast ramp: demand alone sets the target up to the configured cap instead
    // of one writer per decision. ceil() so a partial writer is always enough
    // for the clients it carries; scale-down keeps its hysteresis below.
    const std::size_t per_writer =
        std::max<std::size_t>(config_.me_clients_per_writer, 1);
    // Keep an alternative for busy media pools before they reach a full
    // writer's configured load. Two decisions at a third of that load or more
    // open one spare. The last two writers use a lower release threshold.
    const auto media_grow_at = std::max<std::size_t>(2, (per_writer + 2) / 3);
    const bool media_demand = pool.scale_target == 1 && active == 1 && media_writer &&
        pool.serving_generation == pool.desired_generation && media_writer->clients >= media_grow_at;
    pool.media_demand_samples =
        media_demand ? std::min(pool.media_demand_samples + 1, 2U) : 0;
    const std::size_t needed = (clients + per_writer - 1) / per_writer;
    const std::size_t ramp = std::min(
        needed, static_cast<std::size_t>(config_.me_connections_per_dc));
    const auto adopt_probe = [this, dc, now, probe] {
        if (probe) {
            probe->draining = false;
            probe->stall_probe_until = Time{};
            // Ordinary demand can use the slot earlier, but proof that it is
            // safe to retire another writer still belongs to this TCP session.
            probe->stall_reserve = true;
            publish_me_pool(dc);
            schedule_me_ping(*probe, now);
        }
    };
    if (ramp > pool.scale_target) {
        const std::size_t delta = ramp - pool.scale_target;
        pool.scale_target = ramp;
        pool.scale_up_total += delta;
        pool.low_load_since = Time{};
        adopt_probe();
        // Reviving a scale-drained member is cheaper than dialling a new socket
        // and keeps its already-handshaked session.
        std::size_t revived = 0;
        for (auto& connection : pool.conns) {
            if (revived >= delta) break;
            if (!connection || !connection->scale_draining) continue;
            if (connection->generation != pool.desired_generation) continue;
            if (connection->state != MeConn::State::ready) continue;
            connection->scale_draining = false;
            connection->draining = false;
            connection->draining_deadline = Time{};
            ++revived;
        }
        (void)ensure_me(dc, now);
        if (revived > 0) {
            publish_me_pool(dc);
            recompute_ready();
        }
        return;
    }
    const bool needs_more = clients > active * config_.me_clients_per_writer ||
                            pool.pressure_samples >= 2;
    const bool can_grow = pool.scale_target < config_.me_connections_per_dc && !connecting;
    const bool media_growth = !needs_more && pool.media_demand_samples >= 2;
    if ((needs_more || media_growth) && can_grow) {
        pool.low_load_since = Time{};
        for (auto& connection : pool.conns) {
            if (connection && connection->scale_draining &&
                connection->generation == pool.desired_generation &&
                connection->state == MeConn::State::ready &&
                (!media_growth || (!connection->budget_paused && !connection->failure_deferred))) {
                ++pool.scale_target;
                ++pool.scale_up_total;
                if (media_growth) connection->stall_reserve = true;
                connection->scale_draining = false;
                connection->draining = false;
                connection->draining_deadline = Time{};
                publish_me_pool(dc);
                recompute_ready();
                return;
            }
        }
        if (!budget_allows(65536)) {
            note_budget_refusal(control::BudgetRefusal::me_dial);
            return;
        }
        // A proactive spare has no queued target until it obtains a slot.
        // In particular, a capped reactor must not dial it later at low load.
        const bool preallocate = media_growth && !probe;
        if (preallocate) {
            (void)ensure_me(dc, now, nullptr, false, true);
            if (me_generation_count(pool, pool.desired_generation) < 2) return;
        }
        ++pool.scale_target;
        ++pool.scale_up_total;
        adopt_probe();
        if (preallocate) publish_me_pool(dc);
        else (void)ensure_me(dc, now);
        return;
    }
    if (config_.me_stall_reserve && can_grow && pool.scale_target == 1 &&
        active == 1 && pool.conns.size() == 1 &&
        pool.serving_generation == pool.desired_generation) {
        auto& writer = *pool.conns.front();
        const auto cap = shared_->me_connections_per_dc_total.load(std::memory_order_relaxed);
        if (writer.last_stall_probe != writer.slow_since &&
            (cap == 0 || (now >= pool.cap_retry_at && shared_->me_writers_of(dc) < cap)) &&
            persistent_me_stall(writer, now)) {
            (void)ensure_me(dc, now, &writer);
            return;
        }
    }
    const bool low = pool.scale_target > 1 && !pressure &&
        clients * 10 <= (pool.scale_target - 1) * config_.me_clients_per_writer * 7 &&
        (!media_spare_allowed || pool.scale_target != 2 ||
         clients <= std::max<std::size_t>(1, per_writer / 5));
    if (!low) {
        pool.low_load_since = Time{};
        return;
    }
    if (pool.low_load_since == Time{}) {
        pool.low_load_since = now;
        return;
    }
    if (now - pool.low_load_since < std::chrono::minutes(5)) return;
    MeConn* victim = nullptr;
    for (auto& connection : pool.conns) {
        if (!connection || connection->draining ||
            connection->generation != pool.desired_generation) continue;
        const bool ready = connection->state == MeConn::State::ready;
        const bool victim_ready = victim && victim->state == MeConn::State::ready;
        if (!victim || (!ready && victim_ready) ||
            (ready == victim_ready && connection->clients < victim->clients)) {
            victim = connection.get();
        }
    }
    if (!victim || active <= 1) return;
    --pool.scale_target;
    ++pool.scale_down_total;
    victim->draining = true;
    victim->scale_draining = true;
    victim->draining_deadline = Time::max();
    pool.low_load_since = now;
    publish_me_pool(dc);
    recompute_ready();
}

void Runtime::Impl::retire_me(MeConn& me, Time now) {
    const std::int16_t dc = me.dc;
    DcPool* pool = nullptr;
    if (const auto found = me_pool_.find(dc); found != me_pool_.end()) {
        pool = &found->second;
    }
    // A pause still running when the member leaves the pool keeps its
    // duration in the retained maximum; retiring is not a resume.
    end_me_budget_pause(me, now, false);
    // Fold inbound control counters and socket bytes before the session is
    // released: the per-DC totals stay monotone across replacements.
    fold_me_counters(me);
    // Retiring is only reached after the hard deadline or at zero clients, but
    // closing is defensive: a connection that leaves the pool must not keep a
    // client bound to a dead MeConn pointer.
    const bool endpoint_deadline = me.draining && me.endpoint_drain && now >= me.endpoint_drain->limit;
    close_me_clients(me, endpoint_deadline ? control::MeLostCause::endpoint_deadline
                                          : control::MeLostCause::other_retirement);
    const auto token_found = me_by_token_.find(me.token);
    if (token_found != me_by_token_.end() && token_found->second == &me) {
        me_by_token_.erase(token_found);
    }
    shutdown_me(me);
    if (pool != nullptr) {
        erase_me_from_pool(*pool, &me);
        if (pool->conns.empty()) {
            // Empty pools keep their folded control/byte base but must not hand
            // a stale generation to a DC that reappears later.
            pool->desired_generation = 0;
            pool->serving_generation = 0;
        }
    }
    publish_me_pool(dc);
    // Republish the cumulative bytes with the folded base so the series is
    // already correct before the next 1 Hz tick.
    publish_me_io(dc);
    recompute_ready();
}

} // namespace mtdd
