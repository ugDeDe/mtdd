#include "internal.hpp"
#include "accept_steering.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/signalfd.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <string>
#include <utility>

namespace mtdd {

void Runtime::Impl::apply_shared_tunables() {
    const std::uint64_t generation =
        shared_->tunables_generation.load(std::memory_order_acquire);
    if (generation == tunables_seen_) return;
    tunables_seen_ = generation;
    config_.me_clients_per_writer =
        shared_->me_clients_per_writer.load(std::memory_order_relaxed);
    config_.me_connections_per_dc =
        shared_->me_connections_per_dc.load(std::memory_order_relaxed);
    // A lower cap applies now: clamp the target and scale-drain the excess
    // writers (fewest bound clients first). Draining only stops new bindings;
    // each writer closes after its own clients leave, so nobody is dropped.
    const std::size_t cap = config_.me_connections_per_dc;
    for (auto& [dc, pool] : me_pool_) {
        pool.media_demand_samples = 0;
        if (pool.scale_target > cap) pool.scale_target = cap;
        std::vector<MeConn*> active;
        for (auto& connection : pool.conns) {
            if (connection && !connection->draining &&
                connection->generation == pool.desired_generation) {
                active.push_back(connection.get());
            }
        }
        if (active.size() <= cap) continue;
        std::sort(active.begin(), active.end(), [](const MeConn* left, const MeConn* right) {
            const bool left_ready = left->state == MeConn::State::ready;
            const bool right_ready = right->state == MeConn::State::ready;
            if (left_ready != right_ready) return !left_ready;
            return left->clients < right->clients;
        });
        for (std::size_t index = 0; index < active.size() - cap; ++index) {
            active[index]->draining = true;
            active[index]->scale_draining = true;
            active[index]->draining_deadline = Time::max();
            ++pool.scale_down_total;
        }
        publish_me_pool(dc);
    }
    recompute_ready();
}

void Runtime::Impl::apply_shared_ad_tag() {
    const std::uint64_t generation =
        shared_->ad_tag_generation.load(std::memory_order_acquire);
    if (generation == ad_tag_seen_) return;
    ad_tag_seen_ = generation;
    {
        std::lock_guard lock(shared_->ad_tag_mutex);
        config_.ad_tag = shared_->ad_tag;
    }
    // New ME sessions start from config_.ad_tag; live ones switch on their next
    // RPC_PROXY_REQ, so existing clients are neither dropped nor re-handshaked.
    protocol::AdTag tag;
    tag.bytes = config_.ad_tag;
    for (auto& [dc, pool] : me_pool_) {
        for (auto& connection : pool.conns) {
            if (connection && connection->session) connection->session->set_ad_tag(tag);
        }
    }
}

void Runtime::Impl::check_accept_skew(Time now) {
    if (worker_index_ != 0 || now < next_accept_skew_check_ ||
        !shared_->accept_steered.load(std::memory_order_relaxed)) {
        return;
    }
    const bool first = accepted_seen_.empty();
    next_accept_skew_check_ = now + std::chrono::seconds(60);
    accepted_seen_.resize(shared_->workers, 0);
    std::vector<std::uint64_t> window(shared_->workers, 0);
    for (std::size_t index = 0; index < window.size(); ++index) {
        const auto total = shared_->accepted_per_worker[index].load(std::memory_order_relaxed);
        window[index] = total - std::exchange(accepted_seen_[index], total);
    }
    if (first) return;
    if (const auto busy = detail::overloaded_reactor(window)) {
        next_accept_skew_check_ = Time::max();  // once per run
        std::fprintf(stderr,
                     "mtdd: accept_steering: reactor %zu took %llu connections in the last minute, most of "
                     "all: packets arrive on too few CPUs. Spread the RX queues (RSS/RPS), or use "
                     "\"numa\" or \"hash\"\n",
                     *busy, static_cast<unsigned long long>(window[*busy]));
    }
}

void Runtime::Impl::housekeeping(Time now) {
    // A reload must never become a reactor failure; on allocation failure the
    // generation is already consumed and the next reload retries.
    try {
        apply_shared_tunables();
    } catch (...) {
    }
    try {
        apply_shared_ad_tag();
    } catch (...) {
    }
    refresh_ip_history();
    try {
        seed_ip_history();
    } catch (...) {
        // Allocation failure: the same shard again on the next tick.
    }
    // ServerHello key shares are generated here, a few per tick, instead of
    // inside the handshake that needs one.
    try {
        x25519_pool_.reserve(detail::kX25519PoolSize);
        const std::size_t deficit = x25519_pool_.size() < detail::kX25519PoolSize
                                        ? detail::kX25519PoolSize - x25519_pool_.size()
                                        : 0;
        const std::size_t count = std::min(detail::kX25519PoolRefill, deficit);
        if (count != 0) {
            std::array<std::array<std::uint8_t, 32>, detail::kX25519PoolRefill> privs{};
            std::array<std::array<std::uint8_t, 32>, detail::kX25519PoolRefill> pubs{};
            for (std::size_t i = 0; i < count; ++i) random_(privs[i]);
            protocol::crypto::x25519_public_key_batch(
                std::span(privs).first(count), std::span(pubs).first(count));
            for (std::size_t i = 0; i < count; ++i) {
                protocol::crypto::secure_zero(privs[i]);
                x25519_pool_.push_back(pubs[i]);
            }
        }
    } catch (...) {
        // Allocation or OpenSSL failure: handshakes derive their own key.
    }
    if (worker_index_ == 0 && config_.suspects && now >= next_suspect_prune_) {
        next_suspect_prune_ = now + std::chrono::seconds(60);
        try {
            shared_->suspects.prune(now, config_.suspect_ttl);
        } catch (...) {
        }
    }
    if (worker_index_ == 0 && now >= next_device_prune_) {
        next_device_prune_ = now + std::chrono::seconds(10);
        try {
            publish_devices(now);
        } catch (...) {
        }
    }
    try {
        check_accept_skew(now);
    } catch (...) {
    }
    if (!stopping_) {
        advance_warming(now);
        for (auto& [dc, pool] : me_pool_) {
            scale_me_pool(dc, now);
            for (auto& me : pool.conns) {
                if (!me || me->draining) continue;
                if (me->state == MeConn::State::backoff && now >= me->next_attempt) {
                    connect_me(*me, now);
                }
            }
        }
    }
    if (!stopping_) evict_slow_me_writers(now);
    // Retire draining connections at zero clients or at their hard deadline.
    reap_me_pool(now);
    // Safety net: a ready queue with remaining work is resumed every 150 ms
    // even if the 1 ms wake deadline was lost. The pump itself is bounded.
    for (auto& [dc, pool] : me_pool_) {
        (void)dc;
        for (auto& me : pool.conns) {
            if (me && me->state == MeConn::State::ready && !me->ready_clients.empty()) {
                pump_me_ready_queue(*me, now);
            }
        }
    }
    try {
        retire_aged_clients(now);
    } catch (...) {
        // Allocation failure: the next sweep retries.
    }
    finish_eof_clients(now, true);
    finish_direct_eof(now);
    finish_fallback_pairs(now);
    unpause_clients_if_possible(now);
    reaccount_shared();
    // The process-wide connection count can drop because another reactor closed
    // a client; re-evaluate this reactor's listener so a reactor that paused
    // accepting at the global cap resumes without waiting for local traffic.
    update_listener_interest();
}

Runtime::Impl::Time Runtime::Impl::draw_max_age(Time now) {
    const auto low = config_.relay_max_age_min;
    const auto high = config_.relay_max_age_max;
    if (high.count() <= 0) return Time{};
    auto lifetime = std::chrono::duration_cast<std::chrono::milliseconds>(low);
    const auto span = std::chrono::duration_cast<std::chrono::milliseconds>(high - low);
    if (span.count() > 0) {
        std::array<std::uint8_t, 8> draw{};
        random_(draw);
        std::uint64_t value = 0;
        for (const auto byte : draw) value = (value << 8) | byte;
        lifetime += std::chrono::milliseconds(
            static_cast<std::int64_t>(value % static_cast<std::uint64_t>(span.count() + 1)));
    }
    return now + lifetime;
}

void Runtime::Impl::retire_aged_clients(Time now) {
    if (config_.relay_max_age_max.count() <= 0 || stopping_) return;
    if (worker_index_ == 0 && now >= next_max_age_prune_) {
        next_max_age_prune_ = now + std::chrono::seconds(60);
        shared_->max_age.prune(now);
    }
    if (now < next_max_age_sweep_) return;
    next_max_age_sweep_ = now + std::chrono::seconds(1);
    const auto quiet = config_.relay_max_age_idle;
    std::vector<std::uint64_t>& due = max_age_due_;
    due.clear();
    for (const auto& [token, owned] : clients_) {
        const Client& client = *owned;
        if (client.phase != Client::Phase::relay || client.close_requested ||
            client.max_age_at == Time{} || now < client.max_age_at) {
            continue;
        }
        // Only a silent session: nothing read or written lately, no request
        // waiting for its answer, nothing queued either way, not held by the
        // rate limiter. A transfer in progress is never cut.
        if (client.awaiting_reply || now - client.last_activity < quiet ||
            client.rate_pause_c2s || client.rate_pause_s2c || client.in_s2c_batch ||
            !client.c2s.empty() || (client.out && !client.out->empty()) ||
            client.has_s2c_wire() ||
            client.direct_backlog()) {
            continue;
        }
        due.push_back(token);
    }
    for (const std::uint64_t token : due) {
        const auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        const Client& client = *found->second;
        std::array<std::uint8_t, 2> draw{};
        random_(draw);
        const auto spread = static_cast<std::int64_t>(
            (detail::kMaxAgeSpacingMax - detail::kMaxAgeSpacingMin).count() * 1000);
        const auto spacing = std::chrono::duration_cast<std::chrono::milliseconds>(
                                 detail::kMaxAgeSpacingMin) +
                             std::chrono::milliseconds(
                                 ((static_cast<std::int64_t>(draw[0]) << 8) | draw[1]) %
                                 (spread + 1));
        if (!shared_->max_age.try_take(detail::hello_ip_key(client.peer_wire), now, now + spacing)) {
            continue;  // another session of this address was just retired
        }
        if (client.watched) watch_log(*found->second, "close", "reason=max_age");
        close_client(token, control::RelayCloseReason::max_age);
    }
    due.clear();
}

bool Runtime::Impl::budget_allows(std::size_t extra) const {
    const std::size_t limit = config_.global_buffer_bytes;
    if (budget_used_ >= limit) return false;
    return extra <= limit - budget_used_;
}

bool Runtime::Impl::budget_allows_without_web(std::size_t extra) const {
    const std::size_t limit = config_.global_buffer_bytes;
    const std::size_t used = budget_used_ > web_accounted_ ? budget_used_ - web_accounted_ : 0;
    if (used >= limit) return false;
    return extra <= limit - used;
}

void Runtime::Impl::note_budget_refusal(control::BudgetRefusal kind) {
    const auto index = static_cast<std::size_t>(kind);
    if (index < budget_refusals_.size()) ++budget_refusals_[index];
    stats_.budget_refusal(kind);
}

void Runtime::Impl::log_budget_pressure(Time now) {
    if (now < next_budget_log_) return;
    std::array<std::uint64_t, control::kBudgetRefusalKinds> delta{};
    bool any = false;
    for (std::size_t index = 0; index < delta.size(); ++index) {
        delta[index] = budget_refusals_[index] - budget_refusals_logged_[index];
        any = any || delta[index] != 0;
    }
    const std::uint64_t stalls = budget_handshake_stalls_ - budget_handshake_stalls_logged_;
    if (!any && stalls == 0) return;
    budget_refusals_logged_ = budget_refusals_;
    budget_handshake_stalls_logged_ = budget_handshake_stalls_;
    next_budget_log_ = now + detail::kBudgetLogInterval;
    constexpr std::size_t kMiB = 1024U * 1024U;
    std::string line = "mtdd: worker " + std::to_string(worker_index_) +
                       " relay buffer budget exhausted (" +
                       std::to_string(budget_used_ / kMiB) + " of " +
                       std::to_string(config_.global_buffer_bytes / kMiB) +
                       " MiB in use):";
    const auto client_reads = delta[static_cast<std::size_t>(control::BudgetRefusal::client_read)];
    const auto accepts = delta[static_cast<std::size_t>(control::BudgetRefusal::accept)];
    const auto dials = delta[static_cast<std::size_t>(control::BudgetRefusal::me_dial)];
    const auto web = delta[static_cast<std::size_t>(control::BudgetRefusal::web_session)];
    if (client_reads != 0) line += " client_reads_paused=" + std::to_string(client_reads);
    if (accepts != 0) line += " accept_paused=" + std::to_string(accepts);
    if (dials != 0) line += " me_connections_not_opened=" + std::to_string(dials);
    if (web != 0) line += " web_sessions_refused=" + std::to_string(web);
    if (web_accounted_ != 0) {
        line += " web_queues_mib=" + std::to_string(web_accounted_ / kMiB);
    }
    if (stalls != 0) line += " handshakes_timed_out_stalled=" + std::to_string(stalls);
    line += "; raise global_buffer_bytes (now split over workers)\n";
    // One write per line keeps reactors' lines whole in the journal.
    std::cerr << line;
}

std::size_t Runtime::Impl::shared_bytes() const noexcept {
    return (ring_ ? HybridReactor::buffer_bytes + ring_->send_bytes + ring_->me_recv_bytes : 0U) +
           read_buffer_.capacity() + plain_buffer_.capacity() + frame_buffer_.capacity() +
           wire_buffer_.capacity() + to_me_buffer_.capacity() + me_encode_buffer_.capacity() +
           s2c_single_batch_.capacity() + s2c_batch_pool_bytes_ + spare_hellos_bytes_;
}

void Runtime::Impl::reaccount(Client& client) {
    // Queue drains can make a block releasable even without a capacity change.
    client.idle_trimmed = false;
    mark_untrimmed(client);
    std::size_t next = client.hs ? client.hs->hello.capacity() : 0;
    std::size_t queued = (client.burst ? client.burst->s2c_wire.size() : 0) + client.c2s_capacity;
    std::size_t pending_write = 0;
    std::size_t relay = 0;
    if (client.tls) {
        const std::size_t r = client.tls->retained_bytes();
        next += r;
        relay += r;
    }
    if (client.decoder) {
        const std::size_t r = client.decoder->retained_bytes();
        next += r;
        relay += r;
    }
    if (client.out) {
        next += client.out->capacity_bytes();
        pending_write += client.out->bytes();
    }
    if (const auto* c2b = client.c2b()) {
        next += c2b->capacity_bytes();
        queued += c2b->bytes();
    }
    if (client.direct_view().out) {
        const std::size_t b = client.direct_view().out->bytes();
        next += client.direct_view().out->capacity_bytes();
        queued += b;
        pending_write += b;
    }
    if (client.burst) {
        next += client.burst->s2c_wire.capacity();
        next += client.burst->s2c_batch.capacity();
    }
    next += client.hs ? client.hs->held_server_hello.capacity() : 0;
    next += client.c2s_capacity;

    const auto update_total = [](auto& total, std::size_t& prev, std::size_t cur) noexcept {
        if (cur >= prev) {
            total += cur - prev;
        } else {
            const std::size_t drop = prev - cur;
            total = drop > total ? 0 : total - drop;
        }
        prev = cur;
    };
    update_total(budget_used_, client.accounted, next);
    update_total(clients_queued_bytes_, client.accounted_queued, queued);
    update_total(clients_pending_write_bytes_, client.accounted_pending_write, pending_write);
    update_total(clients_relay_bytes_, client.accounted_relay, relay);
}

void Runtime::Impl::forget_client_gauges(Client& client) noexcept {
    const auto sub = [](std::uint64_t& total, std::size_t& prev) noexcept {
        total = prev > total ? 0 : total - prev;
        prev = 0;
    };
    sub(clients_queued_bytes_, client.accounted_queued);
    sub(clients_pending_write_bytes_, client.accounted_pending_write);
    sub(clients_relay_bytes_, client.accounted_relay);
}

void Runtime::Impl::reaccount(MeConn& me) {
    std::size_t next = 0;
    if (me.session) next += me.session->retained_bytes();
    if (me.out) next += me.out->capacity_bytes();
    next += me.fast_out.capacity();
    next += me.frame_capacity;
    if (next >= me.accounted) {
        budget_used_ += next - me.accounted;
    } else {
        const std::size_t drop = me.accounted - next;
        budget_used_ = drop > budget_used_ ? 0 : budget_used_ - drop;
    }
    me.accounted = next;
}

void Runtime::Impl::reaccount_shared() {
    const std::size_t next = shared_bytes();
    if (next >= shared_accounted_) {
        budget_used_ += next - shared_accounted_;
    } else {
        const std::size_t drop = shared_accounted_ - next;
        budget_used_ = drop > budget_used_ ? 0 : budget_used_ - drop;
    }
    shared_accounted_ = next;
}

void Runtime::Impl::account_web_queues() {
    // The WEB sessions of this reactor's gateway loop: relay frames queued
    // for their clients and client data not yet taken by the streams. They
    // count against the same budget, so FakeTLS admission sees them and a
    // full budget refuses new WEB sessions too (web_budget_full).
    const auto& driver = shared_->web_driver;
    const std::size_t next =
        web_loop_token_ != 0 && driver.queued ? static_cast<std::size_t>(driver.queued(worker_index_)) : 0;
    if (next >= web_accounted_) {
        budget_used_ += next - web_accounted_;
    } else {
        const std::size_t drop = web_accounted_ - next;
        budget_used_ = drop > budget_used_ ? 0 : budget_used_ - drop;
    }
    web_accounted_ = next;
}

bool Runtime::Impl::web_budget_full() {
    // The listener's threshold (update_listener_interest): a session the
    // reactor could not give a stream to is refused before it starts.
    if (budget_allows(detail::kBudgetHeadroom + 8192)) return false;
    note_budget_refusal(control::BudgetRefusal::web_session);
    return true;
}

void Runtime::Impl::forget_accounting(std::size_t accounted) {
    budget_used_ = accounted > budget_used_ ? 0 : budget_used_ - accounted;
}

void Runtime::Impl::unpause_clients_if_possible(Time now) {
    // A paused ME read reserves one full read batch plus headroom, matching the
    // admission check in read_me(); a weaker threshold would only re-pause.
    if (me_resume_needed_ && budget_allows(detail::kReadBatch + detail::kBudgetHeadroom / 2)) {
        me_resume_needed_ = false;
        for (auto& [dc, pool] : me_pool_) {
            (void)dc;
            for (auto& me : pool.conns) {
                if (me && me->budget_paused) {
                    me->budget_paused = false;
                    // A pause its socket's failure already ended (backoff
                    // member) is not a resume.
                    end_me_budget_pause(*me, now, true);
                    update_me_interest(*me);
                }
            }
        }
    }
    // Clients resume only with more free budget than an ME read needs, so the
    // shared writer is always re-armed first and never starved by its clients.
    // WEB streams resume on the budget without the WEB queues, as they paused
    // (client_may_read): their input is already queued in the session.
    if (paused_clients_.empty()) return;
    if (!budget_allows_without_web(detail::kClientReadReservation)) {
        reaccount_shared();
        return;
    }
    const bool clients_can_resume = budget_allows(detail::kClientReadReservation);
    const bool direct_can_resume =
        clients_can_resume && budget_allows(detail::kDirectReadReservation);
    unpause_remaining_.clear();
    if (unpause_remaining_.capacity() < paused_clients_.size()) {
        unpause_remaining_.reserve(paused_clients_.size());
    }
    for (const std::uint64_t token : paused_clients_) {
        Client* live = find_client(token);
        if (live == nullptr) continue;
        Client& client = *live;
        bool keep = false;
        if (client.direct_view().budget_paused) {
            if (!direct_can_resume) {
                keep = true;
            } else {
                client.direct().budget_paused = false;
                // EPOLLIN (and a FIN-induced readable state) resumes the read.
                // Do not call read_direct_backend() here: it may push a new
                // pause token while this vector is being iterated.
                update_direct_interest(client);
            }
        }
        bool* backend_paused =
            client.fallback_link ? &client.fallback_link->backend_budget_paused : nullptr;
        const bool was_other = client.budget_paused || (backend_paused && *backend_paused);
        if (was_other && !client.pipe && !clients_can_resume) {
            keep = true;
        } else {
            client.budget_paused = false;
            if (backend_paused) *backend_paused = false;
            if (was_other) {
                update_client_interest(client);
                if (client.phase == Client::Phase::fallback) {
                    update_fallback_backend_interest(client);
                }
            }
        }
        if (keep) unpause_remaining_.push_back(token);
    }
    paused_clients_.swap(unpause_remaining_);
    unpause_remaining_.clear();
}

// ---------------------------------------------------------------------------
// User snapshot and metadata
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Shutdown
// ---------------------------------------------------------------------------

void Runtime::Impl::begin_shutdown(Time now) {
    if (stopping_) return;
    stopping_ = true;
    {
        // No WEB stream is adopted while draining; queued ones are closed.
        std::vector<WebStreamHandoff> dropped;
        const std::lock_guard lock{inbox_mutex_};
        inbox_closed_ = true;
        dropped.swap(inbox_);
    }
    stats_.set_ready(worker_index_, false);
    shutdown_deadline_ = now + config_.shutdown_timeout;
    // The ring keeps running until the loop ends: ME reads and client sends in
    // flight carry stream bytes, and only their completions tell which. Stop
    // the accept while its descriptor number is still ours.
    if (ring_) {
        ring_->want_accept = false;
        sync_ring_accept();
        ring_->io.submit();
    }
    if (listener_.valid()) {
        set_interest(listener_token_, listener_.get(), listener_events_, 0);
        listener_.close();
    }
    std::vector<std::uint64_t> tokens;
    tokens.reserve(clients_.size());
    for (const auto& [token, client] : clients_) {
        (void)client;
        tokens.push_back(token);
    }
    std::vector<std::uint64_t> closing;
    for (const std::uint64_t token : tokens) {
        const auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        Client& client = *found->second;
        if (client.phase == Client::Phase::fallback) {
            client.draining = true;
            update_client_interest(client);
            update_fallback_backend_interest(client);
            pump_fallback_c2b(client);
            const auto after_c2b = clients_.find(token);
            if (after_c2b == clients_.end()) continue;
            pump_fallback_b2c(*after_c2b->second);
            continue;
        }
        const bool direct_ready =
            client.phase == Client::Phase::relay && client.route == Client::Route::direct;
        const bool relay_ready = client.phase == Client::Phase::relay && client.me != nullptr &&
                                 client.me->state == MeConn::State::ready;
        if (!direct_ready && !relay_ready) {
            closing.push_back(token);
            continue;
        }
        client.draining = true;
        if (client.ring_read) ring_->io.cancel(token);  // a draining client is not read
        update_client_interest(client);
        pump_client_out(client, now);
        const auto again = clients_.find(token);
        if (again == clients_.end()) continue;
        pump_c2s(*again->second, now);
        const auto direct = clients_.find(token);
        if (direct != clients_.end() && direct->second->route == Client::Route::direct) {
            update_direct_interest(*direct->second);
        }
    }
    for (const std::uint64_t token : closing) {
        const auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        // R8(c): a normal shutdown is not a handshake timeout. Close without
        // recording a handshake result and attribute the rejection to "other".
        stats_.connection_rejected(control::RejectReason::other);
        close_client(token, false);
    }
}

void Runtime::Impl::shutdown_pump(Time now) {
    std::vector<std::uint64_t> tokens;
    tokens.reserve(clients_.size());
    for (const auto& [token, client] : clients_) {
        (void)client;
        tokens.push_back(token);
    }
    std::vector<std::uint64_t> closing;
    for (const std::uint64_t token : tokens) {
        const auto found = clients_.find(token);
        if (found == clients_.end() || !found->second->draining) continue;
        Client& client = *found->second;
        if (client.phase == Client::Phase::fallback) {
            pump_fallback_c2b(client, now);
            const auto again = clients_.find(token);
            if (again == clients_.end()) continue;
            pump_fallback_b2c(*again->second, now);
            const auto current = clients_.find(token);
            if (current == clients_.end()) continue;
            const bool drained = (!current->second->out || current->second->out->empty()) &&
                                 (!current->second->c2b() || current->second->c2b()->empty());
            if (drained || current->second->close_requested || now >= shutdown_deadline_) {
                closing.push_back(token);
            }
            continue;
        }
        pump_client_out(client, now);
        const auto again = clients_.find(token);
        if (again == clients_.end()) continue;
        pump_c2s(*again->second, now);
        const auto current = clients_.find(token);
        if (current == clients_.end()) continue;
        // A FIN whose tail has not reached recv()==0 is not drained even if the
        // user-space queues happen to be empty.
        const bool direct_tail =
            current->second->direct_view().fin_pending && !current->second->direct_view().eof;
        const bool drained = (!current->second->out || current->second->out->empty()) &&
                             current->second->s2c_wire_empty() &&
                             !current->second->ring_send_pending &&
                             current->second->c2s.empty() && !current->second->awaiting_reply &&
                             !current->second->direct_backlog() &&
                             !direct_tail;
        if (drained || current->second->close_requested || now >= shutdown_deadline_) {
            closing.push_back(token);
        }
    }
    for (const std::uint64_t token : closing) {
        close_client(token, control::RelayCloseReason::shutdown);
    }
    for (auto& [dc, pool] : me_pool_) {
        (void)dc;
        for (auto& me : pool.conns) {
            if (me) pump_me_out(*me);
        }
    }
}

void Runtime::Impl::finalize() {
    if (finalized_) return;
    finalized_ = true;
    {
        std::vector<WebStreamHandoff> dropped;
        const std::lock_guard lock{inbox_mutex_};
        inbox_closed_ = true;
        dropped.swap(inbox_);
    }
    // The WEB gateway's loop on this reactor ends its sessions (and so its
    // streams) while the clients still exist.
    if (web_loop_token_ != 0) {
        try {
            shared_->web_driver.stop(worker_index_);
        } catch (...) {
        }
    }
    // Never keep accepting after the reactor's event loop has ended, including
    // the fatal-error path that skips begin_shutdown().
    if (listener_.valid()) {
        set_interest(listener_token_, listener_.get(), listener_events_, 0);
        listener_.close();
    }
    std::vector<std::uint64_t> tokens;
    tokens.reserve(clients_.size());
    for (const auto& [token, client] : clients_) {
        (void)client;
        tokens.push_back(token);
    }
    for (const std::uint64_t token : tokens) {
        close_client(token, control::RelayCloseReason::shutdown);
    }
    dead_pipes_.clear();
    pipe_wakeups_.clear();
    pipe_outputs_.clear();
    for (auto& [dc, pool] : me_pool_) {
        for (auto& me : pool.conns) {
            if (!me) continue;
            // R8(b): one bounded final flush of queued ME frames before teardown.
            pump_me_out(*me);
            shutdown_me(*me);
        }
        // This reactor no longer owns an ME socket for the DC: publish the zero
        // pool for its slot before the connections are destroyed.
        stats_.me_connected(worker_index_, dc, false);
        stats_.me_pool(worker_index_, dc, 0, 0);
        stats_.me_worker(worker_index_, dc, control::MeWorkerSnapshot{});
    }
    me_by_token_.clear();
    me_pool_.clear();
    stats_.set_ready(worker_index_, false);
    stats_.set_buffer_bytes(worker_index_, control::BufferState::queued, 0);
    stats_.set_buffer_bytes(worker_index_, control::BufferState::pending_write, 0);
    stats_.set_buffer_bytes(worker_index_, control::BufferState::relay, 0);
    stats_.me_pending_buffer_bytes(worker_index_, 0);
    stats_.set_buffer_budget_used(worker_index_, 0);
    stats_.set_handshakes_pending(worker_index_, 0);
    stats_.set_worker_diagnostics(worker_index_, 0,
                                  config_.global_buffer_bytes, 0, 0);
    stats_.set_replay_cache_entries(worker_index_, 0);
    const auto& lifecycle = detail::client_lifecycle_telemetry();
    stats_.set_client_pool(worker_index_, 0,
                           lifecycle.allocations.load(std::memory_order_relaxed),
                           lifecycle.reuses.load(std::memory_order_relaxed));
    protocol::UninitBytes().swap(s2c_single_batch_);
    s2c_batch_pool_.clear();
    s2c_batch_pool_bytes_ = 0;
    spare_hellos_.clear();
    spare_hellos_bytes_ = 0;
    release_client_pool();
    // The last reactor to finish clears the process-wide IP gauges. Every
    // reactor closed its clients above, so no decrement can race this clear.
    const std::size_t finished =
        shared_->exited.fetch_add(1, std::memory_order_relaxed) + 1;
    if (finished >= shared_->workers) {
        for (auto& shard : shared_->ip_shards) {
            const std::lock_guard lock{shard.mutex};
            shard.unique_ip_counts.clear();
            shard.user_unique_ip_counts.clear();
            shard.active_ip_counts.clear();
            shard.user_active_ip_counts.clear();
        }
        stats_.set_active_unique_ips(0);
        stats_.set_qualified_unique_ips(0);
    }
    barrier_.stop();
    mark_exited();
}

void Runtime::Impl::mark_exited() noexcept {
    // Notify while the waiter still needs this mutex: a destructor may return
    // as soon as exited_ becomes true and then destroy the condition variable.
    // Releasing the lock before notify_all() would let that destruction race
    // the notification itself.
    const std::lock_guard lock{exit_mutex_};
    exited_ = true;
    exit_changed_.notify_all();
}

} // namespace mtdd
