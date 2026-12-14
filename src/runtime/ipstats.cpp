// Exact online unique-IP accounting. The maps are process-wide (shared by every
// reactor) and touched only on authenticated admission, the one-time byte
// threshold crossing of a connection, and client close, never per packet.
// "Seen" maps count handshakes; "active" maps count only connections that moved
// at least Config::unique_ip_min_bytes, so an IP with several qualified
// connections still counts once. Published values are atomics in
// Statistics/UserMetrics.
#include "internal.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace mtdd {
namespace {

detail::IpKey make_ip_key(const protocol::Endpoint& peer) {
    const auto wire = peer.wire20();
    detail::IpKey key{};
    std::copy_n(wire.begin(), key.size(), key.begin());
    return detail::collapse_ip_key(key);
}

template <class Map, class Key>
bool drop_one(Map& map, const Key& key) noexcept {
    const auto entry = map.find(key);
    if (entry == map.end()) return false;
    if (entry->second > 1) {
        --entry->second;
        return false;
    }
    map.erase(entry);
    return true;
}

} // namespace

Runtime::Impl::IpCountResult Runtime::Impl::count_client_unique_ip(
    Client& client, std::optional<std::uint32_t> max_unique_ips) {
    if (client.ip_counted) return IpCountResult::ok;
    if (client.metrics == nullptr) return IpCountResult::failure;
    if (client.user_name.empty()) return IpCountResult::failure;

    const detail::IpKey key = make_ip_key(client.peer);
    {
        auto& shard = shared_->ip_shard_for(key);
        const std::lock_guard lock{shard.mutex};
        bool global_inserted = false;
        bool global_incremented = false;
        bool user_inserted = false;
        bool user_reserved = false;

        const detail::SharedState::UserIpKeyView user_view{client.user_name, key};
        const auto existing_user = shard.user_unique_ip_counts.find(user_view);
        if (existing_user == shard.user_unique_ip_counts.end() && max_unique_ips) {
            if (!client.metrics->try_reserve_unique_ip(*max_unique_ips)) {
                return IpCountResult::limit;
            }
            user_reserved = true;
        }
        try {
            const auto [global, g_ins] = shard.unique_ip_counts.try_emplace(key, 0);
            ++global->second;
            global_inserted = g_ins;
            global_incremented = true;

            if (existing_user != shard.user_unique_ip_counts.end()) {
                ++existing_user->second;
            } else {
                const auto [entry, u_ins] = shard.user_unique_ip_counts.try_emplace(
                    detail::SharedState::UserIpKey{client.user_name, key}, 1);
                (void)entry;
                user_inserted = u_ins;
            }
            if (global_inserted) stats_.add_active_unique_ips(1);
            if (user_inserted && !user_reserved) client.metrics->add_active_unique_ips(1);
        } catch (...) {
            if (user_reserved) client.metrics->add_active_unique_ips(-1);
            if (global_incremented) (void)drop_one(shard.unique_ip_counts, key);
            return IpCountResult::failure;
        }
    }

    client.ip_key = key;
    client.ip_counted = true;
    return IpCountResult::ok;
}

void Runtime::Impl::qualify_client_unique_ip(Client& client) {
    if (client.ip_qualified || !client.ip_counted || client.metrics == nullptr) return;
    {
        auto& shard = shared_->ip_shard_for(client.ip_key);
        const std::lock_guard lock{shard.mutex};
        bool global_inserted = false;
        bool global_incremented = false;
        try {
            const auto [global, g_ins] = shard.active_ip_counts.try_emplace(client.ip_key, 0);
            ++global->second;
            global_inserted = g_ins;
            global_incremented = true;

            const detail::SharedState::UserIpKeyView user_view{client.user_name, client.ip_key};
            const auto existing_user = shard.user_active_ip_counts.find(user_view);
            bool user_inserted = false;
            if (existing_user != shard.user_active_ip_counts.end()) {
                ++existing_user->second;
            } else {
                const auto [entry, u_ins] = shard.user_active_ip_counts.try_emplace(
                    detail::SharedState::UserIpKey{client.user_name, client.ip_key}, 1);
                (void)entry;
                user_inserted = u_ins;
            }
            if (global_inserted) stats_.add_qualified_unique_ips(1);
            if (user_inserted) client.metrics->add_qualified_unique_ips(1);
        } catch (...) {
            // Roll back without allocating; the next payload retries.
            if (global_incremented) (void)drop_one(shard.active_ip_counts, client.ip_key);
            return;
        }
        client.ip_qualified = true;
    }
    refresh_ip_history();
    stats_.observe_ip_history_active(client.ip_key);
    stats_.pool().observe(client.user_name, client.ip_key, true);
}

void Runtime::Impl::decrement_client_unique_ip(Client& client) noexcept {
    if (!client.ip_counted) return;
    client.ip_counted = false;

    auto& shard = shared_->ip_shard_for(client.ip_key);
    const std::lock_guard lock{shard.mutex};
    const detail::SharedState::UserIpKeyView user_view{client.user_name, client.ip_key};
    if (client.ip_qualified) {
        client.ip_qualified = false;
        if (drop_one(shard.active_ip_counts, client.ip_key)) {
            stats_.add_qualified_unique_ips(-1);
        }
        if (drop_one(shard.user_active_ip_counts, user_view) && client.metrics) {
            client.metrics->add_qualified_unique_ips(-1);
        }
    }
    if (drop_one(shard.unique_ip_counts, client.ip_key)) {
        stats_.add_active_unique_ips(-1);
    }
    if (drop_one(shard.user_unique_ip_counts, user_view) && client.metrics) {
        client.metrics->add_active_unique_ips(-1);
    }
}

void Runtime::Impl::refresh_ip_history() {
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
                         std::chrono::system_clock::now().time_since_epoch())
                         .count();
    // The pool history (control::PoolProfile) has its own calendar state:
    // seed it from the pool users' exact maps when it rotated.
    if (stats_.pool().rotate(now)) seed_pool_history();
    if (!stats_.rotate_ip_history(now)) return;
    // A calendar period changed. Exactly one reactor observes rotate() == true
    // and seeds every currently active exact IP once, so long-lived sessions are
    // represented in the new period without N-fold duplicate observations.
    // The active sketch is seeded only with IPs currently past the threshold.
    std::vector<detail::IpKey> active;
    std::vector<detail::IpKey> qualified;
    for (auto& shard : shared_->ip_shards) {
        const std::lock_guard lock{shard.mutex};
        for (const auto& [key, count] : shard.unique_ip_counts) {
            if (count != 0) active.push_back(key);
        }
        for (const auto& [key, count] : shard.active_ip_counts) {
            if (count != 0) qualified.push_back(key);
        }
    }
    for (const auto& key : active) stats_.observe_ip_history(key);
    for (const auto& key : qualified) stats_.observe_ip_history_active(key);
}

void Runtime::Impl::seed_pool_history() {
    auto& pool = stats_.pool();
    std::vector<std::pair<std::string, detail::IpKey>> seen;
    std::vector<std::pair<std::string, detail::IpKey>> qualified;
    try {
        for (auto& shard : shared_->ip_shards) {
            const std::lock_guard lock{shard.mutex};
            for (const auto& [key, count] : shard.user_unique_ip_counts) {
                if (count != 0 && pool.member(key.user)) seen.emplace_back(key.user, key.ip);
            }
            for (const auto& [key, count] : shard.user_active_ip_counts) {
                if (count != 0 && pool.member(key.user)) qualified.emplace_back(key.user, key.ip);
            }
        }
    } catch (...) {
        return;  // allocation failure: the new period starts unseeded
    }
    for (const auto& [user, key] : seen) pool.observe(user, key, false);
    for (const auto& [user, key] : qualified) pool.observe(user, key, true);
}

} // namespace mtdd
