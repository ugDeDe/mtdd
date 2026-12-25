// Per-user policy enforcement that is not decided at admission: rate limits
// and the periodic expiry/quota sweep.
//
// Rate limit design (per user, enforced per connection):
//   * A user's limit (UserPolicy::rate_limit_*) is split evenly over the
//     user's connections that were active (moved payload) in the last second.
//     Activity is counted by every reactor in its 1 Hz gauge pass and
//     published to shared counters.
//   * Media shaping (Config::shaping, one class per direction) is
//     hierarchical: the process-wide total is split evenly over the users
//     active in the class, a user's part (capped by the rule's or the user's
//     own per-user media limit) over that user's active connections in the
//     class. A user with many connections therefore gets no more of the total
//     than a user with one.
//   * Work-conserving: at every level the split gives "heavy" connections
//     (held at their share in the last second: paused, or moving >= 90% of
//     it) what the "light" ones leave unused, never less than the equal
//     share. Light connections keep the equal share; one that needs more is
//     paused there, turns heavy on the next 1 Hz pass and then takes part in
//     the leftover. A user's light connections count against the user, and
//     light users against the total. The overshoot when light connections
//     all wake up at once is bounded by one second at the equal share.
//   * Each connection keeps its own GCRA state for the tightest of its
//     shares, so connections slow down evenly and independently: no shared
//     bucket, no shared queue and no lock or atomic on the hot path. An
//     unlimited connection pays one branch. A media rule's burst_kib sets the
//     GCRA tolerance while the media share is the binding one.
//   * Shares alone cannot hold a limit: every new connection would start with
//     a fresh GCRA state, and on the ME route requests already sent are
//     answered regardless. So each byte is also charged to shared budgets
//     (control::SharedRateBucket): the user's own, the user's media class and
//     the class total. A direction is paused while its share or any shared
//     budget is overdrawn, and gated before it moves more data, so a new
//     connection waits for an overdrawn budget too. Media requests forwarded
//     to the ME pre-pay kMediaRequestEstimate, so connections resuming at
//     once cannot all send requests into the same budget; answers consume the
//     advance and the unused rest is refunded.
//   * An overdrawn connection removes EPOLLIN from the source of that direction
//     (and holds already-read ME requests); nothing is dropped or buffered
//     additionally. process_rate_resumes() re-arms it on time.
#include "internal.hpp"

#include <algorithm>
#include <array>
#include <initializer_list>
#include <chrono>
#include <cstdint>
#include <optional>
#include <utility>
#include <vector>

namespace mtdd {
namespace {

std::int64_t steady_ns(std::chrono::steady_clock::time_point now) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
}

constexpr std::uint64_t kRateMinBurstBytes = 64U * 1024U;
// A share never drops below this, so a user with very many active connections
// still makes progress on each of them.
constexpr std::uint64_t kRateMinShareBytes = 1024U;
// Nor does a split media burst drop below this.
constexpr std::uint64_t kRateMinSplitBurstBytes = 16U * 1024U;
constexpr std::int64_t kRateMaxCostNs = 1'000'000'000'000'000;
// Advance charge per media request forwarded to the ME (a typical
// upload.getFile part); see precharge_media_request().
constexpr std::uint64_t kMediaRequestEstimate = 128U * 1024U;
// Longest a paused connection sleeps before checking the budgets again.
constexpr std::chrono::milliseconds kRateRecheck{250};

std::int64_t rate_ns_for(std::uint64_t bytes, std::uint64_t rate) noexcept {
    const long double ns = static_cast<long double>(bytes) * 1e9L / static_cast<long double>(rate);
    return ns >= static_cast<long double>(kRateMaxCostNs) ? kRateMaxCostNs
                                                           : static_cast<std::int64_t>(ns);
}

// GCRA tolerance: `burst` bytes when set, else one second of traffic at the
// share, at least 64 KiB.
std::int64_t burst_ns(std::uint64_t rate, std::uint64_t burst) noexcept {
    return rate_ns_for(burst != 0 ? burst : std::max(rate, kRateMinBurstBytes), rate);
}

std::uint64_t share_of(std::uint64_t total, std::int64_t active) noexcept {
    if (total == 0) return 0;
    const auto n = static_cast<std::uint64_t>(std::max<std::int64_t>(active, 1));
    return std::max(total / n, kRateMinShareBytes);
}

std::uint64_t tighter(std::uint64_t left, std::uint64_t right) noexcept {
    if (left == 0) return right;
    if (right == 0) return left;
    return std::min(left, right);
}

constexpr std::array<control::Direction, 2> kMediaDirections{
    control::Direction::client_to_server, control::Direction::server_to_client};

using RateClass = control::UserMetrics::RateClass;
constexpr std::array<RateClass, 2> kAllClasses{RateClass::up, RateClass::down};
constexpr std::array<RateClass, 2> kMediaClasses{RateClass::media_up, RateClass::media_down};

std::uint64_t nonnegative(std::int64_t value) noexcept {
    return value > 0 ? static_cast<std::uint64_t>(value) : 0U;
}

// Work-conserving share of `budget` for one connection among `active`, of
// which `heavy` are held at their share and the others moved `light` bytes in
// the last second. 0 = unlimited.
std::uint64_t fair_share(std::uint64_t budget, std::int64_t active, std::int64_t heavy,
                         std::int64_t light, bool is_heavy) noexcept {
    if (budget == 0) return 0;
    const std::uint64_t equal = share_of(budget, active);
    if (!is_heavy || heavy <= 0) return equal;
    const std::uint64_t used = nonnegative(light);
    const std::uint64_t spare = budget > used ? budget - used : 0;
    return std::max(equal, spare / static_cast<std::uint64_t>(heavy));
}

} // namespace

void Runtime::Impl::untrack_policy(Client& client) noexcept {
    const auto found = live_policies_.find(client.metrics);
    if (found != live_policies_.end() && --found->second.connections == 0) live_policies_.erase(found);
    client.policy_tracked = false;
}

void Runtime::Impl::load_client_policy(Client& client, const control::UserRecord& user) {
    const bool was_rate_limited = client.has_user_rate_limit;
    if (client.metrics && (user.policy.expires_at || user.policy.data_quota_bytes)) {
        auto& policy = live_policies_[client.metrics];
        policy.expires_at = user.policy.expires_at;
        policy.quota = user.policy.data_quota_bytes;
        if (!client.policy_tracked) ++policy.connections;
        client.policy_tracked = true;
    } else if (client.policy_tracked) {
        untrack_policy(client);
    }
    const std::uint64_t policy_up = user.policy.rate_limit_up_bytes_per_sec.value_or(0);
    const std::uint64_t policy_down = user.policy.rate_limit_down_bytes_per_sec.value_or(0);
    client.me_flush_policy_canary = user.policy.canary;
    client.max_devices = user.policy.max_devices.value_or(0);
    const std::array<std::optional<std::uint64_t>, 2> media{
        user.policy.media_rate_limit_up_bytes_per_sec,
        user.policy.media_rate_limit_down_bytes_per_sec};
    const bool any_media_policy = media[0].has_value() || media[1].has_value();
    client.has_user_rate_limit = policy_up != 0 || policy_down != 0 ||
                                 (media[0].has_value() && *media[0] != 0) ||
                                 (media[1].has_value() && *media[1] != 0);
    if (policy_up != 0 || policy_down != 0 || any_media_policy || client.rate) {
        auto& rs = client.ensure_rate();
        rs.policy_up = policy_up;
        rs.policy_down = policy_down;
        for (std::size_t index = 0; index < media.size(); ++index) {
            rs.media_policy_set[index] = media[index].has_value();
            rs.media_policy[index] = media[index].value_or(0);
        }
    }
    if ((was_rate_limited || client.has_user_rate_limit) &&
        (client_wants_write(client) || !client.s2c_batch_empty())) {
        client.me_output_policy_changed = true;
    }
    if (client.has_user_rate_limit) mark_rate_tracked(client);
    recompute_rate_share(client);
    load_client_ad_tag(client, user);
}

void Runtime::Impl::load_client_ad_tag(Client& client, const control::UserRecord& user) noexcept {
    // The store admits only 32 lowercase hex digits, not all zero; anything
    // else falls back to the global tag.
    load_client_own_ad_tag(client, user);
    // Pool profile: one weighted tag per connection, kept for its lifetime.
    // A changed tag list (new generation) or a user moved to another pool
    // draws again on the next reload.
    auto& pool = stats_.pool();
    if (!pool.active()) {
        if (client.tags && client.tags->pool_generation != 0) release_pool_tag(client);
        return;
    }
    try {
        const std::uint64_t generation = pool.generation(client.user_name);
        if (client.tags && client.tags->pool_generation != 0 &&
            client.tags->pool_generation != generation) {
            release_pool_tag(client);
        }
        if (!client.tags || client.tags->pool_generation == 0) {
            if (const auto pick = pool.acquire(client.user_name)) {
                auto& tags = client.ensure_tags();
                tags.pool_slot = pick->slot;
                tags.pool_generation = pick->generation;
                tags.pool_tag = pick->tag;
            }
        }
    } catch (...) {
        // Allocation failure: the connection keeps its own tag.
    }
    if (client.tags && client.tags->pool_generation != 0) {
        client.tags->ad_tag.bytes = client.tags->pool_tag;
        client.tags->has_ad_tag = true;
    }
}

void Runtime::Impl::release_pool_tag(Client& client) noexcept {
    if (!client.tags || client.tags->pool_generation == 0) return;
    stats_.pool().release(client.tags->pool_slot, client.tags->pool_generation);
    client.tags->pool_generation = 0;
}

void Runtime::Impl::load_client_own_ad_tag(Client& client, const control::UserRecord& user) noexcept {
    const std::string& hex = user.policy.ad_tag;
    if (client.tags) client.tags->has_ad_tag = false;
    if (hex.size() != protocol::AdTag{}.bytes.size() * 2) return;
    const auto digit = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        return -1;
    };
    protocol::AdTag parsed{};
    bool nonzero = false;
    for (std::size_t i = 0; i < parsed.bytes.size(); ++i) {
        const int high = digit(hex[i * 2]);
        const int low = digit(hex[i * 2 + 1]);
        if (high < 0 || low < 0) return;
        parsed.bytes[i] = static_cast<std::uint8_t>((high << 4) | low);
        nonzero = nonzero || parsed.bytes[i] != 0;
    }
    if (!nonzero) return;
    try {
        auto& tags = client.ensure_tags();
        tags.ad_tag = parsed;
        tags.has_ad_tag = true;
    } catch (...) {
        // Allocation failure: fall back to the global tag.
    }
}

void Runtime::Impl::assign_media_classes(Client& client, std::int16_t dc) noexcept {
    for (std::size_t index = 0; index < client.media.size(); ++index) {
        client.media[index] = shared_->media[index].selects(dc);
    }
}

void Runtime::Impl::recompute_rate_share(Client& client) noexcept {
    const bool has_media = client.media[0] || client.media[1];
    if (!client.rate && !client.has_user_rate_limit && !has_media) return;
    if (!client.rate) {
        try {
            (void)client.ensure_rate();
        } catch (...) {
            return;
        }
    }
    auto& rs = *client.rate;
    if (client.metrics) rs.share_generation = client.metrics->active_generation();
    const auto* metrics = client.metrics.get();
    const std::int64_t all = metrics ? metrics->active_rate_connections() : 1;
    const std::array<std::uint64_t, 2> policy{rs.policy_up, rs.policy_down};
    // Index 0 = up (client_to_server), 1 = down, as SharedState::media. Both
    // the connection's own share and what a heavy connection of the user gets
    // (published for metrics) are computed.
    std::array<std::uint64_t, 2> rate{};
    std::array<std::uint64_t, 2> heavy_rate{};
    std::array<std::uint64_t, 2> burst{};
    for (std::size_t index = 0; index < 2; ++index) {
        const std::int64_t heavy = metrics ? metrics->heavy_connections(kAllClasses[index]) : 0;
        const std::int64_t light = metrics ? metrics->light_bytes(kAllClasses[index]) : 0;
        rate[index] = fair_share(policy[index], all, heavy, light, rs.demand_heavy[index]);
        heavy_rate[index] = fair_share(policy[index], all, heavy, light, true);
        if (!client.media[index]) continue;
        const auto& rule = shared_->media[index];
        rs.share_media_generation[index] = rule.generation.load(std::memory_order_relaxed);
        const std::uint64_t user_cap = rs.media_policy_set[index]
                                           ? rs.media_policy[index]
                                           : rule.user_rate.load(std::memory_order_relaxed);
        const std::uint64_t total = rule.total_rate.load(std::memory_order_relaxed);
        const std::int64_t connections =
            metrics ? metrics->active_media_connections(kMediaDirections[index]) : 1;
        const std::int64_t user_heavy =
            metrics ? metrics->heavy_connections(kMediaClasses[index]) : 0;
        const std::int64_t user_light = metrics ? metrics->light_bytes(kMediaClasses[index]) : 0;
        const std::int64_t users = rule.active_users.load(std::memory_order_relaxed);
        const std::int64_t heavy_users = rule.heavy_users.load(std::memory_order_relaxed);
        const std::int64_t class_light = rule.light_bytes.load(std::memory_order_relaxed);
        const auto media_share = [&](bool is_heavy) {
            const std::uint64_t by_user =
                fair_share(user_cap, connections, user_heavy, user_light, is_heavy);
            std::uint64_t by_total = 0;
            if (total != 0) {
                by_total = share_of(share_of(total, users), connections);
                if (is_heavy && heavy_users > 0 && user_heavy > 0) {
                    const std::uint64_t used = nonnegative(class_light);
                    const std::uint64_t spare = total > used ? total - used : 0;
                    by_total = std::max(by_total, spare / static_cast<std::uint64_t>(heavy_users) /
                                                      static_cast<std::uint64_t>(user_heavy));
                }
            }
            return tighter(by_user, by_total);
        };
        heavy_rate[index] = tighter(heavy_rate[index], media_share(true));
        const std::uint64_t share = media_share(rs.demand_heavy[index]);
        if (share == 0) continue;
        if (rate[index] == 0 || share <= rate[index]) {
            rate[index] = share;
            const std::uint64_t rule_burst = rule.burst.load(std::memory_order_relaxed);
            if (rule_burst != 0) {
                const auto n = static_cast<std::uint64_t>(std::max<std::int64_t>(connections, 1));
                burst[index] = std::max(rule_burst / n, kRateMinSplitBurstBytes);
            }
        }
    }
    rs.rate_up = rate[0];
    rs.rate_down = rate[1];
    rs.burst_up = burst[0];
    rs.burst_down = burst[1];
    if (rs.rate_up != 0 || rs.rate_down != 0) mark_rate_tracked(client);
    if (client.metrics && client.counted_active) {
        client.metrics->set_rate_share(control::Direction::client_to_server, heavy_rate[0]);
        client.metrics->set_rate_share(control::Direction::server_to_client, heavy_rate[1]);
    }
}

bool Runtime::Impl::rate_limited(const Client& client) const noexcept {
    if (client.rate && (client.rate->policy_up != 0 || client.rate->policy_down != 0)) return true;
    for (std::size_t index = 0; index < 2; ++index) {
        if (!client.media[index]) continue;
        const auto& rule = shared_->media[index];
        const bool user_limited = (client.rate && client.rate->media_policy_set[index])
                                      ? client.rate->media_policy[index] != 0
                                      : rule.user_rate.load(std::memory_order_relaxed) != 0;
        if (user_limited || rule.total_rate.load(std::memory_order_relaxed) != 0) return true;
    }
    return false;
}

void Runtime::Impl::set_counted_active(Client& client, bool active) noexcept {
    if (client.counted_active == active || !client.metrics) return;
    client.counted_active = active;
    const std::int64_t delta = active ? 1 : -1;
    // An idle or closed connection takes its demand out of the split.
    if (!active) {
        for (std::size_t index = 0; index < 2; ++index) set_rate_demand(client, index, false, 0);
    }
    client.metrics->add_active_connections(delta);
    for (std::size_t index = 0; index < 2; ++index) {
        if (!client.media[index]) continue;
        auto& rule = shared_->media[index];
        const int users = client.metrics->add_active_media(kMediaDirections[index], delta);
        if (users != 0) rule.active_users.fetch_add(users, std::memory_order_relaxed);
        rule.generation.fetch_add(1, std::memory_order_relaxed);
    }
    // A newly active connection takes its share right away; the others of
    // the user adjust on the next 1 Hz pass.
    if (active) {
        mark_rate_tracked(client);
        recompute_rate_share(client);
    }
}

bool Runtime::Impl::rate_share_stale(const Client& client) const noexcept {
    if (!client.rate) return true;
    const auto& rs = *client.rate;
    if (client.metrics && client.metrics->active_generation() != rs.share_generation) {
        return true;
    }
    for (std::size_t index = 0; index < 2; ++index) {
        if (client.media[index] &&
            shared_->media[index].generation.load(std::memory_order_relaxed) !=
                rs.share_media_generation[index]) {
            return true;
        }
    }
    return false;
}

bool Runtime::Impl::profiled_me_flush_allowed(Client& client, std::size_t bytes) noexcept {
    if (!client.rate) return false;
    const auto& rs = *client.rate;
    if (client.me_output_shaping_rev() == 0 ||
        (rs.policy_up == 0 && rs.policy_down == 0) ||
        !client.metrics || !client.metrics_counted || !client.counted_active ||
        client.me_flush_policy_canary || client.policy_tracked ||
        !users_snapshot_ || client.user_name.empty() ||
        rs.media_policy[0] != 0 || rs.media_policy[1] != 0 ||
        rs.burst_up != 0 || rs.burst_down != 0 ||
        shared_->media_shaping_active.load(std::memory_order_relaxed) ||
        rate_share_stale(client)) {
        return false;
    }
    // The optimization covers ordinary profile rates only. A media class
    // can publish new rates and a new DC mask independently of user reloads.
    const std::shared_lock shaping{shared_->media_shaping_mutex, std::try_to_lock};
    if (!shaping || shared_->media_shaping_active.load(std::memory_order_relaxed) ||
        client.me_output_shaping_rev() !=
            shared_->media_shaping_revision.load(std::memory_order_relaxed)) {
        return false;
    }

    const std::int64_t now_ns = steady_ns(Clock::now());
    const std::array<std::uint64_t, 2> configured{rs.policy_up, rs.policy_down};
    const std::array<std::uint64_t, 2> rate{rs.rate_up, rs.rate_down};
    const std::array<std::int64_t, 2> tat{rs.rate_tat_up, rs.rate_tat_down};
    for (std::size_t i = 0; i < rate.size(); ++i) {
        if (configured[i] == 0 && rate[i] == 0) continue;
        if (rate[i] < bytes || rate[i] > configured[i]) return false;

        // Test the existing GCRA limits with a smaller tolerance, so both the
        // connection and everyone sharing its budget have a full write's
        // worth of headroom. The answer has already been accounted for.
        const auto own_tolerance = std::max(rate[i], kRateMinBurstBytes) - bytes;
        if (tat[i] - rate_ns_for(own_tolerance, rate[i]) > now_ns) return false;
        std::array<SharedLimit, 3> limits;
        if (shared_limits(client, i, limits) != 1 || limits[0].tolerance < bytes ||
            limits[0].bucket->resume_at(limits[0].rate, limits[0].tolerance - bytes, now_ns) != 0) {
            return false;
        }
    }
    // A published PATCH can precede this worker's normal poll. Keep the
    // ordinary write size until the recorded policy has been applied.
    return !rate_share_stale(client) && users_.snapshot().get() == users_snapshot_.get();
}

std::size_t Runtime::Impl::shared_limits(Client& client, std::size_t direction,
                                         std::array<SharedLimit, 3>& out) noexcept {
    std::size_t count = 0;
    const std::uint64_t policy =
        client.rate ? (direction == 0 ? client.rate->policy_up : client.rate->policy_down) : 0;
    if (client.metrics && policy != 0) {
        out[count++] = {&client.metrics->rate_bucket(kAllClasses[direction]), policy,
                        std::max(policy, kRateMinBurstBytes)};
    }
    if (!client.media[direction]) return count;
    auto& rule = shared_->media[direction];
    const std::uint64_t burst = rule.burst.load(std::memory_order_relaxed);
    const std::uint64_t user_cap = (client.rate && client.rate->media_policy_set[direction])
                                       ? client.rate->media_policy[direction]
                                       : rule.user_rate.load(std::memory_order_relaxed);
    if (client.metrics && user_cap != 0) {
        out[count++] = {&client.metrics->rate_bucket(kMediaClasses[direction]), user_cap,
                        std::max({user_cap, burst, kRateMinBurstBytes})};
    }
    const std::uint64_t total = rule.total_rate.load(std::memory_order_relaxed);
    if (total != 0) {
        out[count++] = {&rule.total_bucket, total, std::max({total, burst, kRateMinBurstBytes})};
    }
    return count;
}

std::int64_t Runtime::Impl::shared_resume(Client& client, std::size_t direction,
                                          std::int64_t now_ns) noexcept {
    std::array<SharedLimit, 3> limits;
    const std::size_t count = shared_limits(client, direction, limits);
    std::int64_t resume = 0;
    for (std::size_t i = 0; i < count; ++i) {
        resume = std::max(resume,
                          limits[i].bucket->resume_at(limits[i].rate, limits[i].tolerance, now_ns));
    }
    return resume;
}

void Runtime::Impl::pause_rate(Client& client, bool up, std::int64_t resume_ns,
                               bool own) noexcept {
    bool& flag = up ? client.rate_pause_c2s : client.rate_pause_s2c;
    const std::size_t index = up ? 0 : 1;
    Client::RateState* rs = client.rate.get();
    if (!rs) {
        try {
            rs = &client.ensure_rate();
        } catch (...) {
            rs = nullptr;
        }
    }
    if (own && rs) {
        rs->rate_pause_own[index] = true;
        rs->rate_window_paused[index] = true;
    }
    if (flag) return;
    if (!client.rate_pause_c2s && !client.rate_pause_s2c && rs) rs->rate_wait_seq = ++rate_wait_seq_;
    flag = true;
    if (up && client.media[0]) stats_.media_upload_throttled();
    if (!up && client.media[1]) stats_.media_throttled();
    const Time at = std::min(Time(std::chrono::nanoseconds(resume_ns)),
                             Clock::now() + kRateRecheck);
    if (!rate_clients_.expired(client.token, at)) rate_clients_.set(client.token, at);
    update_client_interest(client);
    if (client.route == Client::Route::direct) update_direct_interest(client);
}

bool Runtime::Impl::rate_gate(Client& client, control::Direction direction, Time now) noexcept {
    const bool up = direction == control::Direction::client_to_server;
    bool& flag = up ? client.rate_pause_c2s : client.rate_pause_s2c;
    if (flag) return true;
    if (rate_share_stale(client)) recompute_rate_share(client);
    if (!client.rate) return false;
    const auto& rs = *client.rate;
    const std::uint64_t rate = up ? rs.rate_up : rs.rate_down;
    if (rate == 0) return false;
    const std::int64_t now_ns = steady_ns(now);
    const std::int64_t tat = up ? rs.rate_tat_up : rs.rate_tat_down;
    const std::int64_t own = tat - burst_ns(rate, up ? rs.burst_up : rs.burst_down);
    const std::int64_t resume = std::max(own, shared_resume(client, up ? 0 : 1, now_ns));
    if (resume <= now_ns) return false;
    pause_rate(client, up, resume, own > now_ns);
    return true;
}

bool Runtime::Impl::precharge_media_request(Client& client, Time now) noexcept {
    if (!client.media[1] || !client.rate || client.rate->rate_down == 0) return false;
    auto& rs = *client.rate;
    std::array<SharedLimit, 3> limits;
    const std::size_t count = shared_limits(client, 1, limits);
    if (count == 0) return false;
    const std::int64_t now_ns = steady_ns(now);
    std::int64_t resume = 0;
    if (rs.precharge_down < kMediaRequestEstimate) {
        mark_rate_tracked(client);
        const std::uint64_t advance = kMediaRequestEstimate - rs.precharge_down;
        rs.precharge_down += advance;
        for (std::size_t i = 0; i < count; ++i) {
            resume = std::max(resume, limits[i].bucket->charge(advance, limits[i].rate,
                                                               limits[i].tolerance, now_ns));
        }
    } else {
        for (std::size_t i = 0; i < count; ++i) {
            resume = std::max(resume, limits[i].bucket->resume_at(limits[i].rate,
                                                                  limits[i].tolerance, now_ns));
        }
    }
    if (resume <= now_ns) return false;
    pause_rate(client, false, resume, false);
    return true;
}

void Runtime::Impl::refund_precharge(Client& client) noexcept {
    if (!client.rate || client.rate->precharge_down == 0) return;
    auto& rs = *client.rate;
    std::array<SharedLimit, 3> limits;
    const std::size_t count = shared_limits(client, 1, limits);
    for (std::size_t i = 0; i < count; ++i) {
        limits[i].bucket->refund(rs.precharge_down, limits[i].rate);
    }
    rs.precharge_down = 0;
    if (count != 0 && !rate_clients_.empty()) rate_refund_pending_ = true;
}

void Runtime::Impl::charge_rate(Client& client, control::Direction direction,
                                std::uint64_t bytes, Time now) {
    if (rate_share_stale(client)) recompute_rate_share(client);
    if (!client.rate) return;
    auto& rs = *client.rate;
    const bool up = direction == control::Direction::client_to_server;
    const std::size_t index = up ? 0 : 1;
    const std::uint64_t rate = up ? rs.rate_up : rs.rate_down;
    if (rate == 0) return;
    rs.rate_window[index] += bytes;
    const std::int64_t now_ns = steady_ns(now);
    std::int64_t& tat = up ? rs.rate_tat_up : rs.rate_tat_down;
    tat = std::max(tat, now_ns) + rate_ns_for(bytes, rate);
    const std::int64_t own = tat - burst_ns(rate, up ? rs.burst_up : rs.burst_down);
    std::int64_t resume = own;
    std::uint64_t shared_bytes = bytes;
    if (!up && rs.precharge_down != 0) {
        const std::uint64_t covered = std::min(shared_bytes, rs.precharge_down);
        rs.precharge_down -= covered;
        shared_bytes -= covered;
    }
    std::array<SharedLimit, 3> limits;
    const std::size_t count = shared_limits(client, index, limits);
    for (std::size_t i = 0; i < count; ++i) {
        resume = std::max(resume, limits[i].bucket->charge(shared_bytes, limits[i].rate,
                                                           limits[i].tolerance, now_ns));
    }
    if (resume <= now_ns) return;
    pause_rate(client, up, resume, own > now_ns);
}

void Runtime::Impl::set_rate_demand(Client& client, std::size_t direction, bool heavy,
                                    std::int64_t light) noexcept {
    if (!client.metrics || !client.rate) return;
    auto& rs = *client.rate;
    const std::int64_t heavy_delta =
        static_cast<std::int64_t>(heavy) - static_cast<std::int64_t>(rs.demand_heavy[direction]);
    const std::int64_t light_delta = light - rs.demand_light[direction];
    if (heavy_delta == 0 && light_delta == 0) return;
    rs.demand_heavy[direction] = heavy;
    rs.demand_light[direction] = light;
    client.metrics->add_heavy_connections(kAllClasses[direction], heavy_delta);
    client.metrics->add_light_bytes(kAllClasses[direction], light_delta);
    if (!client.media[direction]) return;
    auto& rule = shared_->media[direction];
    const int users = client.metrics->add_heavy_connections(kMediaClasses[direction], heavy_delta);
    client.metrics->add_light_bytes(kMediaClasses[direction], light_delta);
    if (users != 0) rule.heavy_users.fetch_add(users, std::memory_order_relaxed);
    if (light_delta != 0) rule.light_bytes.fetch_add(light_delta, std::memory_order_relaxed);
    if (heavy_delta != 0) rule.generation.fetch_add(1, std::memory_order_relaxed);
}

void Runtime::Impl::update_rate_demand(Client& client) noexcept {
    if (!client.rate) return;
    auto& rs = *client.rate;
    const std::array<std::uint64_t, 2> rate{rs.rate_up, rs.rate_down};
    const std::array<bool, 2>& paused = rs.rate_pause_own;
    for (std::size_t index = 0; index < 2; ++index) {
        bool heavy = false;
        std::int64_t light = 0;
        if (client.counted_active && rate[index] != 0) {
            const std::uint64_t moved = rs.rate_window[index];
            heavy = rs.rate_window_paused[index] || paused[index] ||
                    moved / 9U >= rate[index] / 10U;
            if (!heavy) light = static_cast<std::int64_t>(moved);
        }
        set_rate_demand(client, index, heavy, light);
        if (index == 1 && rs.rate_window[1] == 0) refund_precharge(client);
        rs.rate_window[index] = 0;
        rs.rate_window_paused[index] = false;
    }
}

void Runtime::Impl::publish_shaping_state() noexcept {
    for (std::size_t index = 0; index < shared_->media.size(); ++index) {
        const auto& rule = shared_->media[index];
        control::ShapingClassSnapshot entry;
        entry.user_rate_bytes_per_sec = rule.user_rate.load(std::memory_order_relaxed);
        entry.total_rate_bytes_per_sec = rule.total_rate.load(std::memory_order_relaxed);
        entry.burst_bytes = rule.burst.load(std::memory_order_relaxed);
        entry.active_users = std::max<std::int64_t>(rule.active_users.load(std::memory_order_relaxed), 0);
        entry.heavy_users = std::max<std::int64_t>(rule.heavy_users.load(std::memory_order_relaxed), 0);
        entry.light_bytes_per_sec = nonnegative(rule.light_bytes.load(std::memory_order_relaxed));
        stats_.set_shaping_class(index, entry);
    }
}

void Runtime::Impl::process_rate_resumes(Time now) {
    // A refund can bring shared deadlines forward. Give it one early batch;
    // the rest still have the ordinary kRateRecheck bound. Extract before
    // pumping: a held request can immediately create a fresh pause.
    constexpr std::size_t kResumeBatch = 256;
    const auto cutoff = std::exchange(rate_refund_pending_, false) ? Time::max() : now;
    rate_clients_.due(cutoff, rate_due_tokens_, kResumeBatch);
    if (rate_due_tokens_.empty()) return;
    const auto& due = rate_due_tokens_;
    loop_stats_.rate_resume_scanned += due.size();
    // Offer the budgets in the order the connections began waiting, not in
    // timer order. A shared budget admits the first connection that looks and
    // pauses the rest again; in timer order that first one was often a
    // connection that had just started, and connections already halfway
    // through a download kept losing to new ones until their reads timed out.
    // A connection that resumes and pauses again moves to the back.
    struct Waiter {
        std::uint64_t sequence;
        std::uint64_t token;
    };
    std::array<Waiter, kResumeBatch> order;
    auto end = order.begin();
    for (const std::uint64_t token : due) {
        const auto found = clients_.find(token);
        if (found != clients_.end()) {
            const auto seq = found->second->rate ? found->second->rate->rate_wait_seq : 0;
            *end++ = Waiter{seq, token};
        }
    }
    std::sort(order.begin(), end, [](const Waiter& a, const Waiter& b) {
        return a.sequence < b.sequence;
    });
    const std::int64_t now_ns = steady_ns(now);
    for (auto it = order.begin(); it != end; ++it) {
        const auto token = it->token;
        const auto found = clients_.find(token);
        if (found == clients_.end()) continue;
        Client& client = *found->second;
        bool changed = false;
        bool s2c_resumed = false;
        Time next = Time::max();
        const auto check = [&](bool& flag, std::int64_t tat, std::uint64_t rate,
                               std::uint64_t burst, bool s2c) {
            if (!flag) return;
            std::int64_t resume = rate == 0 ? 0 : tat - burst_ns(rate, burst);
            resume = std::max(resume, shared_resume(client, s2c ? 1 : 0, now_ns));
            if (resume <= now_ns) {
                flag = false;
                if (client.rate) client.rate->rate_pause_own[s2c ? 1 : 0] = false;
                changed = true;
                if (s2c) s2c_resumed = true;
            } else {
                next = std::min({next, Time(std::chrono::nanoseconds(resume)), now + kRateRecheck});
            }
        };
        if (client.rate) {
            auto& rs = *client.rate;
            check(client.rate_pause_c2s, rs.rate_tat_up, rs.rate_up, rs.burst_up, false);
            check(client.rate_pause_s2c, rs.rate_tat_down, rs.rate_down, rs.burst_down, true);
        } else {
            check(client.rate_pause_c2s, 0, 0, 0, false);
            check(client.rate_pause_s2c, 0, 0, 0, true);
        }
        if (next != Time::max()) rate_clients_.set(token, next);
        if (changed) {
            update_client_interest(client);
            if (client.route == Client::Route::direct) {
                update_direct_interest(client);
            } else if (s2c_resumed) {
                // Requests read before the pause were held; forward them now.
                pump_c2s(client, now);
                if (clients_.find(token) == clients_.end()) continue;
                enqueue_ready(client);
            }
        }
    }
}

void Runtime::Impl::sweep_user_policy(Time now) {
    if (live_policies_.empty()) return;
    const std::int64_t now_unix = std::chrono::duration_cast<std::chrono::seconds>(
                                      std::chrono::system_clock::now().time_since_epoch())
                                      .count();
    // This reactor has flushed all payload batches. Other reactors can lag
    // by one flush (1 s or 64 KiB per connection).
    bool any_due = false;
    for (auto& [metrics, policy] : live_policies_) {
        policy.due = (policy.expires_at && *policy.expires_at <= now_unix) ||
                     (policy.quota && metrics->quota_used_bytes() >= *policy.quota);
        any_due |= policy.due;
    }
    if (!any_due) return;
    // Only a revocation needs the client walk. Closing mutates both maps.
    auto& doomed = policy_doomed_;
    doomed.clear();
    for (const auto& [token, client] : clients_) {
        if (!client->policy_tracked) continue;
        const auto found = live_policies_.find(client->metrics);
        if (found != live_policies_.end() && found->second.due) doomed.push_back(token);
    }
    for (const std::uint64_t token : doomed) close_client(token);
    doomed.clear();
    (void)now;
}

} // namespace mtdd
