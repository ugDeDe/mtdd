// Thread-safe runtime statistics with bounded label sets and Prometheus text
// rendering. No per-packet locks: connection-lifetime handles use atomics.
#include <mtdd/control.hpp>
#include "me_labels.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <limits>
#include <map>
#include <mutex>
#include <numeric>
#include <shared_mutex>
#include <sstream>
#include <string>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace mtdd::control {
namespace {

constexpr size_t kRejectReasonCount = 13;
constexpr size_t kHandshakeResultCount = 4;
constexpr size_t kBufferStateCount = 3;
constexpr size_t kApiRouteCount = 28;
constexpr size_t kApiMethodCount = 5;
constexpr size_t kApiStatusCount = 14;
constexpr size_t kMeSlotCount = 13;  // -203, -5..-1, 1..5, 203, other

constexpr std::array<const char*, kRejectReasonCount> kRejectLabels = {
    "overload", "rate_limited", "auth_failed",
    "handshake_timeout", "invalid_request", "other",
    "user_connection_limit", "user_expired", "user_quota_exceeded",
    "user_ip_limit", "buffer_budget", "handshake_budget_stall",
    "me_unavailable"};

constexpr std::array<const char*, kBudgetRefusalKinds> kBudgetRefusalLabels = {
    "client_read", "accept", "me_dial", "web_session"};

constexpr std::array<const char*, kHandshakeResultCount> kHandshakeLabels = {
    "success", "failure", "timeout", "replay"};
constexpr std::array<const char*, kWebTlsResults> kWebTlsLabels = {"done", "tls_failed", "ktls_failed"};

// Index = side * kClockSkewBuckets + bucket.
constexpr std::array<const char*, 2> kClockSkewSideLabels = {"behind", "ahead"};
constexpr std::array<const char*, kClockSkewBuckets> kClockSkewBucketLabels = {
    "le_300s", "le_600s", "le_1200s", "gt_1200s"};
constexpr std::array<uint64_t, kClockSkewBuckets - 1> kClockSkewBucketLimits = {300, 600, 1200};

constexpr std::array<const char*, kAutoDelayBuckets> kAutoDelayBucketLabels = {
    "le_1ms", "le_5ms", "le_10ms", "le_25ms", "le_50ms", "le_100ms"};
constexpr std::array<int64_t, kAutoDelayBuckets - 1> kAutoDelayBucketLimitsUs = {
    1000, 5000, 10000, 25000, 50000};

constexpr std::array<const char*, kBufferStateCount> kBufferLabels = {
    "queued", "pending_write", "relay"};

constexpr std::array<const char*, kApiRouteCount> kApiRouteLabels = {
    "/v1/health", "/v1/ready", "/v1/status", "/v1/users",
    "/v1/users/{name}", "/v1/users/{name}/rotate-secret", "/metrics", "unknown",
    "/v1/users/{name}/links", "/v1/system/info", "/v1/config",
    "/v1/stats/summary", "/v1/stats/me", "/v1/stats/users", "/v1/events",
    "/v1/users/{name}/enable", "/v1/users/{name}/disable",
    "/v1/users/{name}/reset-quota", "/v1/users/{name}/devices", "/v1/suspects",
    "/v1/ad-tag", "/v1/ja4", "/v1/shaping", "/v1/pool", "/v1/pool/hll", "/v1/web",
    "/v1/ready/dns", "/v1/stats/revoked"};

constexpr std::array<const char*, kApiMethodCount> kApiMethodLabels = {
    "GET", "POST", "PATCH", "DELETE", "OTHER"};

// Bounded status labels. Unknown statuses are aggregated under 500.
constexpr std::array<int, kApiStatusCount> kApiStatusCodes = {
    200, 201, 202, 400, 401, 403, 404, 405, 409, 412, 413, 429, 500, 503};
constexpr std::array<const char*, kApiStatusCount> kApiStatusLabels = {
    "200", "201", "202", "400", "401", "403", "404",
    "405", "409", "412", "413", "429", "500", "503"};

constexpr std::array<const char*, kMeSlotCount> kMeLabels = {
    "-203", "-5", "-4", "-3", "-2", "-1", "1",
    "2",    "3",  "4",  "5",  "203", "other"};
constexpr auto kLimitRejectedEvent = MeOutputEvent::limit_rejected;
constexpr auto kUnspecifiedLimitReason = static_cast<std::size_t>(MeOutputLimitReason::unspecified);
static_assert(kMeOutputLimitLabels.size() == kMeOutputLimitReasons);
static_assert(kUnspecifiedLimitReason + 1 == kMeOutputLimitReasons);
constexpr std::array<const char*, kUserMeOutputEvents> kUserMeOutputLabels = {
    "limit_rejected", "rate_paused_rejected", "large_write"};

bool me_output_present(const MeDcSnapshot& me) {
  return me.connections != 0 || me.proxy_ans_received_total != 0 ||
         std::ranges::any_of(me.output_events, [](uint64_t total) { return total != 0; });
}

size_t reject_index(RejectReason reason) {
  switch (reason) {
    case RejectReason::overload: return 0;
    case RejectReason::rate_limited: return 1;
    case RejectReason::auth_failed: return 2;
    case RejectReason::handshake_timeout: return 3;
    case RejectReason::invalid_request: return 4;
    case RejectReason::other: return 5;
    case RejectReason::user_connection_limit: return 6;
    case RejectReason::user_expired: return 7;
    case RejectReason::user_quota_exceeded: return 8;
    case RejectReason::user_ip_limit: return 9;
    case RejectReason::buffer_budget: return 10;
    case RejectReason::handshake_budget_stall: return 11;
    case RejectReason::me_unavailable: return 12;
  }
  return 5;
}

size_t handshake_index(HandshakeResult result) {
  switch (result) {
    case HandshakeResult::success: return 0;
    case HandshakeResult::failure: return 1;
    case HandshakeResult::timeout: return 2;
    case HandshakeResult::replay: return 3;
  }
  return 1;
}

size_t buffer_index(BufferState state) {
  switch (state) {
    case BufferState::queued: return 0;
    case BufferState::pending_write: return 1;
    case BufferState::relay: return 2;
  }
  return 0;
}

size_t route_index(ApiRoute route) {
  switch (route) {
    case ApiRoute::health: return 0;
    case ApiRoute::ready: return 1;
    case ApiRoute::status: return 2;
    case ApiRoute::users: return 3;
    case ApiRoute::user: return 4;
    case ApiRoute::rotate_secret: return 5;
    case ApiRoute::metrics: return 6;
    case ApiRoute::unknown: return 7;
    case ApiRoute::user_links: return 8;
    case ApiRoute::system_info: return 9;
    case ApiRoute::config: return 10;
    case ApiRoute::stats_summary: return 11;
    case ApiRoute::stats_me: return 12;
    case ApiRoute::stats_users: return 13;
    case ApiRoute::events: return 14;
    case ApiRoute::user_enable: return 15;
    case ApiRoute::user_disable: return 16;
    case ApiRoute::user_reset_quota: return 17;
    case ApiRoute::user_devices: return 18;
    case ApiRoute::suspects: return 19;
    case ApiRoute::ad_tag: return 20;
    case ApiRoute::ja4: return 21;
    case ApiRoute::shaping: return 22;
    case ApiRoute::pool: return 23;
    case ApiRoute::pool_hll: return 24;
    case ApiRoute::web: return 25;
    case ApiRoute::dns_ready: return 26;
    case ApiRoute::stats_revoked: return 27;
  }
  return 7;
}

size_t method_index(ApiMethod method) {
  switch (method) {
    case ApiMethod::get: return 0;
    case ApiMethod::post: return 1;
    case ApiMethod::patch: return 2;
    case ApiMethod::delete_: return 3;
    case ApiMethod::other: return 4;
  }
  return 4;
}

size_t status_index(int status) {
  for (size_t i = 0; i < kApiStatusCodes.size(); ++i) {
    if (kApiStatusCodes[i] == status) return i;
  }
  for (size_t i = 0; i < kApiStatusCodes.size(); ++i) {
    if (kApiStatusCodes[i] == 500) return i;
  }
  return 0;
}

size_t api_cell(ApiRoute route, ApiMethod method, int status) {
  return (route_index(route) * kApiMethodCount + method_index(method)) *
             kApiStatusCount +
         status_index(status);
}

// Bounded signed DC set: -203, -5..-1, 1..5, 203; anything else is "other".
size_t me_slot(int dc) {
  if (dc == -203) return 0;
  if (dc >= -5 && dc <= -1) return static_cast<size_t>(dc + 6);
  if (dc >= 1 && dc <= 5) return static_cast<size_t>(dc + 5);
  if (dc == 203) return 11;
  return kMeSlotCount - 1;
}

void append_metric(std::ostringstream& out, std::string_view name,
                   std::string_view labels, uint64_t value) {
  out << name;
  if (!labels.empty()) out << '{' << labels << '}';
  out << ' ' << value << '\n';
}

uint64_t monotonic_ns() noexcept {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(
          std::chrono::steady_clock::now().time_since_epoch())
          .count());
}

std::string worker_label(std::size_t worker) {
  return "worker=\"" + std::to_string(worker) + "\"";
}

}  // namespace

const char* to_string(RejectReason reason) noexcept {
  return kRejectLabels[reject_index(reason)];
}
const char* to_string(HandshakeResult result) noexcept {
  return kHandshakeLabels[handshake_index(result)];
}
const char* to_string(BudgetRefusal kind) noexcept {
  const auto index = static_cast<std::size_t>(kind);
  return index < kBudgetRefusalKinds ? kBudgetRefusalLabels[index] : "other";
}
const char* to_string(Direction direction) noexcept {
  return direction == Direction::client_to_server ? "c2s" : "s2c";
}
const char* to_string(BufferState state) noexcept {
  return kBufferLabels[buffer_index(state)];
}
const char* to_string(ApiRoute route) noexcept {
  return kApiRouteLabels[route_index(route)];
}
const char* to_string(ApiMethod method) noexcept {
  return kApiMethodLabels[method_index(method)];
}
const char* to_string(MeResult result) noexcept {
  switch (result) {
    case MeResult::success: return "success";
    case MeResult::failure: return "failure";
    case MeResult::timeout: return "timeout";
  }
  return "failure";
}

void UserMetrics::connection_opened() noexcept {
  active_.fetch_add(1, std::memory_order_relaxed);
}
bool UserMetrics::try_connection_open(uint64_t limit) noexcept {
  uint64_t current = active_.load(std::memory_order_relaxed);
  while (current < limit) {
    if (active_.compare_exchange_weak(current, current + 1,
                                      std::memory_order_relaxed,
                                      std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}
void UserMetrics::connection_closed() noexcept {
  uint64_t current = active_.load(std::memory_order_relaxed);
  while (current > 0 &&
         !active_.compare_exchange_weak(current, current - 1,
                                        std::memory_order_relaxed)) {
  }
}
void UserMetrics::add_payload(Direction direction, uint64_t bytes) noexcept {
  if (direction == Direction::client_to_server) {
    payload_c2s_.fetch_add(bytes, std::memory_order_relaxed);
  } else {
    payload_s2c_.fetch_add(bytes, std::memory_order_relaxed);
  }
}
namespace {
uint64_t saturating_add_u64(uint64_t a, uint64_t b) noexcept {
  return std::numeric_limits<uint64_t>::max() - a < b
             ? std::numeric_limits<uint64_t>::max()
             : a + b;
}

void add_clamped_u64(std::atomic<uint64_t>& target, int64_t delta) noexcept {
  if (delta == 0) return;
  if (delta > 0) {
    target.fetch_add(static_cast<uint64_t>(delta), std::memory_order_relaxed);
    return;
  }
  const uint64_t sub = 0ULL - static_cast<uint64_t>(delta);
  uint64_t current = target.load(std::memory_order_relaxed);
  while (current > 0) {
    const uint64_t next = current > sub ? (current - sub) : 0;
    if (target.compare_exchange_weak(current, next, std::memory_order_relaxed,
                                     std::memory_order_relaxed)) {
      break;
    }
  }
}

uint64_t compute_quota_used(uint64_t c2s, uint64_t s2c, uint64_t sub,
                            uint64_t add) noexcept {
  const uint64_t total = saturating_add_u64(c2s, s2c);
  if (total >= sub) {
    return saturating_add_u64(total - sub, add);
  }
  const uint64_t deficit = sub - total;
  return add > deficit ? add - deficit : 0;
}

struct StatsStringHash {
  using is_transparent = void;
  size_t operator()(std::string_view sv) const noexcept {
    return std::hash<std::string_view>{}(sv);
  }
};

struct StatsStringEqual {
  using is_transparent = void;
  bool operator()(std::string_view a, std::string_view b) const noexcept {
    return a == b;
  }
};

UserMetricsSnapshot capture_user_metrics(const UserMetrics& metrics) noexcept {
  UserMetricsSnapshot entry;
  entry.active_connections = metrics.active_connections();
  entry.unique_ips_active = metrics.active_unique_ips();
  entry.unique_ips_qualified = metrics.qualified_unique_ips();
  entry.devices = metrics.devices();
  entry.devices_connected = metrics.devices_connected();
  entry.payload_c2s_bytes = metrics.payload_c2s_bytes();
  entry.payload_s2c_bytes = metrics.payload_s2c_bytes();
  const auto [quota_used, quota_reset] = metrics.quota_state();
  entry.quota_used_bytes = quota_used;
  entry.quota_reset_at = quota_reset;
  entry.rate_active_connections =
      std::max<int64_t>(metrics.active_rate_connections(), 0);
  using RateClass = UserMetrics::RateClass;
  entry.rate_heavy_connections = {
      std::max<int64_t>(metrics.heavy_connections(RateClass::up), 0),
      std::max<int64_t>(metrics.heavy_connections(RateClass::down), 0)};
  entry.rate_share_bytes_per_sec = {
      metrics.rate_share(Direction::client_to_server),
      metrics.rate_share(Direction::server_to_client)};
  entry.me_output_events = metrics.me_output_events();
  return entry;
}
}  // namespace

std::pair<uint64_t, int64_t> UserMetrics::quota_state() const noexcept {
  while (true) {
    const uint64_t seq1 = quota_seq_.load(std::memory_order_acquire);
    if ((seq1 & 1u) != 0) continue;
    const uint64_t sub = quota_sub_.load(std::memory_order_relaxed);
    const uint64_t add = quota_add_.load(std::memory_order_relaxed);
    const int64_t reset_at = quota_reset_at_.load(std::memory_order_relaxed);
    const uint64_t c2s = payload_c2s_.load(std::memory_order_relaxed);
    const uint64_t s2c = payload_s2c_.load(std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t seq2 = quota_seq_.load(std::memory_order_relaxed);
    if (seq1 == seq2) {
      return {compute_quota_used(c2s, s2c, sub, add), reset_at};
    }
  }
}

uint64_t UserMetrics::quota_used_bytes() const noexcept {
  return quota_state().first;
}

void UserMetrics::set_quota_used_bytes(uint64_t value) noexcept {
  uint64_t seq = quota_seq_.load(std::memory_order_relaxed);
  while ((seq & 1u) != 0 ||
         !quota_seq_.compare_exchange_weak(seq, seq + 1,
                                           std::memory_order_acquire,
                                           std::memory_order_relaxed)) {
  }
  const uint64_t total = saturating_add_u64(
      payload_c2s_.load(std::memory_order_relaxed),
      payload_s2c_.load(std::memory_order_relaxed));
  if (total >= value) {
    quota_sub_.store(total - value, std::memory_order_relaxed);
    quota_add_.store(0, std::memory_order_relaxed);
  } else {
    quota_sub_.store(0, std::memory_order_relaxed);
    quota_add_.store(value - total, std::memory_order_relaxed);
  }
  std::atomic_thread_fence(std::memory_order_release);
  quota_seq_.store(seq + 2, std::memory_order_release);
}

void UserMetrics::restore_quota(uint64_t used_bytes, int64_t reset_at) noexcept {
  uint64_t seq = quota_seq_.load(std::memory_order_relaxed);
  while ((seq & 1u) != 0 ||
         !quota_seq_.compare_exchange_weak(seq, seq + 1,
                                           std::memory_order_acquire,
                                           std::memory_order_relaxed)) {
  }
  const uint64_t total = saturating_add_u64(
      payload_c2s_.load(std::memory_order_relaxed),
      payload_s2c_.load(std::memory_order_relaxed));
  if (total >= used_bytes) {
    quota_sub_.store(total - used_bytes, std::memory_order_relaxed);
    quota_add_.store(0, std::memory_order_relaxed);
  } else {
    quota_sub_.store(0, std::memory_order_relaxed);
    quota_add_.store(used_bytes - total, std::memory_order_relaxed);
  }
  quota_reset_at_.store(reset_at, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);
  quota_seq_.store(seq + 2, std::memory_order_release);
}

void UserMetrics::reset_quota() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  const int64_t reset_at = static_cast<int64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(now).count());
  restore_quota(0, reset_at);
}

int64_t UserMetrics::quota_reset_at() const noexcept {
  return quota_state().second;
}

namespace {
std::size_t media_index(Direction direction) noexcept {
  return direction == Direction::client_to_server ? 0 : 1;
}
}  // namespace

void UserMetrics::add_active_connections(int64_t delta) noexcept {
  if (delta == 0) return;
  active_rate_conns_.fetch_add(delta, std::memory_order_relaxed);
  active_generation_.fetch_add(1, std::memory_order_relaxed);
}
int UserMetrics::add_active_media(Direction direction, int64_t delta) noexcept {
  if (delta == 0) return 0;
  const int64_t before =
      active_media_conns_[media_index(direction)].fetch_add(delta, std::memory_order_relaxed);
  active_generation_.fetch_add(1, std::memory_order_relaxed);
  const int64_t after = before + delta;
  if (before <= 0 && after > 0) return 1;
  if (before > 0 && after <= 0) return -1;
  return 0;
}
uint64_t UserMetrics::active_generation() const noexcept {
  return active_generation_.load(std::memory_order_relaxed);
}
int64_t UserMetrics::active_rate_connections() const noexcept {
  return active_rate_conns_.load(std::memory_order_relaxed);
}
int64_t UserMetrics::active_media_connections(Direction direction) const noexcept {
  return active_media_conns_[media_index(direction)].load(std::memory_order_relaxed);
}
int UserMetrics::add_heavy_connections(RateClass rate_class, int64_t delta) noexcept {
  if (delta == 0) return 0;
  const int64_t before = heavy_conns_[static_cast<size_t>(rate_class)].fetch_add(
      delta, std::memory_order_relaxed);
  active_generation_.fetch_add(1, std::memory_order_relaxed);
  const int64_t after = before + delta;
  if (before <= 0 && after > 0) return 1;
  if (before > 0 && after <= 0) return -1;
  return 0;
}
void UserMetrics::add_light_bytes(RateClass rate_class, int64_t delta) noexcept {
  if (delta != 0) {
    light_bytes_[static_cast<size_t>(rate_class)].fetch_add(delta, std::memory_order_relaxed);
  }
}
int64_t UserMetrics::heavy_connections(RateClass rate_class) const noexcept {
  return heavy_conns_[static_cast<size_t>(rate_class)].load(std::memory_order_relaxed);
}
int64_t UserMetrics::light_bytes(RateClass rate_class) const noexcept {
  return light_bytes_[static_cast<size_t>(rate_class)].load(std::memory_order_relaxed);
}
void UserMetrics::set_rate_share(Direction direction, uint64_t bytes_per_sec) noexcept {
  rate_share_[media_index(direction)].store(bytes_per_sec, std::memory_order_relaxed);
}
uint64_t UserMetrics::rate_share(Direction direction) const noexcept {
  return rate_share_[media_index(direction)].load(std::memory_order_relaxed);
}
SharedRateBucket& UserMetrics::rate_bucket(RateClass rate_class) noexcept {
  return rate_buckets_[static_cast<size_t>(rate_class)];
}

namespace {
constexpr int64_t kSharedRateMaxCostNs = 1'000'000'000'000'000;  // ~11.5 days
// A shared budget is never more than this far past its tolerance in debt:
// whatever overshoots (one read or one pre-paid request per connection that
// was admitted at the same instant, by many connections at once) is forgiven
// instead of freezing every connection of the budget for its repayment.
constexpr int64_t kSharedRateMaxDebtNs = 1'000'000'000;

int64_t shared_rate_ns(uint64_t bytes, uint64_t rate) noexcept {
  if (bytes == 0 || rate == 0) return 0;
  const long double ns = static_cast<long double>(bytes) * 1e9L /
                         static_cast<long double>(rate);
  if (ns >= static_cast<long double>(kSharedRateMaxCostNs)) return kSharedRateMaxCostNs;
  const int64_t result = static_cast<int64_t>(ns);
  return result > 0 ? result : 1;
}

int64_t saturating_add_i64(int64_t a, int64_t b) noexcept {
  if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
    return std::numeric_limits<int64_t>::max();
  }
  return a + b;
}
}  // namespace

int64_t SharedRateBucket::charge(uint64_t bytes, uint64_t rate, uint64_t tolerance_bytes,
                                 int64_t now_ns) noexcept {
  if (rate == 0) return 0;
  int64_t seen_now = last_now_ns_.load(std::memory_order_relaxed);
  while (now_ns > seen_now &&
         !last_now_ns_.compare_exchange_weak(seen_now, now_ns,
                                             std::memory_order_relaxed,
                                             std::memory_order_relaxed)) {
  }
  const int64_t cost = shared_rate_ns(bytes, rate);
  const int64_t tolerance = shared_rate_ns(tolerance_bytes, rate);
  const int64_t ceiling =
      saturating_add_i64(saturating_add_i64(now_ns, tolerance), kSharedRateMaxDebtNs);
  int64_t current = tat_.load(std::memory_order_relaxed);
  int64_t next = 0;
  do {
    next = std::min(saturating_add_i64(std::max(current, now_ns), cost),
                    std::max(current, ceiling));
  } while (!tat_.compare_exchange_weak(current, next, std::memory_order_relaxed,
                                       std::memory_order_relaxed));
  const int64_t resume = next - tolerance;
  return resume > now_ns ? resume : 0;
}

int64_t SharedRateBucket::resume_at(uint64_t rate, uint64_t tolerance_bytes,
                                    int64_t now_ns) const noexcept {
  if (rate == 0) return 0;
  const int64_t resume =
      tat_.load(std::memory_order_relaxed) - shared_rate_ns(tolerance_bytes, rate);
  return resume > now_ns ? resume : 0;
}

void SharedRateBucket::refund(uint64_t bytes, uint64_t rate) noexcept {
  refund(bytes, rate, last_now_ns_.load(std::memory_order_relaxed));
}

void SharedRateBucket::refund(uint64_t bytes, uint64_t rate,
                              int64_t now_ns) noexcept {
  if (rate == 0 || bytes == 0) return;
  const int64_t credit = shared_rate_ns(bytes, rate);
  const int64_t floor_ns =
      std::max(last_now_ns_.load(std::memory_order_relaxed), now_ns);
  int64_t current = tat_.load(std::memory_order_relaxed);
  while (current > floor_ns) {
    const int64_t available = current - floor_ns;
    const int64_t next = available > credit ? (current - credit) : floor_ns;
    if (tat_.compare_exchange_weak(current, next, std::memory_order_relaxed,
                                   std::memory_order_relaxed)) {
      break;
    }
  }
}
uint64_t UserMetrics::active_connections() const noexcept {
  return active_.load(std::memory_order_relaxed);
}
void UserMetrics::set_active_unique_ips(uint64_t value) noexcept {
  unique_ips_.store(value, std::memory_order_relaxed);
}
void UserMetrics::add_active_unique_ips(int64_t delta) noexcept {
  add_clamped_u64(unique_ips_, delta);
}
bool UserMetrics::try_reserve_unique_ip(uint32_t limit) noexcept {
  uint64_t current = unique_ips_.load(std::memory_order_relaxed);
  while (current < limit) {
    if (unique_ips_.compare_exchange_weak(current, current + 1,
                                          std::memory_order_relaxed,
                                          std::memory_order_relaxed)) {
      return true;
    }
  }
  return false;
}
uint64_t UserMetrics::active_unique_ips() const noexcept {
  return unique_ips_.load(std::memory_order_relaxed);
}
void UserMetrics::set_qualified_unique_ips(uint64_t value) noexcept {
  qualified_ips_.store(value, std::memory_order_relaxed);
}
void UserMetrics::add_qualified_unique_ips(int64_t delta) noexcept {
  add_clamped_u64(qualified_ips_, delta);
}
uint64_t UserMetrics::qualified_unique_ips() const noexcept {
  return qualified_ips_.load(std::memory_order_relaxed);
}
void UserMetrics::set_devices(uint64_t recent, uint64_t connected) noexcept {
  devices_.store(recent, std::memory_order_relaxed);
  devices_connected_.store(connected, std::memory_order_relaxed);
}
uint64_t UserMetrics::devices() const noexcept {
  return devices_.load(std::memory_order_relaxed);
}
uint64_t UserMetrics::devices_connected() const noexcept {
  return devices_connected_.load(std::memory_order_relaxed);
}
uint64_t UserMetrics::payload_c2s_bytes() const noexcept {
  return payload_c2s_.load(std::memory_order_relaxed);
}
uint64_t UserMetrics::payload_s2c_bytes() const noexcept {
  return payload_s2c_.load(std::memory_order_relaxed);
}

void UserMetrics::add_me_output(UserMeOutputEvent event) noexcept {
  const auto index = static_cast<std::size_t>(event);
  if (index < kUserMeOutputEvents) {
    me_output_events_[index].fetch_add(1, std::memory_order_relaxed);
  }
}

std::array<uint64_t, kUserMeOutputEvents> UserMetrics::me_output_events() const noexcept {
  std::array<uint64_t, kUserMeOutputEvents> out{};
  for (std::size_t event = 0; event < out.size(); ++event) {
    out[event] = me_output_events_[event].load(std::memory_order_relaxed);
  }
  out[static_cast<std::size_t>(UserMeOutputEvent::limit_rejected)] +=
      out[static_cast<std::size_t>(UserMeOutputEvent::rate_paused_rejected)];
  return out;
}

struct Statistics::Impl {
  static constexpr size_t kMaxWorkers = 256;

  struct MeSlot {
    std::atomic<bool> connected{false};
    std::atomic<uint64_t> reconnects{0};
    std::atomic<uint64_t> waiting_clients{0};
    std::array<std::atomic<uint64_t>, kMeEventCount> events{};
    std::atomic<uint64_t> requests_success{0};
    std::atomic<uint64_t> requests_failure{0};
    std::atomic<uint64_t> requests_timeout{0};
    std::atomic<uint64_t> ready_depth{0};
    std::atomic<uint64_t> ready_clients{0};
    std::atomic<uint64_t> frames_bytes{0};
    std::atomic<uint64_t> out_bytes{0};
    std::atomic<uint64_t> ans_received{0};
    std::atomic<uint64_t> ans_delivered{0};
    std::atomic<uint64_t> ans_dropped_unknown{0};
    std::atomic<uint64_t> ans_dropped_other{0};
    std::atomic<uint64_t> ans_dropped_unknown_bytes{0};
    std::atomic<uint64_t> ans_dropped_other_bytes{0};
    std::array<std::atomic<uint64_t>, kMeOutputEvents> output_events{};
    std::array<std::atomic<uint64_t>, kMeOutputExtensionEvents> output_extension_events{};
    std::array<std::atomic<uint64_t>, kMeFirstReplyEvents> first_reply_events{};
    // Packed (seen, age): 0 = unseen, age + 1 = seen (saturating at UINT64_MAX).
    std::atomic<uint64_t> last_ans_encoded{0};
    std::atomic<uint64_t> control_close_conn{0};
    std::atomic<uint64_t> control_close_ext{0};
    std::atomic<uint64_t> control_unknown{0};
    std::atomic<uint64_t> control_malformed{0};
    std::atomic<uint64_t> rx_bytes{0};
    std::atomic<uint64_t> tx_bytes{0};
    // Per-reactor ME pool gauges (melife). snapshot() sums the pool sizes and
    // ready counts, so N reactors never collapse into one pool.
    std::atomic<uint64_t> pool_connections{0};
    std::atomic<uint64_t> pool_ready{0};
    std::atomic<uint64_t> pool_target{0};
    std::atomic<uint64_t> bound_clients{0};
    std::atomic<uint64_t> scale_up{0};
    std::atomic<uint64_t> scale_down{0};
    std::atomic<uint64_t> creation_failures{0};
    // Process-wide (slot 0 only): writer slots, cap refusals, family
    // fallbacks. Slots move by +1/-1 from their single owner.
    std::atomic<uint64_t> writer_slots{0};
    std::atomic<uint64_t> writer_cap_refusals{0};
    std::atomic<uint64_t> family_fallbacks{0};
    // Keepalive: per-reactor DC gauge plus process-lifetime counters.
    std::atomic<uint64_t> ping_sent{0};
    std::atomic<uint64_t> ping_pong{0};
    std::atomic<uint64_t> ping_stall{0};
    std::atomic<uint64_t> ping_timeout{0};
    std::atomic<uint64_t> ping_rtt_us{0};
    std::atomic<bool> ping_rtt_valid{false};
    std::atomic<uint64_t> direct_active{0};
    std::atomic<uint64_t> direct_accepted{0};
    std::atomic<uint64_t> direct_fail{0};
    std::atomic<uint64_t> direct_rx{0};
    std::atomic<uint64_t> direct_tx{0};
    std::atomic<uint64_t> direct_budget_pauses{0};
  };

  // Per-reactor ME budget/read diagnostics. Deliberately NOT folded into
  // MeSlot: MeSlot is aggregated across reactors by snapshot(), while these
  // values must stay attributable to one worker.
  struct MeWorkerGauges {
    std::atomic<uint64_t> connections{0};
    std::atomic<uint64_t> ready_connections{0};
    std::atomic<uint64_t> read_armed_connections{0};
    std::atomic<uint64_t> budget_paused_connections{0};
    std::atomic<uint64_t> bound_clients_on_paused{0};
    std::atomic<uint64_t> budget_pauses{0};
    std::atomic<uint64_t> budget_resumes{0};
    std::atomic<uint64_t> current_pause_age_ms{0};
    std::atomic<uint64_t> max_pause_age_ms{0};
    std::atomic<uint64_t> worst_writer_rtt_us{0};
    std::atomic<uint64_t> slow_writers{0};
    std::atomic<uint64_t> slow_evictions{0};
  };

  // Gauges owned by one reactor. snapshot() sums them (boolean OR for
  // `connected`, max for the shared replay-cache size, min for the last-answer
  // age). ME request/answer outcome counters are reactor-sharded into the
  // writer's fixed slot (worker % kMaxWorkers); the remaining process-lifetime
  // ME counters have no owning reactor and are accumulated in slot 0 with
  // atomics. snapshot() sums the sharded fields over the monotonic
  // high-water bound of ever-addressable/touched slots, so each increment is
  // counted exactly once without a fixed 256-slot sweep.
  struct alignas(64) WorkerGauges {
    std::atomic<bool> ready{false};
    std::array<std::atomic<uint64_t>, kBufferStateCount> buffer_bytes;
    std::atomic<uint64_t> buffer_budget_used{0};
    std::atomic<uint64_t> budget_limit_bytes{0};
    std::atomic<uint64_t> active_clients{0};
    std::atomic<uint64_t> handshakes_pending{0};
    std::atomic<uint64_t> client_pool_objects{0};
    std::atomic<uint64_t> replay_cache{0};
    std::atomic<uint64_t> me_pending_bytes{0};
    // Monotonic liveness. heartbeat_ns is a steady_clock epoch timestamp
    // (0 = never published); snapshot() derives the age against its own clock.
    std::atomic<uint64_t> heartbeat_ns{0};
    std::atomic<uint64_t> epoll_wait{0};
    std::atomic<uint64_t> epoll_zero_timeout{0};
    std::atomic<uint64_t> epoll_no_progress{0};
    std::atomic<uint64_t> epoll_ctl_errors{0};
    std::atomic<uint64_t> rate_resume_scanned{0};
    std::atomic<uint64_t> rate_paused_clients{0};
    std::atomic<uint64_t> housekeeping_lateness_ms{0};
    std::atomic<uint64_t> housekeeping_lateness_max_ms{0};
    std::atomic<uint64_t> accepted{0};
    std::atomic<uint64_t> closed{0};
    std::atomic<uint64_t> hello_hmac_attempts{0};
    std::array<std::atomic<uint64_t>, kHandshakeResultCount> handshakes{};
    std::array<std::atomic<uint64_t>, kRelayCloseReasons> relay_closes{};
    std::array<MeSlot, kMeSlotCount> me;  // zero-initialized by MeSlot defaults
    std::array<MeWorkerGauges, kMeSlotCount> me_worker;
  };

  Impl(size_t max_tracked_users, std::chrono::steady_clock::time_point start)
      : started_at(start), max_users(std::min(max_tracked_users, kMaxUsersLimit)) {
    if (max_users == 0) max_users = 1;
    for (auto& worker : gauges) {
      for (auto& counter : worker.buffer_bytes) counter.store(0);
      for (auto& counter : worker.handshakes) counter.store(0);
      for (auto& counter : worker.relay_closes) counter.store(0);
    }
    for (auto& counter : rejected_by_reason) counter.store(0);
    for (auto& counter : handshakes) counter.store(0);
    for (auto& cell : api_cells) cell.store(0);
  }

  // Covers `slot` (an index, not a count) for later snapshot sweeps. The
  // caller has already published its relaxed increment; the release RMW below
  // orders that increment before the raised bound becomes visible to a
  // snapshot that acquire-loads it. Already-covered slots do not RMW.
  void publish_slot(size_t slot) noexcept {
    raise_high_water(slot + 1);
  }

  void raise_high_water(size_t required) noexcept {
    required = std::min(required, kMaxWorkers);
    size_t bound = shard_high_water.slots.load(std::memory_order_relaxed);
    while (required > bound &&
           !shard_high_water.slots.compare_exchange_weak(
               bound, required, std::memory_order_release,
               std::memory_order_relaxed)) {
    }
  }

  std::chrono::steady_clock::time_point started_at;
  std::atomic<size_t> worker_count{1};
  // Monotonic high-water bound (1..kMaxWorkers) of fixed counter slots that a
  // writer may have used: raised by configure_workers() and lazily by the
  // sharded ME counter overloads on first use of their slot. It never shrinks,
  // so shrinking the worker count cannot hide cumulative history. Only writers
  // on a not-yet-covered slot perform a RMW; the steady-state hot path is one
  // relaxed load that stays read-mostly. The release publication of a raised
  // bound pairs with the acquire load in snapshot(): a slot increment that
  // happened before the raise is visible to readers that observe the new bound.
  // alignas(64) keeps the shared hot read off the line of gauges[0], which is
  // written per packet by worker 0.
  struct alignas(64) ShardHighWater {
    std::atomic<size_t> slots{1};  // slot 0 always exists (legacy API)
  };
  ShardHighWater shard_high_water{};
  std::array<WorkerGauges, kMaxWorkers> gauges;
  mutable std::mutex build_mutex;
  mutable std::mutex device_mutex;
  Statistics::DeviceLister device_lister;
  Statistics::WebLister web_lister;
  Statistics::SuspectLister suspect_lister;
  Ja4Table ja4;
  Statistics::ServerTimingLister server_timing_lister;
  mutable std::mutex client_extra_fd_mutex;
  std::function<uint64_t()> client_extra_fd_counter;
  std::array<std::atomic<uint64_t>, kSuspectSignals> suspect_events{};
  std::atomic<uint64_t> suspect_shadow_bans{0};
  std::string build_version;
  std::atomic<uint64_t> accepted{0};
  std::atomic<uint64_t> active{0};
  std::atomic<uint64_t> unique_ips{0};
  std::atomic<uint64_t> qualified_ips{0};
  std::atomic<uint64_t> unique_ip_min_bytes{0};
  std::atomic<uint64_t> rejected{0};
  mutable std::shared_mutex users_mutex;
  std::unordered_map<std::string, std::shared_ptr<UserMetrics>, StatsStringHash,
                     StatsStringEqual>
      users;
  size_t max_users;
  std::atomic<uint64_t> client_allocations{0};
  std::atomic<uint64_t> client_reuses{0};
  std::atomic<uint64_t> backpressure_c2s{0};
  std::atomic<uint64_t> backpressure_s2c{0};
  std::array<std::atomic<uint64_t>, kBudgetRefusalKinds> budget_refusals{};
  std::array<std::atomic<uint64_t>, 2 * kClockSkewBuckets> hello_clock_skew{};
  std::array<std::atomic<uint64_t>, kAutoDelayBuckets> auto_delay{};
  std::atomic<uint64_t> auto_delay_us{0};
  std::atomic<uint64_t> hello_paced{0};
  std::atomic<uint64_t> hello_paced_dropped{0};
  std::array<std::atomic<uint64_t>, kRelayCloseReasons> relay_closes{};
  std::array<std::array<std::atomic<uint64_t>, kMeLostCauses>, kMeSlotCount>
      relay_me_lost{};
  std::atomic<uint64_t> media_throttled{0};
  std::atomic<uint64_t> media_upload_throttled{0};
  mutable std::mutex shaping_mutex;
  std::array<ShapingClassSnapshot, 2> shaping{};
  std::atomic<uint64_t> hello_throttled{0};
  std::atomic<uint64_t> hello_throttled_scans{0};
  std::array<std::atomic<uint64_t>, kRevokedReasons> hello_revoked{};
  // Rare (a former user's device retrying): one lock per attempt is fine.
  struct RevokedKey {
    std::string name;
    uint64_t revision{0};
    RevokedReason reason{RevokedReason::deleted};
    bool operator<(const RevokedKey& other) const {
      return std::tie(name, revision, reason) <
             std::tie(other.name, other.revision, other.reason);
    }
  };
  struct RevokedCount {
    uint64_t attempts{0};
    int64_t last_at{0};
  };
  mutable std::mutex revoked_mutex;
  std::map<RevokedKey, RevokedCount> revoked_attempts;
  std::atomic<uint64_t> hello_hmac_attempts{0};
  std::atomic<uint64_t> replay_evicted{0};
  std::array<std::atomic<uint64_t>, kApiRouteCount * kApiMethodCount * kApiStatusCount>
      api_cells;
  std::atomic<uint64_t> api_total{0};
  std::array<std::atomic<uint64_t>, kRejectReasonCount> rejected_by_reason;
  std::array<std::atomic<uint64_t>, kHandshakeResultCount> handshakes;
  std::array<std::atomic<uint64_t>, kWebTlsResults> web_tls{};
  std::array<std::atomic<uint64_t>, kWebTlsResults> own_tls{};
  std::unique_ptr<IpHistory> ip_history;
  PoolProfiles pool;
  std::atomic<uint64_t> ip_history_failures{0};
  std::atomic<uint64_t> quota_checkpoint_failures{0};
  std::atomic<uint64_t> metadata_refresh_failures{0};
  std::atomic<uint64_t> metadata_ipv6_failures{0};
  // Keep the rejection-only counters off the existing hot statistics layout.
  // The legacy output_events cell already holds the unspecified reason.
  struct alignas(64) MeOutputLimitShard {
    std::array<std::array<std::atomic<uint64_t>, kUnspecifiedLimitReason>, kMeSlotCount> dcs{};
  };
  std::array<MeOutputLimitShard, kMaxWorkers> me_output_limits{};
};


Statistics::Statistics(size_t max_tracked_users)
    : impl_(std::make_unique<Impl>(max_tracked_users,
                                   std::chrono::steady_clock::now())) {}

Statistics::~Statistics() = default;
Statistics::Statistics(Statistics&&) noexcept = default;
Statistics& Statistics::operator=(Statistics&&) noexcept = default;

void Statistics::configure_workers(std::size_t workers) noexcept {
  if (workers == 0) workers = 1;
  if (workers > Statistics::Impl::kMaxWorkers) {
    workers = Statistics::Impl::kMaxWorkers;
  }
  impl_->worker_count.store(workers, std::memory_order_relaxed);
  // Addressable worker slots are part of the cumulative sweep bound even
  // before their first write; the bound never shrinks on reconfiguration.
  impl_->raise_high_water(workers);
}

void Statistics::set_ready(bool ready) noexcept {
  impl_->gauges[0].ready.store(ready, std::memory_order_relaxed);
}
void Statistics::set_ready(std::size_t worker, bool ready) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].ready.store(ready, std::memory_order_relaxed);
}
bool Statistics::ready() const noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  for (std::size_t worker = 0; worker < count; ++worker) {
    if (!impl_->gauges[worker].ready.load(std::memory_order_relaxed)) return false;
  }
  return true;
}
std::optional<DnsReadiness> Statistics::dns_readiness(
    std::optional<std::string_view> dc) const noexcept {
  // Skip "other": an aggregate cannot establish readiness for an exact route.
  std::size_t slot = 0;
  if (dc) {
    while (slot < kMeSlotCount - 1 && *dc != kMeLabels[slot]) ++slot;
    if (slot == kMeSlotCount - 1) return std::nullopt;
  }
  DnsReadiness result;
  result.workers = impl_->worker_count.load(std::memory_order_relaxed);
  result.runtime_ready = result.workers != 0;
  const auto now = monotonic_ns();
  for (std::size_t i = 0; i < result.workers; ++i) {
    const auto& g = impl_->gauges[i];
    if (!g.ready.load(std::memory_order_relaxed)) result.runtime_ready = false;
    const auto last = g.heartbeat_ns.load(std::memory_order_relaxed);
    if (!last || (now > last && now - last > DnsReadiness::max_heartbeat_age_ms * 1'000'000)) {
      ++result.stale_workers;
    }
    if (dc && !g.me_worker[slot].ready_connections.load(std::memory_order_relaxed)) {
      ++result.workers_without_dc;
    }
  }
  return result;
}

void Statistics::set_build_info(std::string version) {
  std::lock_guard<std::mutex> lock(impl_->build_mutex);
  impl_->build_version = std::move(version);
}

void Statistics::set_device_lister(DeviceLister lister) {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  impl_->device_lister = std::move(lister);
}

void Statistics::set_web_lister(WebLister lister) {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  impl_->web_lister = std::move(lister);
}

std::optional<Statistics::WebStats> Statistics::web_stats() const {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  if (!impl_->web_lister) return std::nullopt;
  return impl_->web_lister();
}

std::vector<Statistics::DeviceInfo> Statistics::devices(const std::string& user) const {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  if (!impl_->device_lister) return {};
  return impl_->device_lister(user);
}

void Statistics::set_suspect_lister(SuspectLister lister) {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  impl_->suspect_lister = std::move(lister);
}

std::vector<Statistics::SuspectInfo> Statistics::suspects() const {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  if (!impl_->suspect_lister) return {};
  return impl_->suspect_lister();
}

Ja4Table& Statistics::ja4() noexcept { return impl_->ja4; }
const Ja4Table& Statistics::ja4() const noexcept { return impl_->ja4; }

void Statistics::set_server_timing_lister(ServerTimingLister lister) {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  impl_->server_timing_lister = std::move(lister);
}

std::vector<Statistics::ServerTimingInfo> Statistics::server_timings() const {
  std::lock_guard<std::mutex> lock(impl_->device_mutex);
  if (!impl_->server_timing_lister) return {};
  return impl_->server_timing_lister();
}

void Statistics::set_client_extra_fd_counter(std::function<uint64_t()> counter) {
  const std::lock_guard lock{impl_->client_extra_fd_mutex};
  impl_->client_extra_fd_counter = std::move(counter);
}

void Statistics::suspect_event(SuspectSignal signal) noexcept {
  const auto index = static_cast<size_t>(signal);
  if (index < kSuspectSignals) impl_->suspect_events[index].fetch_add(1, std::memory_order_relaxed);
}

void Statistics::suspect_shadow_banned() noexcept {
  impl_->suspect_shadow_bans.fetch_add(1, std::memory_order_relaxed);
}

const char* to_string(SuspectSignal signal) noexcept {
  static constexpr std::array<const char*, kSuspectSignals> kNames{
      "probe_session", "secret_text", "raw_obfuscated2", "multi_mode", "wrong_secret",
      "port_check",    "repeat_visits", "junk",          "canary"};
  const auto index = static_cast<size_t>(signal);
  return index < kSuspectSignals ? kNames[index] : "unknown";
}

unsigned suspect_signal_weight(SuspectSignal signal) noexcept {
  static constexpr std::array<unsigned, kSuspectSignals> kWeights{40, 40, 15, 50, 20,
                                                                  10, 20, 5,  60};
  const auto index = static_cast<size_t>(signal);
  return index < kSuspectSignals ? kWeights[index] : 0;
}

void Statistics::connection_accepted() noexcept {
  impl_->accepted.fetch_add(1, std::memory_order_relaxed);
  impl_->active.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::connection_accepted(std::size_t worker) noexcept {
  const std::size_t slot = worker % Impl::kMaxWorkers;
  impl_->gauges[slot].accepted.fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(slot);
}
void Statistics::connection_closed() noexcept {
  uint64_t current = impl_->active.load(std::memory_order_relaxed);
  while (current > 0 &&
         !impl_->active.compare_exchange_weak(current, current - 1,
                                              std::memory_order_relaxed)) {
  }
}
void Statistics::connection_closed(std::size_t worker) noexcept {
  const std::size_t slot = worker % Impl::kMaxWorkers;
  impl_->gauges[slot].closed.fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(slot);
}
void Statistics::connection_rejected(RejectReason reason) noexcept {
  impl_->rejected.fetch_add(1, std::memory_order_relaxed);
  impl_->rejected_by_reason[reject_index(reason)].fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::handshake(HandshakeResult result) noexcept {
  impl_->handshakes[handshake_index(result)].fetch_add(1,
                                                       std::memory_order_relaxed);
}
void Statistics::handshake(std::size_t worker, HandshakeResult result) noexcept {
  const std::size_t slot = worker % Impl::kMaxWorkers;
  impl_->gauges[slot].handshakes[handshake_index(result)].fetch_add(
      1, std::memory_order_relaxed);
  impl_->publish_slot(slot);
}
void Statistics::web_tls(WebTlsResult result) noexcept {
  const auto index = static_cast<size_t>(result);
  if (index < kWebTlsResults) impl_->web_tls[index].fetch_add(1, std::memory_order_relaxed);
}

void Statistics::own_tls(WebTlsResult result) noexcept {
  const auto index = static_cast<size_t>(result);
  if (index < kWebTlsResults) impl_->own_tls[index].fetch_add(1, std::memory_order_relaxed);
}

std::shared_ptr<UserMetrics> Statistics::find_user(
    std::string_view name) const noexcept {
  if (!UserStore::is_valid_name(name)) return nullptr;
  std::shared_lock<std::shared_mutex> lock(impl_->users_mutex);
  const auto existing = impl_->users.find(name);
  return existing != impl_->users.end() ? existing->second : nullptr;
}

std::shared_ptr<UserMetrics> Statistics::user(std::string_view name) {
  // Do not let unvalidated caller input create attacker-chosen label series.
  if (!UserStore::is_valid_name(name)) return nullptr;
  {
    std::shared_lock<std::shared_mutex> lock(impl_->users_mutex);
    const auto existing = impl_->users.find(name);
    if (existing != impl_->users.end()) return existing->second;
  }
  std::unique_lock<std::shared_mutex> lock(impl_->users_mutex);
  const auto existing = impl_->users.find(name);
  if (existing != impl_->users.end()) return existing->second;
  if (impl_->users.size() >= impl_->max_users) return nullptr;
  auto metrics = std::make_shared<UserMetrics>();
  impl_->users.emplace(std::string(name), metrics);
  return metrics;
}

void Statistics::forget_user(std::string_view name) noexcept {
  std::unique_lock<std::shared_mutex> lock(impl_->users_mutex);
  if (const auto it = impl_->users.find(name); it != impl_->users.end()) {
    impl_->users.erase(it);
  }
}

void Statistics::set_active_unique_ips(uint64_t value) noexcept {
  impl_->unique_ips.store(value, std::memory_order_relaxed);
}

void Statistics::add_active_unique_ips(int64_t delta) noexcept {
  add_clamped_u64(impl_->unique_ips, delta);
}

void Statistics::set_qualified_unique_ips(uint64_t value) noexcept {
  impl_->qualified_ips.store(value, std::memory_order_relaxed);
}

void Statistics::add_qualified_unique_ips(int64_t delta) noexcept {
  add_clamped_u64(impl_->qualified_ips, delta);
}

void Statistics::set_unique_ip_min_bytes(uint64_t value) noexcept {
  impl_->unique_ip_min_bytes.store(value, std::memory_order_relaxed);
}

PoolProfiles& Statistics::pool() noexcept { return impl_->pool; }

void Statistics::enable_ip_history(std::string path) {
  if (impl_->ip_history) {
    throw std::logic_error("IP history is already enabled");
  }
  impl_->ip_history =
      std::make_unique<IpHistory>(std::filesystem::path(std::move(path)));
}

bool Statistics::rotate_ip_history(int64_t unix_seconds) noexcept {
  if (!impl_->ip_history) return false;
  try {
    return impl_->ip_history->rotate(unix_seconds);
  } catch (...) {
    impl_->ip_history_failures.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
}

bool Statistics::observe_ip_history(const std::array<std::uint8_t, 16>& ip) noexcept {
  return observe_history(ip, false);
}

bool Statistics::observe_ip_history_active(
    const std::array<std::uint8_t, 16>& ip) noexcept {
  return observe_history(ip, true);
}

bool Statistics::observe_history(const std::array<std::uint8_t, 16>& ip,
                                 bool active) noexcept {
  if (!impl_->ip_history) return false;
  try {
    const bool observed = active ? impl_->ip_history->observe_active(ip)
                                 : impl_->ip_history->observe(ip);
    if (!observed) {
      impl_->ip_history_failures.fetch_add(1, std::memory_order_relaxed);
    }
    return observed;
  } catch (...) {
    impl_->ip_history_failures.fetch_add(1, std::memory_order_relaxed);
    return false;
  }
}

void Statistics::set_buffer_bytes(BufferState state, uint64_t bytes) noexcept {
  set_buffer_bytes(0, state, bytes);
}
void Statistics::set_buffer_bytes(std::size_t worker, BufferState state,
                                  uint64_t bytes) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].buffer_bytes[buffer_index(state)].store(
      bytes, std::memory_order_relaxed);
}
void Statistics::set_buffer_budget_used(uint64_t bytes) noexcept {
  set_buffer_budget_used(0, bytes);
}
void Statistics::set_buffer_budget_used(std::size_t worker,
                                        uint64_t bytes) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].buffer_budget_used.store(
      bytes, std::memory_order_relaxed);
}
void Statistics::set_handshakes_pending(uint64_t value) noexcept {
  set_handshakes_pending(0, value);
}
void Statistics::set_handshakes_pending(std::size_t worker,
                                        uint64_t value) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].handshakes_pending.store(
      value, std::memory_order_relaxed);
}
void Statistics::set_client_pool(uint64_t pooled, uint64_t allocations,
                                 uint64_t reuses) noexcept {
  set_client_pool(0, pooled, allocations, reuses);
}
void Statistics::set_client_pool(std::size_t worker, uint64_t pooled,
                                 uint64_t allocations,
                                 uint64_t reuses) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].client_pool_objects.store(
      pooled, std::memory_order_relaxed);
  // Allocation/reuse counters are process-lifetime telemetry shared by every
  // reactor; store the latest cumulative value instead of summing N copies.
  impl_->client_allocations.store(allocations, std::memory_order_relaxed);
  impl_->client_reuses.store(reuses, std::memory_order_relaxed);
}
void Statistics::media_throttled() noexcept {
  impl_->media_throttled.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::media_upload_throttled() noexcept {
  impl_->media_upload_throttled.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::set_shaping_class(size_t index, const ShapingClassSnapshot& value) noexcept {
  if (index >= impl_->shaping.size()) return;
  std::lock_guard<std::mutex> lock(impl_->shaping_mutex);
  impl_->shaping[index] = value;
}
void Statistics::hello_throttled() noexcept {
  impl_->hello_throttled.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::hello_throttled_scan() noexcept {
  impl_->hello_throttled_scans.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::hello_revoked(RevokedReason reason, std::string_view name, uint64_t revision,
                               int64_t now_unix) noexcept {
  const auto index = static_cast<size_t>(reason);
  if (index >= kRevokedReasons) return;
  impl_->hello_revoked[index].fetch_add(1, std::memory_order_relaxed);
  try {
    std::lock_guard<std::mutex> lock(impl_->revoked_mutex);
    auto& map = impl_->revoked_attempts;
    Impl::RevokedKey key{std::string(name), revision, reason};
    auto found = map.find(key);
    if (found == map.end()) {
      if (map.size() >= kMaxRevokedAttempts) {
        // Full: forget the secret seen least recently.
        auto oldest = map.begin();
        for (auto it = map.begin(); it != map.end(); ++it) {
          if (it->second.last_at < oldest->second.last_at) oldest = it;
        }
        map.erase(oldest);
      }
      found = map.emplace(std::move(key), Impl::RevokedCount{}).first;
    }
    ++found->second.attempts;
    found->second.last_at = now_unix;
  } catch (...) {
    // The counter above is what monitoring reads; the list is best effort.
  }
}
std::vector<RevokedAttempts> Statistics::revoked_attempts() const {
  std::vector<RevokedAttempts> out;
  {
    std::lock_guard<std::mutex> lock(impl_->revoked_mutex);
    out.reserve(impl_->revoked_attempts.size());
    for (const auto& [key, count] : impl_->revoked_attempts) {
      out.push_back(RevokedAttempts{key.name, key.reason, key.revision, count.attempts,
                                    count.last_at});
    }
  }
  std::stable_sort(out.begin(), out.end(), [](const RevokedAttempts& a, const RevokedAttempts& b) {
    return a.last_at > b.last_at;
  });
  return out;
}
void Statistics::hello_hmac_attempts(uint64_t count) noexcept {
  if (count != 0) impl_->hello_hmac_attempts.fetch_add(count, std::memory_order_relaxed);
}
void Statistics::hello_hmac_attempts(std::size_t worker, uint64_t count) noexcept {
  if (count == 0) return;
  const std::size_t slot = worker % Impl::kMaxWorkers;
  impl_->gauges[slot].hello_hmac_attempts.fetch_add(count, std::memory_order_relaxed);
  impl_->publish_slot(slot);
}
void Statistics::replay_cache_evicted() noexcept {
  impl_->replay_evicted.fetch_add(1, std::memory_order_relaxed);
}

void Statistics::relay_closed(RelayCloseReason reason) noexcept {
  if (reason == RelayCloseReason::me_lost) {
    relay_closed_me_lost(0, MeLostCause::other_retirement);
    return;
  }
  const auto index = static_cast<std::size_t>(reason);
  if (index < kRelayCloseReasons) impl_->relay_closes[index].fetch_add(1, std::memory_order_relaxed);
}
void Statistics::relay_closed(std::size_t worker, RelayCloseReason reason) noexcept {
  if (reason == RelayCloseReason::me_lost) {
    relay_closed_me_lost(0, MeLostCause::other_retirement);
    return;
  }
  const auto index = static_cast<std::size_t>(reason);
  if (index >= kRelayCloseReasons) return;
  const std::size_t slot = worker % Impl::kMaxWorkers;
  impl_->gauges[slot].relay_closes[index].fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(slot);
}

void Statistics::relay_closed_me_lost(int dc, MeLostCause cause) noexcept {
  auto index = static_cast<std::size_t>(cause);
  if (index >= kMeLostCauses) index = static_cast<std::size_t>(MeLostCause::other_retirement);
  impl_->relay_me_lost[me_slot(dc)][index].fetch_add(1, std::memory_order_relaxed);
}

void Statistics::add_backpressure(Direction direction) noexcept {
  if (direction == Direction::client_to_server) {
    impl_->backpressure_c2s.fetch_add(1, std::memory_order_relaxed);
  } else {
    impl_->backpressure_s2c.fetch_add(1, std::memory_order_relaxed);
  }
}
void Statistics::budget_refusal(BudgetRefusal kind) noexcept {
  const auto index = static_cast<std::size_t>(kind);
  if (index < kBudgetRefusalKinds) {
    impl_->budget_refusals[index].fetch_add(1, std::memory_order_relaxed);
  }
}
void Statistics::hello_clock_skew(int64_t skew_seconds) noexcept {
  const size_t side = skew_seconds > 0 ? 0 : 1;
  const uint64_t magnitude = skew_seconds < 0 ? 0 - static_cast<uint64_t>(skew_seconds)
                                              : static_cast<uint64_t>(skew_seconds);
  size_t bucket = 0;
  while (bucket < kClockSkewBucketLimits.size() && magnitude > kClockSkewBucketLimits[bucket]) {
    ++bucket;
  }
  impl_->hello_clock_skew[side * kClockSkewBuckets + bucket].fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::server_hello_auto_delay(std::chrono::microseconds delay) noexcept {
  const int64_t us = std::max<int64_t>(delay.count(), 0);
  size_t bucket = 0;
  while (bucket < kAutoDelayBucketLimitsUs.size() && us > kAutoDelayBucketLimitsUs[bucket]) {
    ++bucket;
  }
  impl_->auto_delay[bucket].fetch_add(1, std::memory_order_relaxed);
  impl_->auto_delay_us.fetch_add(static_cast<uint64_t>(us), std::memory_order_relaxed);
}
void Statistics::hello_paced(bool dropped) noexcept {
  (dropped ? impl_->hello_paced_dropped : impl_->hello_paced).fetch_add(1, std::memory_order_relaxed);
}
void Statistics::set_replay_cache_entries(uint64_t entries) noexcept {
  set_replay_cache_entries(0, entries);
}
void Statistics::set_replay_cache_entries(std::size_t worker,
                                          uint64_t entries) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].replay_cache.store(
      entries, std::memory_order_relaxed);
}

void Statistics::set_worker_diagnostics(std::size_t worker,
                                        uint64_t budget_used_bytes,
                                        uint64_t budget_limit_bytes,
                                        uint64_t active_clients,
                                        uint64_t handshakes_pending) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& gauges = impl_->gauges[worker % count];
  gauges.buffer_budget_used.store(budget_used_bytes,
                                  std::memory_order_relaxed);
  gauges.budget_limit_bytes.store(budget_limit_bytes,
                                  std::memory_order_relaxed);
  gauges.active_clients.store(active_clients, std::memory_order_relaxed);
  gauges.handshakes_pending.store(handshakes_pending,
                                  std::memory_order_relaxed);
}

void Statistics::set_reactor_counters(std::size_t worker, const ReactorCounters& loop) noexcept {
  auto& g = impl_->gauges[worker % impl_->worker_count.load(std::memory_order_relaxed)];
  g.epoll_wait.store(loop.epoll_wait, std::memory_order_relaxed);
  g.epoll_zero_timeout.store(loop.epoll_zero_timeout, std::memory_order_relaxed);
  g.epoll_no_progress.store(loop.epoll_no_progress, std::memory_order_relaxed);
  g.epoll_ctl_errors.store(loop.epoll_ctl_errors, std::memory_order_relaxed);
  g.rate_resume_scanned.store(loop.rate_resume_scanned, std::memory_order_relaxed);
  g.rate_paused_clients.store(loop.rate_paused_clients, std::memory_order_relaxed);
}

void Statistics::quota_checkpoint_failed() noexcept {
  impl_->quota_checkpoint_failures.fetch_add(1, std::memory_order_relaxed);
}

void Statistics::set_metadata_failures(uint64_t refresh, uint64_t ipv6) noexcept {
  impl_->metadata_refresh_failures.store(refresh, std::memory_order_relaxed);
  impl_->metadata_ipv6_failures.store(ipv6, std::memory_order_relaxed);
}

void Statistics::set_worker_heartbeat(std::size_t worker) noexcept {
  set_worker_heartbeat_at(worker, monotonic_ns());
}

void Statistics::set_worker_heartbeat_at(std::size_t worker,
                                         uint64_t monotonic_ns_value) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].heartbeat_ns.store(
      monotonic_ns_value, std::memory_order_relaxed);
}

void Statistics::set_worker_housekeeping_lateness(std::size_t worker,
                                                  uint64_t last_ms,
                                                  uint64_t max_ms) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& gauges = impl_->gauges[worker % count];
  gauges.housekeeping_lateness_ms.store(last_ms, std::memory_order_relaxed);
  gauges.housekeeping_lateness_max_ms.store(max_ms, std::memory_order_relaxed);
}

void Statistics::api_request(ApiRoute route, ApiMethod method, int status) noexcept {
  impl_->api_total.fetch_add(1, std::memory_order_relaxed);
  impl_->api_cells[api_cell(route, method, status)].fetch_add(
      1, std::memory_order_relaxed);
}

void Statistics::me_connected(int dc, bool connected) noexcept {
  me_connected(0, dc, connected);
}
void Statistics::me_connected(std::size_t worker, int dc,
                              bool connected) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  // Only the connectivity flag. Inbound control counters are cumulative per DC
  // and owned by the reactor (which folds replaced connections into a base), so
  // a disconnected transition must not erase them.
  slot.connected.store(connected, std::memory_order_relaxed);
}
void Statistics::me_reconnect(int dc) noexcept {
  // The reconnect counter is not reactor-owned, so every reactor accumulates it
  // in slot 0. snapshot() sums slots exactly once, and the increments are
  // atomic, so N reactors cannot multiply a total. Request/answer outcomes are
  // sharded separately by worker (see me_request/me_answer below).
  impl_->gauges[0].me[me_slot(dc)].reconnects.fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::me_event(int dc, MeEvent event, uint64_t amount) noexcept {
  const auto index = static_cast<std::size_t>(event);
  if (index < kMeEventCount)
    impl_->gauges[0].me[me_slot(dc)].events[index].fetch_add(amount, std::memory_order_relaxed);
}
void Statistics::me_request(int dc, MeResult result) noexcept {
  me_request(0, dc, result);
}
void Statistics::me_request(std::size_t worker, int dc,
                            MeResult result) noexcept {
  // Route by the fixed statistics capacity, not by the configured worker
  // count: a worker id that was valid before a reconfiguration must keep its
  // slot. The slot is published to the monotonic high-water bound after the
  // increment, so snapshot() can stop at the highest slot ever touched and the
  // steady state costs one relaxed load instead of a per-packet RMW.
  const std::size_t shard = worker % Impl::kMaxWorkers;
  auto& slot = impl_->gauges[shard].me[me_slot(dc)];
  switch (result) {
    case MeResult::success:
      slot.requests_success.fetch_add(1, std::memory_order_relaxed);
      break;
    case MeResult::failure:
      slot.requests_failure.fetch_add(1, std::memory_order_relaxed);
      break;
    case MeResult::timeout:
      slot.requests_timeout.fetch_add(1, std::memory_order_relaxed);
      break;
  }
  impl_->publish_slot(shard);
}
void Statistics::me_answer(int dc, MeAnswerResult result) noexcept {
  me_answer(0, dc, result);
}
void Statistics::me_answer(std::size_t worker, int dc,
                           MeAnswerResult result) noexcept {
  const std::size_t shard = worker % Impl::kMaxWorkers;
  auto& slot = impl_->gauges[shard].me[me_slot(dc)];
  switch (result) {
    case MeAnswerResult::received:
      slot.ans_received.fetch_add(1, std::memory_order_relaxed);
      break;
    case MeAnswerResult::delivered:
      slot.ans_delivered.fetch_add(1, std::memory_order_relaxed);
      break;
    case MeAnswerResult::dropped_unknown:
      slot.ans_dropped_unknown.fetch_add(1, std::memory_order_relaxed);
      break;
    case MeAnswerResult::dropped_other:
      slot.ans_dropped_other.fetch_add(1, std::memory_order_relaxed);
      break;
  }
  impl_->publish_slot(shard);
}
void Statistics::me_answer_dropped(std::size_t worker, int dc, MeAnswerResult result,
                                   uint64_t bytes) noexcept {
  auto& slot = impl_->gauges[worker % Impl::kMaxWorkers].me[me_slot(dc)];
  if (result == MeAnswerResult::dropped_unknown) {
    slot.ans_dropped_unknown_bytes.fetch_add(bytes, std::memory_order_relaxed);
  } else if (result == MeAnswerResult::dropped_other) {
    slot.ans_dropped_other_bytes.fetch_add(bytes, std::memory_order_relaxed);
  }
  me_answer(worker, dc, result);
}
void Statistics::me_output(std::size_t worker, int dc, MeOutputEvent event) noexcept {
  const auto index = static_cast<std::size_t>(event);
  if (index >= kMeOutputEvents) return;
  const auto shard = worker % Impl::kMaxWorkers;
  auto& slot = impl_->gauges[shard].me[me_slot(dc)];
  slot.output_events[index].fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(shard);
}
void Statistics::me_output_limit_rejected(std::size_t worker, int dc,
                                          MeOutputLimitReason reason) noexcept {
  const auto index = static_cast<std::size_t>(reason);
  if (index >= kUnspecifiedLimitReason) {
    if (index == kUnspecifiedLimitReason) me_output(worker, dc, kLimitRejectedEvent);
    return;
  }
  const auto shard = worker % Impl::kMaxWorkers;
  impl_->me_output_limits[shard].dcs[me_slot(dc)][index].fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(shard);
}
void Statistics::me_output_extension(std::size_t worker, int dc,
                                     MeOutputExtensionEvent event) noexcept {
  const auto index = static_cast<std::size_t>(event);
  if (index >= kMeOutputExtensionEvents) return;
  const auto shard = worker % Impl::kMaxWorkers;
  auto& slot = impl_->gauges[shard].me[me_slot(dc)];
  slot.output_extension_events[index].fetch_add(1, std::memory_order_relaxed);
  impl_->publish_slot(shard);
}
void Statistics::me_first_reply(std::size_t worker, int dc, MeFirstReplyEvent event,
                                uint64_t count) noexcept {
  const auto index = static_cast<std::size_t>(event);
  if (dc >= 0 || index >= kMeFirstReplyEvents || count == 0) return;
  const std::size_t shard = worker % Impl::kMaxWorkers;
  auto& slot = impl_->gauges[shard].me[me_slot(dc)];
  slot.first_reply_events[index].fetch_add(count, std::memory_order_relaxed);
  impl_->publish_slot(shard);
}
void Statistics::me_control(int dc, uint64_t close_conn, uint64_t close_ext,
                            uint64_t unknown, uint64_t malformed) noexcept {
  me_control(0, dc, close_conn, close_ext, unknown, malformed);
}
void Statistics::me_control(std::size_t worker, int dc, uint64_t close_conn,
                            uint64_t close_ext, uint64_t unknown,
                            uint64_t malformed) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.control_close_conn.store(close_conn, std::memory_order_relaxed);
  slot.control_close_ext.store(close_ext, std::memory_order_relaxed);
  slot.control_unknown.store(unknown, std::memory_order_relaxed);
  slot.control_malformed.store(malformed, std::memory_order_relaxed);
}
void Statistics::me_queue(int dc, uint64_t depth, uint64_t clients,
                          uint64_t frames_bytes, uint64_t out_bytes) noexcept {
  me_queue(0, dc, depth, clients, frames_bytes, out_bytes);
}
void Statistics::me_queue(std::size_t worker, int dc, uint64_t depth,
                          uint64_t clients, uint64_t frames_bytes,
                          uint64_t out_bytes) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.ready_depth.store(depth, std::memory_order_relaxed);
  slot.ready_clients.store(clients, std::memory_order_relaxed);
  slot.frames_bytes.store(frames_bytes, std::memory_order_relaxed);
  slot.out_bytes.store(out_bytes, std::memory_order_relaxed);
}
void Statistics::direct_budget_pause(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].direct_budget_pauses.fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::me_direct(int dc, uint64_t active, uint64_t accepted,
                           uint64_t connect_fail, uint64_t rx_bytes,
                           uint64_t tx_bytes) noexcept {
  me_direct(0, dc, active, accepted, connect_fail, rx_bytes, tx_bytes);
}
void Statistics::me_direct(std::size_t worker, int dc, uint64_t active,
                           uint64_t accepted, uint64_t connect_fail,
                           uint64_t rx_bytes, uint64_t tx_bytes) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.direct_active.store(active, std::memory_order_relaxed);
  slot.direct_accepted.store(accepted, std::memory_order_relaxed);
  slot.direct_fail.store(connect_fail, std::memory_order_relaxed);
  slot.direct_rx.store(rx_bytes, std::memory_order_relaxed);
  slot.direct_tx.store(tx_bytes, std::memory_order_relaxed);
}
void Statistics::me_io(int dc, uint64_t rx_bytes_total,
                       uint64_t tx_bytes_total) noexcept {
  me_io(0, dc, rx_bytes_total, tx_bytes_total);
}
void Statistics::me_io(std::size_t worker, int dc, uint64_t rx_bytes_total,
                       uint64_t tx_bytes_total) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.rx_bytes.store(rx_bytes_total, std::memory_order_relaxed);
  slot.tx_bytes.store(tx_bytes_total, std::memory_order_relaxed);
}
void Statistics::me_last_answer_age(int dc, uint64_t age_seconds) noexcept {
  me_last_answer_age(0, dc, age_seconds);
}
void Statistics::me_last_answer_age(std::size_t worker, int dc,
                                    uint64_t age_seconds) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  const uint64_t encoded =
      age_seconds == std::numeric_limits<uint64_t>::max()
          ? std::numeric_limits<uint64_t>::max()
          : age_seconds + 1;
  slot.last_ans_encoded.store(encoded, std::memory_order_relaxed);
}
void Statistics::me_last_answer_clear(int dc) noexcept {
  me_last_answer_clear(0, dc);
}
void Statistics::me_last_answer_clear(std::size_t worker, int dc) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.last_ans_encoded.store(0, std::memory_order_relaxed);
}
void Statistics::me_pool(int dc, uint64_t connections, uint64_t ready) noexcept {
  me_pool(0, dc, connections, ready);
}
void Statistics::me_pool(std::size_t worker, int dc, uint64_t connections,
                         uint64_t ready, uint64_t waiting) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.pool_connections.store(connections, std::memory_order_relaxed);
  slot.pool_ready.store(ready, std::memory_order_relaxed);
  slot.waiting_clients.store(waiting, std::memory_order_relaxed);
}
void Statistics::me_worker(std::size_t worker, int dc,
                           const MeWorkerSnapshot& values) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me_worker[me_slot(dc)];
  slot.connections.store(values.connections, std::memory_order_relaxed);
  slot.ready_connections.store(values.ready_connections,
                               std::memory_order_relaxed);
  slot.read_armed_connections.store(values.read_armed_connections,
                                    std::memory_order_relaxed);
  slot.budget_paused_connections.store(values.budget_paused_connections,
                                       std::memory_order_relaxed);
  slot.bound_clients_on_paused.store(values.bound_clients_on_paused,
                                     std::memory_order_relaxed);
  slot.budget_pauses.store(values.budget_pauses_total,
                           std::memory_order_relaxed);
  slot.budget_resumes.store(values.budget_resumes_total,
                            std::memory_order_relaxed);
  slot.current_pause_age_ms.store(values.current_pause_age_ms,
                                  std::memory_order_relaxed);
  slot.max_pause_age_ms.store(values.max_pause_age_ms,
                              std::memory_order_relaxed);
  slot.worst_writer_rtt_us.store(values.worst_writer_rtt_us,
                                 std::memory_order_relaxed);
  slot.slow_writers.store(values.slow_writers, std::memory_order_relaxed);
  slot.slow_evictions.store(values.slow_evictions_total,
                            std::memory_order_relaxed);
}
void Statistics::me_pool_scaling(std::size_t worker, int dc, uint64_t target,
                                 uint64_t clients, uint64_t up, uint64_t down,
                                 uint64_t failures) noexcept {
  const auto count = impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.pool_target.store(target, std::memory_order_relaxed);
  slot.bound_clients.store(clients, std::memory_order_relaxed);
  slot.scale_up.store(up, std::memory_order_relaxed);
  slot.scale_down.store(down, std::memory_order_relaxed);
  slot.creation_failures.store(failures, std::memory_order_relaxed);
}
void Statistics::me_writer_slot(int dc, bool acquired) noexcept {
  auto& slots = impl_->gauges[0].me[me_slot(dc)].writer_slots;
  if (acquired) {
    slots.fetch_add(1, std::memory_order_relaxed);
  } else {
    uint64_t current = slots.load(std::memory_order_relaxed);
    while (current > 0 &&
           !slots.compare_exchange_weak(current, current - 1,
                                        std::memory_order_relaxed,
                                        std::memory_order_relaxed)) {
    }
  }
}
void Statistics::me_writer_cap_refused(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].writer_cap_refusals.fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::me_family_fallback(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].family_fallbacks.fetch_add(
      1, std::memory_order_relaxed);
}
void Statistics::me_ping_sent(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].ping_sent.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::me_ping_pong(int dc, uint64_t rtt_us) noexcept {
  // Only the counter is process-lifetime; the RTT gauge is reactor-owned and
  // published by me_ping_rtt()/publish_me_rtt() as the pool aggregate.
  (void)rtt_us;
  impl_->gauges[0].me[me_slot(dc)].ping_pong.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::me_ping_rtt(int dc, uint64_t rtt_us) noexcept {
  me_ping_rtt(0, dc, rtt_us);
}
void Statistics::me_ping_rtt(std::size_t worker, int dc, uint64_t rtt_us) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.ping_rtt_us.store(rtt_us, std::memory_order_relaxed);
  slot.ping_rtt_valid.store(true, std::memory_order_relaxed);
}
void Statistics::clear_me_ping_rtt(std::size_t worker, int dc) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  auto& slot = impl_->gauges[worker % count].me[me_slot(dc)];
  slot.ping_rtt_valid.store(false, std::memory_order_relaxed);
}
void Statistics::me_ping_stall(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].ping_stall.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::me_ping_timeout(int dc) noexcept {
  impl_->gauges[0].me[me_slot(dc)].ping_timeout.fetch_add(1, std::memory_order_relaxed);
}
void Statistics::me_pending_buffer_bytes(uint64_t bytes) noexcept {
  me_pending_buffer_bytes(0, bytes);
}
void Statistics::me_pending_buffer_bytes(std::size_t worker,
                                         uint64_t bytes) noexcept {
  const std::size_t count =
      impl_->worker_count.load(std::memory_order_relaxed);
  impl_->gauges[worker % count].me_pending_bytes.store(
      bytes, std::memory_order_relaxed);
}

Statistics::BasicSnapshot Statistics::basic_snapshot() const {
  BasicSnapshot out;
  {
    std::lock_guard<std::mutex> lock(impl_->build_mutex);
    out.build_version = impl_->build_version;
  }
  out.uptime_seconds = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - impl_->started_at)
          .count());
  out.ready = ready();
  return out;
}

UserMetricsSnapshot Statistics::user_snapshot(
    std::string_view name) const noexcept {
  const auto metrics = find_user(name);
  return metrics ? capture_user_metrics(*metrics) : UserMetricsSnapshot{};
}

std::map<std::string, std::pair<uint64_t, int64_t>>
Statistics::quota_snapshot() const {
  std::map<std::string, std::pair<uint64_t, int64_t>> out;
  std::shared_lock<std::shared_mutex> lock(impl_->users_mutex);
  for (const auto& [name, metrics] : impl_->users) {
    out.emplace(name, metrics->quota_state());
  }
  return out;
}

Statistics::MeSnapshot Statistics::me_snapshot() const {
  MeSnapshot out;
  const std::size_t workers =
      impl_->worker_count.load(std::memory_order_relaxed);
  const std::size_t cumulative_slots = std::min(
      impl_->shard_high_water.slots.load(std::memory_order_acquire),
      Impl::kMaxWorkers);
  for (std::size_t worker = 0; worker < workers; ++worker) {
    out.me_pending_buffer_bytes +=
        impl_->gauges[worker].me_pending_bytes.load(std::memory_order_relaxed);
  }
  for (size_t i = 0; i < kMeSlotCount; ++i) {
    MeDcSnapshot entry;
    for (std::size_t cause = 0; cause < kMeLostCauses; ++cause) {
      entry.relay_closes_by_cause[cause] =
          impl_->relay_me_lost[i][cause].load(std::memory_order_relaxed);
    }
    bool answer_seen = false;
    uint64_t min_answer_age = 0;
    uint64_t rtt_sum = 0;
    uint64_t rtt_samples = 0;
    for (std::size_t worker = 0; worker < workers; ++worker) {
      const auto& slot = impl_->gauges[worker].me[i];
      const bool slot_connected = slot.connected.load(std::memory_order_relaxed);
      entry.connected = entry.connected || slot_connected;
      if (slot_connected) ++entry.reactors_connected;
      entry.connections +=
          slot.pool_connections.load(std::memory_order_relaxed);
      entry.ready_connections +=
          slot.pool_ready.load(std::memory_order_relaxed);
      entry.pool_target += slot.pool_target.load(std::memory_order_relaxed);
      entry.bound_clients += slot.bound_clients.load(std::memory_order_relaxed);
      entry.waiting_clients += slot.waiting_clients.load(std::memory_order_relaxed);
      if (worker == 0) {
        for (size_t j = 0; j < kMeEventCount; ++j)
          entry.events[j] = slot.events[j].load(std::memory_order_relaxed);
      }
      entry.scale_up_total += slot.scale_up.load(std::memory_order_relaxed);
      entry.scale_down_total += slot.scale_down.load(std::memory_order_relaxed);
      entry.creation_failures_total +=
          slot.creation_failures.load(std::memory_order_relaxed);
      entry.writer_slots += slot.writer_slots.load(std::memory_order_relaxed);
      entry.writer_cap_refusals_total +=
          slot.writer_cap_refusals.load(std::memory_order_relaxed);
      entry.family_fallbacks_total +=
          slot.family_fallbacks.load(std::memory_order_relaxed);
      if (slot.ping_rtt_valid.load(std::memory_order_relaxed) &&
          slot.pool_ready.load(std::memory_order_relaxed) != 0) {
        rtt_sum += slot.ping_rtt_us.load(std::memory_order_relaxed);
        ++rtt_samples;
      }
      entry.pings_sent_total +=
          slot.ping_sent.load(std::memory_order_relaxed);
      entry.pongs_received_total +=
          slot.ping_pong.load(std::memory_order_relaxed);
      entry.ping_timeouts_total +=
          slot.ping_timeout.load(std::memory_order_relaxed);
      entry.ping_stalls_total +=
          slot.ping_stall.load(std::memory_order_relaxed);
      entry.reconnects_total +=
          slot.reconnects.load(std::memory_order_relaxed);
      entry.ready_queue_depth +=
          slot.ready_depth.load(std::memory_order_relaxed);
      entry.ready_queue_clients +=
          slot.ready_clients.load(std::memory_order_relaxed);
      entry.frames_queued_bytes +=
          slot.frames_bytes.load(std::memory_order_relaxed);
      entry.out_queued_bytes +=
          slot.out_bytes.load(std::memory_order_relaxed);
      const uint64_t encoded_age =
          slot.last_ans_encoded.load(std::memory_order_relaxed);
      if (encoded_age != 0) {
        const uint64_t age = encoded_age - 1;
        if (!answer_seen || age < min_answer_age) min_answer_age = age;
        answer_seen = true;
      }
      entry.control_close_conn +=
          slot.control_close_conn.load(std::memory_order_relaxed);
      entry.control_close_ext +=
          slot.control_close_ext.load(std::memory_order_relaxed);
      entry.control_unknown +=
          slot.control_unknown.load(std::memory_order_relaxed);
      entry.control_malformed +=
          slot.control_malformed.load(std::memory_order_relaxed);
      entry.rx_bytes_total +=
          slot.rx_bytes.load(std::memory_order_relaxed);
      entry.tx_bytes_total +=
          slot.tx_bytes.load(std::memory_order_relaxed);
      entry.direct_active +=
          slot.direct_active.load(std::memory_order_relaxed);
      entry.direct_accepted_total +=
          slot.direct_accepted.load(std::memory_order_relaxed);
      entry.direct_connect_fail_total +=
          slot.direct_fail.load(std::memory_order_relaxed);
      entry.direct_rx_bytes_total +=
          slot.direct_rx.load(std::memory_order_relaxed);
      entry.direct_tx_bytes_total +=
          slot.direct_tx.load(std::memory_order_relaxed);
      entry.direct_budget_pauses_total +=
          slot.direct_budget_pauses.load(std::memory_order_relaxed);
    }
    for (std::size_t worker = 0; worker < cumulative_slots; ++worker) {
      const auto& cumulative = impl_->gauges[worker].me[i];
      entry.requests_success +=
          cumulative.requests_success.load(std::memory_order_relaxed);
      entry.requests_failure +=
          cumulative.requests_failure.load(std::memory_order_relaxed);
      entry.requests_timeout +=
          cumulative.requests_timeout.load(std::memory_order_relaxed);
      entry.proxy_ans_received_total +=
          cumulative.ans_received.load(std::memory_order_relaxed);
      entry.proxy_ans_delivered_total +=
          cumulative.ans_delivered.load(std::memory_order_relaxed);
      entry.proxy_ans_dropped_unknown_total +=
          cumulative.ans_dropped_unknown.load(std::memory_order_relaxed);
      entry.proxy_ans_dropped_other_total +=
          cumulative.ans_dropped_other.load(std::memory_order_relaxed);
      entry.proxy_ans_dropped_unknown_bytes +=
          cumulative.ans_dropped_unknown_bytes.load(std::memory_order_relaxed);
      entry.proxy_ans_dropped_other_bytes +=
          cumulative.ans_dropped_other_bytes.load(std::memory_order_relaxed);
      for (std::size_t event = 0; event < kMeOutputEvents; ++event) {
        entry.output_events[event] +=
            cumulative.output_events[event].load(std::memory_order_relaxed);
      }
      const auto& limits = impl_->me_output_limits[worker].dcs[i];
      for (std::size_t reason = 0; reason < limits.size(); ++reason) {
        entry.output_limit_reasons[reason] += limits[reason].load(std::memory_order_relaxed);
      }
      for (std::size_t event = 0; event < kMeOutputExtensionEvents; ++event) {
        entry.output_extension_events[event] +=
            cumulative.output_extension_events[event].load(std::memory_order_relaxed);
      }
      for (std::size_t event = 0; event < kMeFirstReplyEvents; ++event) {
        entry.first_reply_events[event] +=
            cumulative.first_reply_events[event].load(std::memory_order_relaxed);
      }
    }
    // Both metric families use these same atomic samples, so concurrent writes
    // cannot make the legacy total disagree with the reason breakdown.
    auto& limit_total = entry.output_events[static_cast<std::size_t>(kLimitRejectedEvent)];
    entry.output_limit_reasons[kUnspecifiedLimitReason] = limit_total;
    limit_total = std::accumulate(entry.output_limit_reasons.begin(), entry.output_limit_reasons.end(),
                                  uint64_t{0});
    entry.ping_rtt_valid = rtt_samples != 0;
    entry.ping_rtt_us = rtt_samples == 0 ? 0 : rtt_sum / rtt_samples;
    entry.proxy_ans_seen = answer_seen;
    entry.last_proxy_ans_age_seconds = answer_seen ? min_answer_age : 0;
    out.me_dcs.emplace(kMeLabels[i], entry);
  }
  return out;
}

StatisticsSnapshot Statistics::status_snapshot() const {
  StatisticsSnapshot out;
  const BasicSnapshot basic = basic_snapshot();
  out.build_version = basic.build_version;
  out.uptime_seconds = basic.uptime_seconds;
  out.ready = basic.ready;
  const std::size_t workers =
      impl_->worker_count.load(std::memory_order_relaxed);
  const std::size_t cumulative_slots = std::min(
      impl_->shard_high_water.slots.load(std::memory_order_acquire),
      Impl::kMaxWorkers);
  uint64_t worker_accepted = 0;
  uint64_t worker_closed = 0;
  uint64_t worker_hello_hmac_attempts = 0;
  std::array<uint64_t, kHandshakeResultCount> worker_handshakes{};
  std::array<uint64_t, kRelayCloseReasons> worker_relay_closes{};
  for (std::size_t slot = 0; slot < cumulative_slots; ++slot) {
    const auto& gauges = impl_->gauges[slot];
    worker_accepted += gauges.accepted.load(std::memory_order_relaxed);
    worker_closed += gauges.closed.load(std::memory_order_relaxed);
    worker_hello_hmac_attempts +=
        gauges.hello_hmac_attempts.load(std::memory_order_relaxed);
    for (size_t i = 0; i < kHandshakeResultCount; ++i) {
      worker_handshakes[i] +=
          gauges.handshakes[i].load(std::memory_order_relaxed);
    }
    for (size_t i = 0; i < kRelayCloseReasons; ++i) {
      worker_relay_closes[i] +=
          gauges.relay_closes[i].load(std::memory_order_relaxed);
    }
  }
  out.connections_accepted_total =
      impl_->accepted.load(std::memory_order_relaxed) + worker_accepted;
  out.connections_active =
      impl_->active.load(std::memory_order_relaxed) +
      (worker_accepted > worker_closed ? worker_accepted - worker_closed : 0);
  out.active_unique_ips = impl_->unique_ips.load(std::memory_order_relaxed);
  out.qualified_unique_ips = impl_->qualified_ips.load(std::memory_order_relaxed);
  out.unique_ip_min_bytes =
      impl_->unique_ip_min_bytes.load(std::memory_order_relaxed);
  out.connections_rejected_total =
      impl_->rejected.load(std::memory_order_relaxed);
  for (size_t i = 0; i < kRejectReasonCount; ++i) {
    const uint64_t value =
        impl_->rejected_by_reason[i].load(std::memory_order_relaxed);
    if (value != 0) out.rejected_by_reason[kRejectLabels[i]] = value;
  }
  for (size_t i = 0; i < kHandshakeResultCount; ++i) {
    const uint64_t value =
        impl_->handshakes[i].load(std::memory_order_relaxed) +
        worker_handshakes[i];
    if (value != 0) out.handshakes_by_result[kHandshakeLabels[i]] = value;
  }
  for (size_t i = 0; i < kWebTlsResults; ++i) {
    const uint64_t value = impl_->web_tls[i].load(std::memory_order_relaxed);
    if (value != 0) out.web_tls_by_result[kWebTlsLabels[i]] = value;
  }
  for (size_t i = 0; i < kWebTlsResults; ++i) {
    const uint64_t value = impl_->own_tls[i].load(std::memory_order_relaxed);
    if (value != 0) out.own_tls_by_result[kWebTlsLabels[i]] = value;
  }
  // Every kind is present (zero included) so a dashboard can tell "never
  // refused" from "not reported by this build".
  for (size_t i = 0; i < kBudgetRefusalKinds; ++i) {
    out.budget_refusals[kBudgetRefusalLabels[i]] =
        impl_->budget_refusals[i].load(std::memory_order_relaxed);
  }
  for (size_t side = 0; side < kClockSkewSideLabels.size(); ++side) {
    auto& buckets = out.hello_clock_skew_total[kClockSkewSideLabels[side]];
    for (size_t bucket = 0; bucket < kClockSkewBuckets; ++bucket) {
      buckets[kClockSkewBucketLabels[bucket]] =
          impl_->hello_clock_skew[side * kClockSkewBuckets + bucket].load(
              std::memory_order_relaxed);
    }
  }
  for (size_t bucket = 0; bucket < kAutoDelayBuckets; ++bucket) {
    out.server_hello_auto_delay_total[kAutoDelayBucketLabels[bucket]] =
        impl_->auto_delay[bucket].load(std::memory_order_relaxed);
  }
  out.server_hello_auto_delay_us_total = impl_->auto_delay_us.load(std::memory_order_relaxed);
  out.hello_paced_total = impl_->hello_paced.load(std::memory_order_relaxed);
  out.hello_paced_dropped_total = impl_->hello_paced_dropped.load(std::memory_order_relaxed);
  for (size_t i = 0; i < kBufferStateCount; ++i) out.buffer_bytes[i] = 0;
  uint64_t buffer_budget_used = 0;
  uint64_t handshakes_pending = 0;
  uint64_t client_pool_objects = 0;
  uint64_t replay_entries = 0;
  out.workers.resize(workers);
  const uint64_t now_ns = monotonic_ns();
  for (std::size_t worker = 0; worker < workers; ++worker) {
    const auto& gauges = impl_->gauges[worker];
    for (size_t i = 0; i < kBufferStateCount; ++i) {
      out.buffer_bytes[i] += gauges.buffer_bytes[i].load(std::memory_order_relaxed);
    }
    const uint64_t worker_budget_used =
        gauges.buffer_budget_used.load(std::memory_order_relaxed);
    buffer_budget_used += worker_budget_used;
    const uint64_t worker_handshakes_pending =
        gauges.handshakes_pending.load(std::memory_order_relaxed);
    handshakes_pending += worker_handshakes_pending;
    client_pool_objects +=
        gauges.client_pool_objects.load(std::memory_order_relaxed);
    // The replay cache is shared by every reactor, so all workers publish the
    // same size: take the maximum instead of summing N copies.
    replay_entries = std::max(
        replay_entries, gauges.replay_cache.load(std::memory_order_relaxed));

    WorkerSnapshot& worker_out = out.workers[worker];
    worker_out.loop.epoll_wait = gauges.epoll_wait.load(std::memory_order_relaxed);
    worker_out.loop.epoll_zero_timeout = gauges.epoll_zero_timeout.load(std::memory_order_relaxed);
    worker_out.loop.epoll_no_progress = gauges.epoll_no_progress.load(std::memory_order_relaxed);
    worker_out.loop.epoll_ctl_errors = gauges.epoll_ctl_errors.load(std::memory_order_relaxed);
    worker_out.loop.rate_resume_scanned = gauges.rate_resume_scanned.load(std::memory_order_relaxed);
    worker_out.loop.rate_paused_clients = gauges.rate_paused_clients.load(std::memory_order_relaxed);
    worker_out.budget_used_bytes = worker_budget_used;
    worker_out.budget_limit_bytes =
        gauges.budget_limit_bytes.load(std::memory_order_relaxed);
    worker_out.active_clients =
        gauges.active_clients.load(std::memory_order_relaxed);
    worker_out.handshakes_pending = worker_handshakes_pending;
    const uint64_t heartbeat_ns =
        gauges.heartbeat_ns.load(std::memory_order_relaxed);
    if (heartbeat_ns != 0) {
      worker_out.heartbeat_seen = true;
      // Clamp a timestamp from the future to zero rather than underflowing.
      worker_out.heartbeat_age_ms =
          now_ns > heartbeat_ns ? (now_ns - heartbeat_ns) / 1'000'000 : 0;
    }
    worker_out.housekeeping_lateness_ms =
        gauges.housekeeping_lateness_ms.load(std::memory_order_relaxed);
    worker_out.housekeeping_lateness_max_ms =
        gauges.housekeeping_lateness_max_ms.load(std::memory_order_relaxed);
    for (size_t i = 0; i < kMeSlotCount; ++i) {
      const auto& source = gauges.me_worker[i];
      MeWorkerSnapshot& target = worker_out.me_dcs[kMeLabels[i]];
      target.connections =
          source.connections.load(std::memory_order_relaxed);
      target.ready_connections =
          source.ready_connections.load(std::memory_order_relaxed);
      target.read_armed_connections =
          source.read_armed_connections.load(std::memory_order_relaxed);
      target.budget_paused_connections =
          source.budget_paused_connections.load(std::memory_order_relaxed);
      target.bound_clients_on_paused =
          source.bound_clients_on_paused.load(std::memory_order_relaxed);
      target.budget_pauses_total =
          source.budget_pauses.load(std::memory_order_relaxed);
      target.budget_resumes_total =
          source.budget_resumes.load(std::memory_order_relaxed);
      target.current_pause_age_ms =
          source.current_pause_age_ms.load(std::memory_order_relaxed);
      target.max_pause_age_ms =
          source.max_pause_age_ms.load(std::memory_order_relaxed);
      target.worst_writer_rtt_us =
          source.worst_writer_rtt_us.load(std::memory_order_relaxed);
      target.slow_writers =
          source.slow_writers.load(std::memory_order_relaxed);
      target.slow_evictions_total =
          source.slow_evictions.load(std::memory_order_relaxed);
    }
  }
  out.backpressure_c2s_total =
      impl_->backpressure_c2s.load(std::memory_order_relaxed);
  out.backpressure_s2c_total =
      impl_->backpressure_s2c.load(std::memory_order_relaxed);
  for (std::size_t index = 0; index < kRelayCloseReasons; ++index) {
    out.relay_closes_total[index] =
        impl_->relay_closes[index].load(std::memory_order_relaxed) +
        worker_relay_closes[index];
  }
  for (size_t index = 0; index < kSuspectSignals; ++index) {
    out.suspect_events_total[index] = impl_->suspect_events[index].load(std::memory_order_relaxed);
  }
  out.suspect_shadow_bans_total = impl_->suspect_shadow_bans.load(std::memory_order_relaxed);
  out.media_throttled_total = impl_->media_throttled.load(std::memory_order_relaxed);
  out.media_upload_throttled_total =
      impl_->media_upload_throttled.load(std::memory_order_relaxed);
  {
    std::lock_guard<std::mutex> lock(impl_->shaping_mutex);
    out.shaping = impl_->shaping;
  }
  out.replay_cache_entries = replay_entries;
  out.replay_cache_evicted_total = impl_->replay_evicted.load(std::memory_order_relaxed);
  out.hello_throttled_total = impl_->hello_throttled.load(std::memory_order_relaxed);
  out.hello_throttled_scans_total = impl_->hello_throttled_scans.load(std::memory_order_relaxed);
  for (size_t i = 0; i < kRevokedReasons; ++i) {
    out.hello_revoked_total[i] = impl_->hello_revoked[i].load(std::memory_order_relaxed);
  }
  out.hello_hmac_attempts_total =
      impl_->hello_hmac_attempts.load(std::memory_order_relaxed) +
      worker_hello_hmac_attempts;
  out.api_requests_total = impl_->api_total.load(std::memory_order_relaxed);
  out.buffer_budget_used = buffer_budget_used;
  out.handshakes_pending = handshakes_pending;
  out.client_pool_objects = client_pool_objects;
  out.client_allocations_total =
      impl_->client_allocations.load(std::memory_order_relaxed);
  out.client_reuses_total =
      impl_->client_reuses.load(std::memory_order_relaxed);
  if (impl_->ip_history) out.unique_ip_history = impl_->ip_history->snapshot();
  out.ip_history_observation_failures =
      impl_->ip_history_failures.load(std::memory_order_relaxed);
  out.quota_checkpoint_failures = impl_->quota_checkpoint_failures.load(std::memory_order_relaxed);
  out.metadata_refresh_failures = impl_->metadata_refresh_failures.load(std::memory_order_relaxed);
  out.metadata_ipv6_failures = impl_->metadata_ipv6_failures.load(std::memory_order_relaxed);
  MeSnapshot me = me_snapshot();
  out.me_pending_buffer_bytes = me.me_pending_buffer_bytes;
  out.me_dcs = std::move(me.me_dcs);
  // Both Prometheus views use the same samples even when closes race the scrape.
  auto& me_lost = out.relay_closes_total[static_cast<std::size_t>(RelayCloseReason::me_lost)];
  for (const auto& [dc, counters] : out.me_dcs) {
    for (const auto count : counters.relay_closes_by_cause) me_lost += count;
  }
  return out;
}

StatisticsSnapshot Statistics::snapshot() const {
  StatisticsSnapshot out = status_snapshot();
  {
    std::shared_lock<std::shared_mutex> lock(impl_->users_mutex);
    for (const auto& [name, metrics] : impl_->users) {
      out.users.emplace(name, capture_user_metrics(*metrics));
    }
  }
  return out;
}

std::string Statistics::escape_label(std::string_view value) {
  std::string out;
  out.reserve(value.size() + 8);
  for (char c : value) {
    switch (c) {
      case '\\': out += "\\\\"; break;
      case '"': out += "\\\""; break;
      case '\n': out += "\\n"; break;
      default: out.push_back(c); break;
    }
  }
  return out;
}

std::string Statistics::prometheus_text() const {
  const StatisticsSnapshot snapshot = this->snapshot();
  std::ostringstream out;

  out << "# HELP mtdd_build_info Build information.\n";
  out << "# TYPE mtdd_build_info gauge\n";
  out << "mtdd_build_info{version=\""
      << escape_label(snapshot.build_version) << "\"} 1\n";
  append_metric(out, "mtdd_uptime_seconds", "", snapshot.uptime_seconds);
  append_metric(out, "mtdd_connections_active", "", snapshot.connections_active);
  uint64_t client_extra_fds = 0;
  {
    const std::lock_guard lock{impl_->client_extra_fd_mutex};
    if (impl_->client_extra_fd_counter) client_extra_fds = impl_->client_extra_fd_counter();
  }
  append_metric(out, "mtdd_client_slot_extra_fds", "", client_extra_fds);
  out << "# HELP mtdd_unique_ips_active Online unique client IPs (IPv6 as /64) "
         "whose connections moved at least mtdd_unique_ips_min_bytes of payload.\n";
  out << "# TYPE mtdd_unique_ips_active gauge\n";
  append_metric(out, "mtdd_unique_ips_active", "", snapshot.qualified_unique_ips);
  out << "# HELP mtdd_unique_ips_seen Online unique client IPs (IPv6 as /64) "
         "counted at authenticated handshake, before any traffic.\n";
  out << "# TYPE mtdd_unique_ips_seen gauge\n";
  append_metric(out, "mtdd_unique_ips_seen", "", snapshot.active_unique_ips);
  out << "# HELP mtdd_unique_ips_min_bytes Payload bytes (c2s+s2c) a connection "
         "must move before its IP counts as active.\n";
  out << "# TYPE mtdd_unique_ips_min_bytes gauge\n";
  append_metric(out, "mtdd_unique_ips_min_bytes", "", snapshot.unique_ip_min_bytes);
  const auto& history = snapshot.unique_ip_history;
  append_metric(out, "mtdd_unique_ips_estimate", "period=\"hour\"", history.hour);
  append_metric(out, "mtdd_unique_ips_estimate", "period=\"day\"", history.day);
  append_metric(out, "mtdd_unique_ips_estimate", "period=\"week\"", history.week);
  out << "# HELP mtdd_unique_ips_active_estimate HyperLogLog estimate of unique "
         "client IPs that passed the byte threshold in the calendar period.\n";
  out << "# TYPE mtdd_unique_ips_active_estimate gauge\n";
  append_metric(out, "mtdd_unique_ips_active_estimate", "period=\"hour\"",
                history.hour_active);
  append_metric(out, "mtdd_unique_ips_active_estimate", "period=\"day\"",
                history.day_active);
  append_metric(out, "mtdd_unique_ips_active_estimate", "period=\"week\"",
                history.week_active);
  append_metric(out, "mtdd_unique_ips_period_start_seconds", "period=\"hour\"",
                static_cast<uint64_t>(history.hour_started_at));
  append_metric(out, "mtdd_unique_ips_period_start_seconds", "period=\"day\"",
                static_cast<uint64_t>(history.day_started_at));
  append_metric(out, "mtdd_unique_ips_period_start_seconds", "period=\"week\"",
                static_cast<uint64_t>(history.week_started_at));
  append_metric(out, "mtdd_unique_ips_collection_started_seconds", "",
                static_cast<uint64_t>(history.collection_started_at));
  append_metric(out, "mtdd_unique_ips_checkpoint_failures_total", "",
                history.persistence_failures);
  append_metric(out, "mtdd_unique_ips_observation_failures_total", "",
                snapshot.ip_history_observation_failures);
  append_metric(out, "mtdd_quota_checkpoint_failures_total", "", snapshot.quota_checkpoint_failures);
  append_metric(out, "mtdd_metadata_refresh_failures_total", "", snapshot.metadata_refresh_failures);
  append_metric(out, "mtdd_metadata_ipv6_failures_total", "", snapshot.metadata_ipv6_failures);
  append_metric(out, "mtdd_connections_accepted_total", "",
                snapshot.connections_accepted_total);
  for (const auto& [reason, value] : snapshot.rejected_by_reason) {
    append_metric(out, "mtdd_connections_rejected_total",
                  "reason=\"" + escape_label(reason) + "\"", value);
  }
  for (const auto& [result, value] : snapshot.handshakes_by_result) {
    append_metric(out, "mtdd_handshakes_total",
                  "result=\"" + escape_label(result) + "\"", value);
  }
  for (const auto& [result, value] : snapshot.web_tls_by_result) {
    append_metric(out, "mtdd_web_tls_handshakes_total",
                  "result=\"" + escape_label(result) + "\"", value);
  }
  for (const auto& [result, value] : snapshot.own_tls_by_result) {
    append_metric(out, "mtdd_own_tls_handshakes_total",
                  "result=\"" + escape_label(result) + "\"", value);
  }
  for (const auto& [side, buckets] : snapshot.hello_clock_skew_total) {
    for (const auto& [bucket, value] : buckets) {
      append_metric(out, "mtdd_handshake_clock_skew_total",
                    "client_clock=\"" + escape_label(side) + "\",skew=\"" +
                        escape_label(bucket) + "\"",
                    value);
    }
  }
  for (const auto& [bucket, value] : snapshot.server_hello_auto_delay_total) {
    append_metric(out, "mtdd_server_hello_auto_delay_total",
                  "delay=\"" + escape_label(bucket) + "\"", value);
  }
  append_metric(out, "mtdd_server_hello_auto_delay_us_total", "",
                snapshot.server_hello_auto_delay_us_total);
  append_metric(out, "mtdd_hello_paced_total", "result=\"delayed\"", snapshot.hello_paced_total);
  append_metric(out, "mtdd_hello_paced_total", "result=\"dropped\"", snapshot.hello_paced_dropped_total);
  for (const auto& entry : server_timings()) {
    const std::string domain = "domain=\"" + escape_label(entry.domain) + "\"";
    if (entry.flight_records != 0) {
      append_metric(out, "mtdd_masking_server_flight_records", domain, entry.flight_records);
    }
    if (entry.samples == 0) continue;
    append_metric(out, "mtdd_masking_server_processing_us", domain + ",quantile=\"0.25\"",
                  entry.low_us);
    append_metric(out, "mtdd_masking_server_processing_us", domain + ",quantile=\"0.5\"",
                  entry.median_us);
    append_metric(out, "mtdd_masking_server_processing_us", domain + ",quantile=\"0.75\"",
                  entry.high_us);
    append_metric(out, "mtdd_masking_server_processing_samples", domain, entry.samples);
  }
  out << "# HELP mtdd_user_quota_used_bytes Payload bytes (c2s+s2c) counted "
         "against the user's data quota since the last quota reset.\n";
  out << "# TYPE mtdd_user_quota_used_bytes gauge\n";
  for (const auto& [name, metrics] : snapshot.users) {
    const std::string label = "user=\"" + escape_label(name) + "\"";
    append_metric(out, "mtdd_user_quota_used_bytes", label,
                  metrics.quota_used_bytes);
  }
  out << "# HELP mtdd_user_me_output_total ME output queue-limit rejections, the subset "
         "while rate-paused downstream, and boosted scheduled writes accepting more than 64 KiB.\n";
  out << "# TYPE mtdd_user_me_output_total counter\n";
  for (const auto& [name, metrics] : snapshot.users) {
    const std::string label = "user=\"" + escape_label(name) + "\"";
    for (std::size_t event = 0; event < kUserMeOutputEvents; ++event) {
      append_metric(out, "mtdd_user_me_output_total",
                    label + ",event=\"" + kUserMeOutputLabels[event] + "\"",
                    metrics.me_output_events[event]);
    }
  }
  for (const auto& [name, metrics] : snapshot.users) {
    const std::string label = "user=\"" + escape_label(name) + "\"";
    append_metric(out, "mtdd_user_connections_active", label,
                  metrics.active_connections);
    append_metric(out, "mtdd_user_unique_ips_active", label,
                  metrics.unique_ips_qualified);
    append_metric(out, "mtdd_user_unique_ips_seen", label,
                  metrics.unique_ips_active);
    append_metric(out, "mtdd_user_devices", label, metrics.devices);
    append_metric(out, "mtdd_user_devices_connected", label, metrics.devices_connected);
    // Rate shaping gauges only for users with an active limited connection.
    if (metrics.rate_active_connections > 0) {
      append_metric(out, "mtdd_user_rate_active_connections", label,
                    static_cast<uint64_t>(metrics.rate_active_connections));
      append_metric(out, "mtdd_user_rate_heavy_connections", label + ",direction=\"c2s\"",
                    static_cast<uint64_t>(metrics.rate_heavy_connections[0]));
      append_metric(out, "mtdd_user_rate_heavy_connections", label + ",direction=\"s2c\"",
                    static_cast<uint64_t>(metrics.rate_heavy_connections[1]));
      append_metric(out, "mtdd_user_rate_share_bytes_per_second",
                    label + ",direction=\"c2s\"", metrics.rate_share_bytes_per_sec[0]);
      append_metric(out, "mtdd_user_rate_share_bytes_per_second",
                    label + ",direction=\"s2c\"", metrics.rate_share_bytes_per_sec[1]);
    }
    append_metric(out, "mtdd_user_payload_bytes_received_total",
                  label + ",direction=\"c2s\"", metrics.payload_c2s_bytes);
    append_metric(out, "mtdd_user_payload_bytes_received_total",
                  label + ",direction=\"s2c\"", metrics.payload_s2c_bytes);
  }
  for (size_t i = 0; i < kBufferStateCount; ++i) {
    append_metric(out, "mtdd_buffer_bytes",
                  std::string("state=\"") + kBufferLabels[i] + "\"",
                  snapshot.buffer_bytes[i]);
  }
  {
    static constexpr std::array<const char*, kRelayCloseReasons> kNames{
        "other",   "client_eof",   "client_error", "client_timeout", "idle_timeout",
        "me_lost", "backpressure", "remote_close", "revoked",        "shutdown",
        "device_limit", "max_age"};
    for (std::size_t index = 0; index < kRelayCloseReasons; ++index) {
      append_metric(out, "mtdd_relay_closes_total",
                    std::string("reason=\"") + kNames[index] + "\"",
                    snapshot.relay_closes_total[index]);
    }
  }
  for (std::size_t index = 0; index < kSuspectSignals; ++index) {
    append_metric(out, "mtdd_suspect_events_total",
                  std::string("signal=\"") + to_string(static_cast<SuspectSignal>(index)) + "\"",
                  snapshot.suspect_events_total[index]);
  }
  append_metric(out, "mtdd_suspect_shadow_bans_total", "", snapshot.suspect_shadow_bans_total);
  if (const auto web = web_stats()) {
    append_metric(out, "mtdd_web_bridge_pages_total", "", web->bridge_pages);
    append_metric(out, "mtdd_web_sessions_created_total", "", web->sessions_created);
    append_metric(out, "mtdd_web_queue_bytes", "", web->queue_bytes);
    append_metric(out, "mtdd_web_sessions", "carrier=\"websocket\"", web->sessions_websocket);
    append_metric(out, "mtdd_web_sessions", "carrier=\"webrtc\"", web->sessions_webrtc);
    append_metric(out, "mtdd_web_sessions", "carrier=\"https\"",
                  web->sessions_live - std::min(web->sessions_live, web->sessions_websocket + web->sessions_webrtc));
    append_metric(out, "mtdd_web_streams", "", web->streams_live);
    append_metric(out, "mtdd_web_streams_refused_total", "", web->stream_refused);
    append_metric(out, "mtdd_web_decoy_requests_total", "", web->decoy_requests);
    append_metric(out, "mtdd_web_local_404_total", "", web->local_404);
    append_metric(out, "mtdd_web_ws_resumes_total", "", web->ws_resumes);
    append_metric(out, "mtdd_web_ws_rotations_total", "", web->ws_rotations);
    append_metric(out, "mtdd_web_https_resumes_total", "", web->https_resumes);
    append_metric(out, "mtdd_web_https_returns_total", "", web->https_returns);
    append_metric(out, "mtdd_web_native_tls_total", "", web->native_tls);
    append_metric(out, "mtdd_web_h2_connections_total", "", web->h2_connections);
    append_metric(out, "mtdd_web_h2_connections", "", web->h2_live);
    append_metric(out, "mtdd_web_websockets_total", "via=\"http1\"", web->websockets_h1);
    append_metric(out, "mtdd_web_websockets_total", "via=\"h2\"", web->websockets_h2);
    append_metric(out, "mtdd_web_websockets_h2", "", web->websockets_h2_live);
    append_metric(out, "mtdd_web_rtc_offers_total", "", web->rtc_offers);
    append_metric(out, "mtdd_web_rtc_established_total", "", web->rtc_established);
    append_metric(out, "mtdd_web_rtc_fallbacks_total", "", web->rtc_fallbacks);
    append_metric(out, "mtdd_web_rtc_returns_total", "", web->rtc_returns);
    append_metric(out, "mtdd_web_rtc_path_moves_total", "", web->rtc_path_moves);
    // Group histograms by metric name (preserving first-seen order) so each
    // metric emits a single # TYPE line and contiguous samples.
    const auto append_histograms = [&out](const std::vector<WebStats::Histogram>& histograms) {
      std::vector<std::string_view> metric_order;
      std::unordered_map<std::string_view, std::vector<const WebStats::Histogram*>> grouped;
      for (const auto& h : histograms) {
        auto [it, inserted] = grouped.emplace(h.name, std::vector<const WebStats::Histogram*>{});
        if (inserted) metric_order.push_back(h.name);
        it->second.push_back(&h);
      }
      for (const std::string_view metric_name : metric_order) {
        out << "# TYPE " << metric_name << " histogram\n";
        for (const WebStats::Histogram* hp : grouped[metric_name]) {
          const auto& h = *hp;
          const double scale = h.scale > 0.0 ? h.scale : 1.0;
          const std::string reason = (h.label.empty() ? std::string("reason") : h.label) + "=\"" +
                                     escape_label(h.reason) + "\"";
          uint64_t total = 0;
          for (std::size_t i = 0; i < h.counts.size(); ++i) {
            total += h.counts[i];
            std::ostringstream le;
            if (i < h.bounds.size()) le << static_cast<double>(h.bounds[i]) / scale;
            else le << "+Inf";
            append_metric(out, h.name + "_bucket", reason + ",le=\"" + le.str() + "\"", total);
          }
          out << h.name << "_sum{" << reason << "} " << static_cast<double>(h.sum) / scale << '\n';
          append_metric(out, h.name + "_count", reason, total);
        }
      }
    };
    // Labelled WebRTC series only where it runs (rtc_paths lists its ports).
    if (!web->rtc_paths.empty()) {
      // "api.embed" -> api="...",embed="..."
      const auto kind = [](const std::string& name) {
        const auto dot = name.find('.');
        const std::string_view api =
            dot == std::string::npos ? std::string_view(name) : std::string_view(name).substr(0, dot);
        const std::string_view embed =
            dot == std::string::npos ? std::string_view{} : std::string_view(name).substr(dot + 1);
        return "api=\"" + escape_label(api) + "\",embed=\"" + escape_label(embed) + "\"";
      };
      for (const auto& [name, count] : web->rtc_bridges)
        append_metric(out, "mtdd_web_rtc_bridges_total", kind(name), count);
      for (const auto& [name, count] : web->rtc_bridges_live)
        append_metric(out, "mtdd_web_rtc_bridge_sessions", kind(name), count);
      for (const auto& [name, count] : web->rtc_channels_live)
        append_metric(out, "mtdd_web_rtc_channel_sessions", kind(name), count);
      for (const auto& [name, count] : web->rtc_bridge_ends) {
        const auto dot = name.find('.');
        const std::string_view bridge =
            dot == std::string::npos ? std::string_view(name) : std::string_view(name).substr(0, dot);
        const std::string_view server =
            dot == std::string::npos ? std::string_view{} : std::string_view(name).substr(dot + 1);
        append_metric(out, "mtdd_web_rtc_bridge_ends_total",
                      "bridge=\"" + escape_label(bridge) + "\",server=\"" + escape_label(server) + "\"", count);
      }
      for (const auto& [reason, count] : web->rtc_setup_failures)
        append_metric(out, "mtdd_web_rtc_setup_failures_total",
                      "reason=\"" + escape_label(reason) + "\"", count);
      for (const auto& [reason, count] : web->rtc_ends)
        append_metric(out, "mtdd_web_rtc_ends_total",
                      "reason=\"" + escape_label(reason) + "\"", count);
      for (const auto& [port, count] : web->rtc_paths)
        append_metric(out, "mtdd_web_rtc_paths_total",
                      "port=\"" + escape_label(port) + "\"", count);
      append_histograms(web->rtc_histograms);
    }
    append_metric(out, "mtdd_web_stalled_total", "", web->stalled);
    append_metric(out, "mtdd_web_stripe_sockets_total", "", web->stripe_sockets);
    append_metric(out, "mtdd_web_stripe_retired_total", "", web->stripe_retired);
    append_metric(out, "mtdd_web_stripe_frozen_total", "", web->stripe_frozen);
    append_metric(out, "mtdd_web_session_shells", "", web->shells_live);
    append_metric(out, "mtdd_web_session_shells_total", "", web->shells_entered);
    for (const auto& [carrier, count] : web->shell_returns) {
      append_metric(out, "mtdd_web_session_shell_returns_total",
                    "carrier=\"" + escape_label(carrier) + "\"", count);
    }
    for (const auto& [reason, count] : web->shell_ends) {
      append_metric(out, "mtdd_web_session_shell_ends_total",
                    "reason=\"" + escape_label(reason) + "\"", count);
    }
    for (const auto& [reason, count] : web->session_ends) {
      append_metric(out, "mtdd_web_session_ends_total",
                    "reason=\"" + escape_label(reason) + "\"", count);
    }
    for (const auto& [cause, count] : web->ws_errors) {
      append_metric(out, "mtdd_web_ws_errors_total",
                    "cause=\"" + escape_label(cause) + "\"", count);
    }
    for (const auto& [request, count] : web->session_gone) {
      append_metric(out, "mtdd_web_session_gone_total",
                    "request=\"" + escape_label(request) + "\"", count);
    }
    for (const auto& gone : web->session_gone_origin) {
      append_metric(out, "mtdd_web_session_gone_origin_total",
                    "request=\"" + escape_label(gone.request) + "\",origin=\"" + escape_label(gone.origin) +
                        "\",tombstone=\"" + escape_label(gone.tombstone) + "\"",
                    gone.count);
    }
    for (const auto& resume : web->resumes) {
      append_metric(out, "mtdd_web_resumes_total",
                    "carrier=\"" + escape_label(resume.carrier) + "\",why=\"" + escape_label(resume.why) + "\"",
                    resume.count);
    }
    for (const auto& [reason, count] : web->local_404_reasons) {
      append_metric(out, "mtdd_web_local_404_reasons_total",
                    "reason=\"" + escape_label(reason) + "\"", count);
    }
    append_histograms(web->histograms);
  }
  // JA4 fingerprints stay in GET /v1/ja4: only aggregates here, never a
  // fingerprint label (a scanner can mint unlimited distinct values).
  append_metric(out, "mtdd_ja4_fingerprints", "", impl_->ja4.size());
  append_metric(out, "mtdd_ja4_evictions_total", "", impl_->ja4.evictions());
  append_metric(out, "mtdd_ja4_unsampled_total", "", impl_->ja4.unsampled());
  {
    // Current suspects grouped by how many distinct signals they matched.
    std::array<uint64_t, kSuspectSignals + 1> by_matches{};
    for (const auto& entry : suspects()) {
      by_matches[std::min<size_t>(entry.matches, kSuspectSignals)] += 1;
    }
    for (size_t m = 1; m <= kSuspectSignals; ++m) {
      append_metric(out, "mtdd_suspects", "matches=\"" + std::to_string(m) + "\"", by_matches[m]);
    }
  }

  append_metric(out, "mtdd_media_throttled_total", "", snapshot.media_throttled_total);
  append_metric(out, "mtdd_media_upload_throttled_total", "",
                snapshot.media_upload_throttled_total);
  {
    static constexpr std::array<std::string_view, 2> kShapingClasses{
        "class=\"media_upload\"", "class=\"media_download\""};
    out << "# HELP mtdd_shaping_limit_bytes_per_second Configured media shaping "
           "rate per class and scope (user, total), bytes/s; 0 = unlimited.\n";
    out << "# TYPE mtdd_shaping_limit_bytes_per_second gauge\n";
    for (size_t index = 0; index < snapshot.shaping.size(); ++index) {
      const auto& entry = snapshot.shaping[index];
      const std::string label(kShapingClasses[index]);
      append_metric(out, "mtdd_shaping_limit_bytes_per_second", label + ",scope=\"user\"",
                    entry.user_rate_bytes_per_sec);
      append_metric(out, "mtdd_shaping_limit_bytes_per_second", label + ",scope=\"total\"",
                    entry.total_rate_bytes_per_sec);
    }
    out << "# HELP mtdd_shaping_burst_bytes Media shaping burst per class; "
           "0 = one second of the share.\n";
    out << "# TYPE mtdd_shaping_burst_bytes gauge\n";
    for (size_t index = 0; index < snapshot.shaping.size(); ++index) {
      append_metric(out, "mtdd_shaping_burst_bytes", kShapingClasses[index],
                    snapshot.shaping[index].burst_bytes);
    }
    out << "# HELP mtdd_shaping_active_users Users with an active rate-limited "
           "connection in the media shaping class.\n";
    out << "# TYPE mtdd_shaping_active_users gauge\n";
    for (size_t index = 0; index < snapshot.shaping.size(); ++index) {
      append_metric(
          out, "mtdd_shaping_active_users", kShapingClasses[index],
          static_cast<uint64_t>(std::max<int64_t>(snapshot.shaping[index].active_users, 0)));
    }
    out << "# HELP mtdd_shaping_heavy_users Users with a connection held at its "
           "share in the media shaping class.\n";
    out << "# TYPE mtdd_shaping_heavy_users gauge\n";
    for (size_t index = 0; index < snapshot.shaping.size(); ++index) {
      append_metric(
          out, "mtdd_shaping_heavy_users", kShapingClasses[index],
          static_cast<uint64_t>(std::max<int64_t>(snapshot.shaping[index].heavy_users, 0)));
    }
    out << "# HELP mtdd_shaping_light_bytes_per_second Last-second payload of the "
           "class's connections below their share (left over for heavy ones).\n";
    out << "# TYPE mtdd_shaping_light_bytes_per_second gauge\n";
    for (size_t index = 0; index < snapshot.shaping.size(); ++index) {
      append_metric(out, "mtdd_shaping_light_bytes_per_second", kShapingClasses[index],
                    snapshot.shaping[index].light_bytes_per_sec);
    }
  }
  if (snapshot.backpressure_c2s_total != 0) {
    append_metric(out, "mtdd_backpressure_events_total", "direction=\"c2s\"",
                  snapshot.backpressure_c2s_total);
  }
  if (snapshot.backpressure_s2c_total != 0) {
    append_metric(out, "mtdd_backpressure_events_total", "direction=\"s2c\"",
                  snapshot.backpressure_s2c_total);
  }
  for (const auto& [kind, value] : snapshot.budget_refusals) {
    append_metric(out, "mtdd_buffer_budget_refusals_total",
                  "kind=\"" + escape_label(kind) + "\"", value);
  }
  append_metric(out, "mtdd_replay_cache_entries",
                "", snapshot.replay_cache_entries);
  append_metric(out, "mtdd_replay_cache_evicted_total", "", snapshot.replay_cache_evicted_total);
  append_metric(out, "mtdd_handshake_throttled_total", "", snapshot.hello_throttled_total);
  append_metric(out, "mtdd_handshake_throttled_scans_total", "",
                snapshot.hello_throttled_scans_total);
  for (size_t i = 0; i < kRevokedReasons; ++i) {
    append_metric(out, "mtdd_handshake_revoked_total",
                  std::string("reason=\"") + to_string(static_cast<RevokedReason>(i)) + "\"",
                  snapshot.hello_revoked_total[i]);
  }
  append_metric(out, "mtdd_handshake_hmac_attempts_total", "",
                snapshot.hello_hmac_attempts_total);

  for (size_t r = 0; r < kApiRouteCount; ++r) {
    for (size_t m = 0; m < kApiMethodCount; ++m) {
      for (size_t s = 0; s < kApiStatusCount; ++s) {
        const uint64_t value =
            impl_->api_cells[(r * kApiMethodCount + m) * kApiStatusCount + s]
                .load(std::memory_order_relaxed);
        if (value == 0) continue;
        std::string labels = "route=\"";
        labels += kApiRouteLabels[r];
        labels += "\",method=\"";
        labels += kApiMethodLabels[m];
        labels += "\",status=\"";
        labels += kApiStatusLabels[s];
        labels += "\"";
        append_metric(out, "mtdd_api_requests_total", labels, value);
      }
    }
  }

  out << "# HELP mtdd_me_output_limit_rejected_total ME relay staging limit rejections by first "
         "failed check and signed DC.\n";
  out << "# TYPE mtdd_me_output_limit_rejected_total counter\n";
  for (const char* dc : kMeLabels) {
    const auto found = snapshot.me_dcs.find(dc);
    if (found == snapshot.me_dcs.end()) continue;
    const auto& me = found->second;
    if (!me_output_present(me)) continue;
    const std::string dc_label = std::string("dc=\"") + dc + "\"";
    for (std::size_t reason = 0; reason < kMeOutputLimitReasons; ++reason) {
      append_metric(out, "mtdd_me_output_limit_rejected_total",
                    dc_label + ",reason=\"" + kMeOutputLimitLabels[reason] + "\"",
                    me.output_limit_reasons[reason]);
    }
  }

  out << "# HELP mtdd_me_output_extension_total ME relay bursts granted extra staging and "
         "extended bursts fully written to the socket.\n";
  out << "# TYPE mtdd_me_output_extension_total counter\n";
  out << "# HELP mtdd_me_lost_relay_closes_total Relay sessions closed after ME loss.\n";
  out << "# TYPE mtdd_me_lost_relay_closes_total counter\n";
  for (size_t i = 0; i < kMeSlotCount; ++i) {
    const auto found = snapshot.me_dcs.find(kMeLabels[i]);
    if (found == snapshot.me_dcs.end()) continue;
    const MeDcSnapshot& me = found->second;
    const std::string dc_label = std::string("dc=\"") + kMeLabels[i] + "\"";
    for (std::size_t cause = 0; cause < kMeLostCauses; ++cause) {
      append_metric(out, "mtdd_me_lost_relay_closes_total",
                    dc_label + ",cause=\"" + kMeLostLabels[cause] + "\"",
                    me.relay_closes_by_cause[cause]);
    }
    append_metric(out, "mtdd_me_connected", dc_label, me.connected ? 1 : 0);
    // ME sockets across every reactor's pool: the historical meaning of this
    // series (under `workers` it counted ME connections, not reactors). With N
    // reactors and `me_connections_per_dc` M this is N*M while the pool is full.
    append_metric(out, "mtdd_me_connections", dc_label, me.connections);
    // Reactors that currently hold a ready ME connection for this DC. This is a
    // topology gauge, not a connection count; it used to be published under
    // `mtdd_me_connections` between workers and melife.
    append_metric(out, "mtdd_me_ready_reactors", dc_label,
                  me.reactors_connected);
    // Deprecated alias of mtdd_me_connections, kept for dashboards written
    // against the intermediate pool-split naming.
    append_metric(out, "mtdd_me_pool_connections", dc_label, me.connections);
    append_metric(out, "mtdd_me_pool_ready", dc_label, me.ready_connections);
    append_metric(out, "mtdd_me_pool_target", dc_label, me.pool_target);
    append_metric(out, "mtdd_me_bound_clients", dc_label, me.bound_clients);
    append_metric(out, "mtdd_me_waiting_clients", dc_label, me.waiting_clients);
    constexpr auto& names = kMeEventLabels;
    static_assert(names.size() == kMeEventCount);
    for (size_t j = 0; j < names.size(); ++j) {
      if (me.events[j] != 0)
        append_metric(out, "mtdd_me_events_total", dc_label + ",event=\"" + names[j] + "\"",
                      me.events[j]);
    }
    append_metric(out, "mtdd_me_scale_up_total", dc_label, me.scale_up_total);
    append_metric(out, "mtdd_me_scale_down_total", dc_label, me.scale_down_total);
    append_metric(out, "mtdd_me_creation_failures_total", dc_label, me.creation_failures_total);
    // Process-wide writer slots the me_connections_per_dc_total cap counts,
    // and the dials it refused (at most one per pool per second).
    append_metric(out, "mtdd_me_writer_slots", dc_label, me.writer_slots);
    append_metric(out, "mtdd_me_writer_cap_refusals_total", dc_label,
                  me.writer_cap_refusals_total);
    if (me.family_fallbacks_total != 0) {
      append_metric(out, "mtdd_me_family_fallbacks_total", dc_label,
                    me.family_fallbacks_total);
    }
    if (me.pings_sent_total != 0) {
      append_metric(out, "mtdd_me_pings_total",
                    dc_label + ",result=\"sent\"", me.pings_sent_total);
    }
    if (me.pongs_received_total != 0) {
      append_metric(out, "mtdd_me_pings_total",
                    dc_label + ",result=\"pong\"", me.pongs_received_total);
    }
    if (me.ping_timeouts_total != 0) {
      append_metric(out, "mtdd_me_pings_total",
                    dc_label + ",result=\"timeout\"", me.ping_timeouts_total);
    }
    if (me.ping_stalls_total != 0) {
      append_metric(out, "mtdd_me_pings_total",
                    dc_label + ",result=\"stalled\"", me.ping_stalls_total);
    }
    if (me.pongs_received_total != 0 && me.ping_rtt_valid) {
      append_metric(out, "mtdd_me_ping_rtt_us", dc_label, me.ping_rtt_us);
    }
    if (me.reconnects_total != 0) {
      append_metric(out, "mtdd_me_reconnects_total", dc_label,
                    me.reconnects_total);
    }
    const std::pair<const char*, uint64_t> requests[] = {
        {"success", me.requests_success},
        {"failure", me.requests_failure},
        {"timeout", me.requests_timeout},
    };
    for (const auto& [result, value] : requests) {
      if (value == 0) continue;
      append_metric(out, "mtdd_me_requests_total",
                    dc_label + ",result=\"" + result + "\"", value);
    }
    append_metric(out, "mtdd_me_ready_queue_depth", dc_label,
                  me.ready_queue_depth);
    append_metric(out, "mtdd_me_ready_queue_clients", dc_label,
                  me.ready_queue_clients);
    append_metric(out, "mtdd_me_frames_queued_bytes", dc_label,
                  me.frames_queued_bytes);
    append_metric(out, "mtdd_me_out_queued_bytes", dc_label,
                  me.out_queued_bytes);
    // Answer counters are the only delivery claim; queue gauges are not.
    // Export a baseline on active DCs before the first event. A sparse
    // counter loses its first increment and can hide a zero-delivery DC.
    const bool answer_baseline = me.connections != 0 || me.proxy_ans_received_total != 0;
    const std::pair<const char*, uint64_t> answers[] = {
        {"received", me.proxy_ans_received_total},
        {"delivered", me.proxy_ans_delivered_total},
    };
    for (const auto& [result, value] : answers) {
      if (!answer_baseline && value == 0) continue;
      append_metric(out, "mtdd_me_proxy_ans_total",
                    dc_label + ",result=\"" + result + "\"", value);
    }
    if (me_output_present(me)) {
      for (std::size_t event = 0; event < kMeOutputEvents; ++event) {
        append_metric(out, "mtdd_me_output_total",
                      dc_label + ",event=\"" + kMeOutputLabels[event] + "\"",
                      me.output_events[event]);
      }
    }
    if ((kMeLabels[i][0] == '-' && me.connections != 0) ||
        std::ranges::any_of(me.output_extension_events, [](uint64_t total) { return total != 0; })) {
      for (std::size_t event = 0; event < kMeOutputExtensionEvents; ++event) {
        append_metric(out, "mtdd_me_output_extension_total",
                      dc_label + ",event=\"" + kMeOutputExtensionLabels[event] + "\"",
                      me.output_extension_events[event]);
      }
    }
    const bool first_reply_baseline =
        (kMeLabels[i][0] == '-' && me.connections != 0) ||
        std::ranges::any_of(me.first_reply_events, [](uint64_t total) { return total != 0; });
    if (first_reply_baseline) {
      for (std::size_t event = 0; event < kMeFirstReplyEvents; ++event) {
        append_metric(out, "mtdd_me_first_reply_total",
                      dc_label + ",event=\"" + kMeFirstReplyLabels[event] + "\"",
                      me.first_reply_events[event]);
      }
    }
    const std::tuple<const char*, uint64_t, uint64_t> dropped[] = {
        {"unknown_client", me.proxy_ans_dropped_unknown_total, me.proxy_ans_dropped_unknown_bytes},
        {"other", me.proxy_ans_dropped_other_total, me.proxy_ans_dropped_other_bytes},
    };
    for (const auto& [reason, answers_dropped, bytes_dropped] : dropped) {
      if (!answer_baseline && answers_dropped == 0) continue;
      const auto label = dc_label + ",reason=\"" + reason + "\"";
      append_metric(out, "mtdd_me_proxy_ans_dropped_total", label, answers_dropped);
      append_metric(out, "mtdd_me_proxy_ans_dropped_bytes_total", label, bytes_dropped);
    }
    if (me.proxy_ans_seen) {
      append_metric(out, "mtdd_me_last_proxy_ans_age_seconds", dc_label,
                    me.last_proxy_ans_age_seconds);
    }
    // Inbound control constructors accumulated per DC. Counters: a replaced
    // connection folds its mirror into the DC base, so the series is monotone.
    const std::pair<const char*, uint64_t> control[] = {
        {"close_conn", me.control_close_conn},
        {"close_ext", me.control_close_ext},
        {"unknown", me.control_unknown},
        {"malformed", me.control_malformed},
    };
    for (const auto& [kind, value] : control) {
      if (value == 0) continue;
      append_metric(out, "mtdd_me_control_frames",
                    dc_label + ",type=\"" + kind + "\"", value);
    }
    if (me.rx_bytes_total != 0) {
      append_metric(out, "mtdd_me_rx_bytes_total", dc_label,
                    me.rx_bytes_total);
    }
    if (me.tx_bytes_total != 0) {
      append_metric(out, "mtdd_me_tx_bytes_total", dc_label,
                    me.tx_bytes_total);
    }
    append_metric(out, "mtdd_direct_active", dc_label, me.direct_active);
    if (me.direct_accepted_total != 0) {
      append_metric(out, "mtdd_direct_accepted_total", dc_label,
                    me.direct_accepted_total);
    }
    if (me.direct_connect_fail_total != 0) {
      append_metric(out, "mtdd_direct_connect_fail_total", dc_label,
                    me.direct_connect_fail_total);
    }
    if (me.direct_rx_bytes_total != 0) {
      append_metric(out, "mtdd_direct_rx_bytes_total", dc_label,
                    me.direct_rx_bytes_total);
    }
    if (me.direct_tx_bytes_total != 0) {
      append_metric(out, "mtdd_direct_tx_bytes_total", dc_label,
                    me.direct_tx_bytes_total);
    }
    if (me.direct_budget_pauses_total != 0) {
      append_metric(out, "mtdd_direct_budget_pauses_total", dc_label,
                    me.direct_budget_pauses_total);
    }
  }
  // Per-worker diagnostics. These are not alternatives to the summed gauges:
  // the aggregate can hide one reactor at its local budget limit. Worker and DC
  // labels are fixed; no addresses, client ids or payloads are exposed.
  for (size_t w = 0; w < snapshot.workers.size(); ++w) {
    const WorkerSnapshot& worker = snapshot.workers[w];
    const std::string label = worker_label(w);
    append_metric(out, "mtdd_worker_epoll_wait_total", label, worker.loop.epoll_wait);
    append_metric(out, "mtdd_worker_epoll_zero_timeout_total", label, worker.loop.epoll_zero_timeout);
    append_metric(out, "mtdd_worker_epoll_no_progress_total", label, worker.loop.epoll_no_progress);
    append_metric(out, "mtdd_worker_epoll_ctl_errors_total", label, worker.loop.epoll_ctl_errors);
    append_metric(out, "mtdd_worker_rate_resume_scanned_total", label, worker.loop.rate_resume_scanned);
    append_metric(out, "mtdd_worker_rate_paused_clients", label, worker.loop.rate_paused_clients);
    out << "mtdd_worker_loop_lag_seconds{" << label << "} "
        << static_cast<double>(worker.housekeeping_lateness_ms) / 1000.0 << '\n';
    append_metric(out, "mtdd_worker_budget_used_bytes", label,
                  worker.budget_used_bytes);
    append_metric(out, "mtdd_worker_budget_limit_bytes", label,
                  worker.budget_limit_bytes);
    append_metric(out, "mtdd_worker_active_clients", label,
                  worker.active_clients);
    append_metric(out, "mtdd_worker_handshakes_pending", label,
                  worker.handshakes_pending);
    if (worker.heartbeat_seen) {
      append_metric(out, "mtdd_worker_heartbeat_age_ms", label,
                    worker.heartbeat_age_ms);
    }
    append_metric(out, "mtdd_worker_housekeeping_lateness_ms", label,
                  worker.housekeeping_lateness_ms);
    append_metric(out, "mtdd_worker_housekeeping_lateness_max_ms", label,
                  worker.housekeeping_lateness_max_ms);
    for (size_t i = 0; i < kMeSlotCount; ++i) {
      const auto found = worker.me_dcs.find(kMeLabels[i]);
      if (found == worker.me_dcs.end()) continue;
      const MeWorkerSnapshot& me = found->second;
      const std::string me_label =
          label + ",dc=\"" + kMeLabels[i] + "\"";
      append_metric(out, "mtdd_worker_me_connections", me_label,
                    me.connections);
      append_metric(out, "mtdd_worker_me_ready", me_label,
                    me.ready_connections);
      // Actual epoll read interest of this reactor's ME sockets, not a
      // derived expectation: a paused read is absent from the mask.
      append_metric(out, "mtdd_worker_me_read_armed", me_label,
                    me.read_armed_connections);
      append_metric(out, "mtdd_worker_me_budget_paused", me_label,
                    me.budget_paused_connections);
      append_metric(out, "mtdd_worker_me_paused_bound_clients", me_label,
                    me.bound_clients_on_paused);
      append_metric(out, "mtdd_worker_me_budget_pauses_total", me_label,
                    me.budget_pauses_total);
      append_metric(out, "mtdd_worker_me_budget_resumes_total", me_label,
                    me.budget_resumes_total);
      append_metric(out, "mtdd_worker_me_pause_current_ms", me_label,
                    me.current_pause_age_ms);
      append_metric(out, "mtdd_worker_me_pause_max_ms", me_label,
                    me.max_pause_age_ms);
      append_metric(out, "mtdd_worker_me_worst_writer_rtt_us", me_label,
                    me.worst_writer_rtt_us);
      append_metric(out, "mtdd_worker_me_slow_writers", me_label,
                    me.slow_writers);
      append_metric(out, "mtdd_worker_me_slow_evictions_total", me_label,
                    me.slow_evictions_total);
    }
  }
  append_metric(out, "mtdd_me_pending_buffer_bytes", "",
                snapshot.me_pending_buffer_bytes);
  append_metric(out, "mtdd_buffer_budget_bytes", "",
                snapshot.buffer_budget_used);
  append_metric(out, "mtdd_handshakes_pending", "",
                snapshot.handshakes_pending);
  append_metric(out, "mtdd_client_pool_objects", "",
                snapshot.client_pool_objects);
  append_metric(out, "mtdd_client_allocations_total", "",
                snapshot.client_allocations_total);
  append_metric(out, "mtdd_client_reuses_total", "",
                snapshot.client_reuses_total);
  return out.str();
}

}  // namespace mtdd::control
