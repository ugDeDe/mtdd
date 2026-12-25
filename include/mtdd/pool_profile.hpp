// Pool profiles: sets of users served on behalf of an external pool
// controller (GET/POST/DELETE /v1/pool). One controller may run several
// pools (separate domains, ad rotation and statistics) on the same server:
// each pool is a named profile, a user belongs to at most one of them.
//
// - Weighted ad tags. Every new connection of a pool user gets one tag of the
//   list by smooth weighted round-robin, so over many connections each tag's
//   share equals its weight share. The tag is fixed for the connection's
//   lifetime and is not bound to the client: a reconnect takes the next turn.
//   Without tags, users keep their own (or the global) tag.
// - A unique-IP history of the pool users only, hashed with a key shared by
//   the whole pool, so registers of several processes merge by element-wise
//   max (GET /v1/pool/hll) without counting one IP twice.
//
// Thread-safe. acquire()/release() run once per connection, observe() once per
// handshake or threshold crossing, never per relayed packet.
#pragma once

#include <mtdd/ip_history.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <map>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <nlohmann/json.hpp>

namespace mtdd::control {

namespace detail {
struct PoolStringHash {
  using is_transparent = void;
  size_t operator()(std::string_view sv) const noexcept {
    return std::hash<std::string_view>{}(sv);
  }
};
struct PoolStringEqual {
  using is_transparent = void;
  bool operator()(std::string_view a, std::string_view b) const noexcept {
    return a == b;
  }
};
}  // namespace detail

class PoolProfile {
 public:
  static constexpr size_t kMaxTags = 64;
  static constexpr size_t kMaxUsers = 256;
  static constexpr uint32_t kMaxWeight = 1'000'000;

  struct Pick {
    std::array<uint8_t, 16> tag{};
    uint32_t slot{};
    uint64_t generation{};
  };

  // generations — shared counter of PoolProfiles: generations are unique
  // across profiles, so release() can find the profile of a slot.
  explicit PoolProfile(std::atomic<std::uint64_t>* generations = nullptr);
  PoolProfile(const PoolProfile&) = delete;
  PoolProfile& operator=(const PoolProfile&) = delete;

  // Directory-less base path for persistence (Config::unique_ip_stats_path):
  // the profile goes to "<base>.pool.json", the pool history to
  // "<base>.pool". Empty: memory only. Loads a saved profile if present;
  // a broken file is ignored (the controller re-applies the profile).
  void open(const std::filesystem::path& base);

  // Replaces the profile from a PUT body {"users":[..], "hll_key":"64 hex",
  // "ad_tags":[{"ad_tag":"32 hex","weight":N}]}. Returns "" on success or a
  // validation message. A different hll_key restarts the pool history.
  std::string apply(const nlohmann::json& body);
  // Drops the profile (DELETE): no pool tags, no pool history.
  void clear();

  bool member(std::string_view user) const;
  // A tag for a new connection of `user`, or nullopt (not a member or no tags).
  std::optional<Pick> acquire(std::string_view user);
  // The connection that got `pick` closed or left the pool tag.
  void release(uint32_t slot, uint64_t generation) noexcept;
  uint64_t generation() const noexcept;

  // Unique-IP history of the pool users (no-op without a profile or key).
  void observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept;
  // Advances the pool history periods; true when the caller must seed the
  // currently connected pool IPs (see IpHistory::rotate).
  bool rotate(int64_t unix_seconds) noexcept;

  // {"users", "ad_tags":[{ad_tag, weight, assigned, active}], "hll":{...estimates}}
  nlohmann::json view() const;
  // {"hour":{"started_at", "seen":"hex", "active":"hex"}, "day":..., "week":...};
  // null without a pool history.
  nlohmann::json registers() const;

 private:
  friend class PoolProfiles;
  struct Tag {
    std::array<uint8_t, 16> bytes{};
    uint32_t weight{};
    int64_t current{};
    uint64_t assigned{};
    uint64_t active{};
  };

  std::string apply_impl(const nlohmann::json& body, bool persist);
  static std::string validate_body(const nlohmann::json& body,
                                   std::unordered_set<std::string, detail::PoolStringHash, detail::PoolStringEqual>& users,
                                   std::optional<std::array<uint8_t, 32>>& key,
                                   std::vector<Tag>& tags);

  mutable std::mutex io_mutex_;  // serializes open/apply/clear and disk I/O (never held by hot path)
  mutable std::mutex mutex_;     // short in-memory state lock only; never held across disk I/O or IpHistory lifecycle
  std::unordered_set<std::string, detail::PoolStringHash, detail::PoolStringEqual> users_;
  std::vector<Tag> tags_;
  std::optional<std::array<uint8_t, 32>> key_;
  std::shared_ptr<IpHistory> history_;
  std::atomic<std::uint64_t> own_generations_{0};
  std::atomic<std::uint64_t>* generations_;
  std::atomic<uint64_t> generation_{0};
  std::filesystem::path base_;
};

// PoolProfiles — named PoolProfile per pool (POST /v1/pool
// {"profiles":{"<id>":{users, hll_key, ad_tags}}}). The runtime calls it by
// user name: each user is served by the profile that lists it.
class PoolProfiles {
 public:
  static constexpr size_t kMaxProfiles = 32;
  using Pick = PoolProfile::Pick;

  PoolProfiles() = default;
  PoolProfiles(const PoolProfiles&) = delete;
  PoolProfiles& operator=(const PoolProfiles&) = delete;

  // Base path as for PoolProfile: the list of profiles goes to
  // "<base>.pools.json", profile <id> to "<base>.p-<id>.pool.json" and its
  // history to "<base>.p-<id>.pool".
  void open(const std::filesystem::path& base);
  // Replaces the whole set. A profile that is sent again with the same tags
  // keeps its counters and history; a missing one is dropped. All or nothing.
  std::string apply(const nlohmann::json& body);
  void clear();

  bool active() const noexcept { return active_.load(std::memory_order_acquire); }
  bool member(std::string_view user) const;
  std::optional<Pick> acquire(std::string_view user);
  void release(uint32_t slot, uint64_t generation) noexcept;
  // Generation of the user's profile tag list; 0 — not a pool user.
  uint64_t generation(std::string_view user) const noexcept;
  void observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept;
  bool rotate(int64_t unix_seconds) noexcept;

  // {"profiles":{"<id>": PoolProfile::view()}}
  nlohmann::json view() const;
  // {"profiles":{"<id>": PoolProfile::registers()}}; profiles without a key skipped.
  nlohmann::json registers() const;

 private:
  std::shared_ptr<PoolProfile> of(std::string_view user) const;

  mutable std::mutex io_mutex_;  // serializes open/apply/clear and disk I/O
  mutable std::mutex mutex_;     // short in-memory map lock only
  std::map<std::string, std::shared_ptr<PoolProfile>> profiles_;
  std::unordered_map<std::string, std::string, detail::PoolStringHash, detail::PoolStringEqual> owner_;  // user → profile id
  std::atomic<std::uint64_t> generations_{0};
  std::atomic<bool> active_{false};
  std::filesystem::path base_;
};

}  // namespace mtdd::control
