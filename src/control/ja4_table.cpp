// Bounded process-wide JA4 fingerprint table; see Ja4Table in control.hpp.
#include "mtdd/control.hpp"

#include <algorithm>
#include <mutex>
#include <unordered_map>

namespace mtdd::control {

const char* to_string(Ja4Outcome outcome) noexcept {
  switch (outcome) {
    case Ja4Outcome::authenticated: return "authenticated";
    case Ja4Outcome::unauthenticated: return "unauthenticated";
    case Ja4Outcome::throttled: return "throttled";
    case Ja4Outcome::replay: return "replay";
    case Ja4Outcome::clock_skew: return "clock_skew";
  }
  return "unauthenticated";
}

struct SvHash {
  using is_transparent = void;
  size_t operator()(std::string_view sv) const noexcept {
    return std::hash<std::string_view>{}(sv);
  }
  size_t operator()(const std::string& s) const noexcept {
    return std::hash<std::string_view>{}(s);
  }
};

struct SvEqual {
  using is_transparent = void;
  bool operator()(std::string_view a, std::string_view b) const noexcept {
    return a == b;
  }
};

struct Ja4Table::Impl {
  static constexpr unsigned kCountBits = 20;
  static constexpr uint64_t kCountMask = (uint64_t{1} << kCountBits) - 1;
  static constexpr uint64_t kSecMask = (uint64_t{1} << (64 - kCountBits)) - 1;
  static_assert(kFailedPerSecond < kCountMask, "count bitfield must fit budget");

  struct Slot {
    Entry entry;
    uint64_t touched{0};  // recency sequence, the eviction tie-breaker
  };
  explicit Impl(std::size_t cap) : capacity(std::max<std::size_t>(cap, 1)) {
    slots.reserve(capacity);
  }
  const std::size_t capacity;
  mutable std::mutex mutex;
  std::unordered_map<std::string, Slot, SvHash, SvEqual> slots;
  uint64_t sequence{0};
  std::atomic<uint64_t> evictions{0};
  std::atomic<uint64_t> unsampled{0};
  // Packed (second << kCountBits) | count. Stops mutating once count hits
  // kFailedPerSecond so floods do not bounce the cache line or race across
  // second boundaries.
  std::atomic<uint64_t> budget{0};
};

Ja4Table::Ja4Table(std::size_t capacity) : impl_(std::make_unique<Impl>(capacity)) {}
Ja4Table::~Ja4Table() = default;

bool Ja4Table::sample_failed(int64_t unix_now) noexcept {
  const uint64_t sec = static_cast<uint64_t>(unix_now) & Impl::kSecMask;
  uint64_t cur = impl_->budget.load(std::memory_order_relaxed);
  for (;;) {
    const uint64_t cur_sec = cur >> Impl::kCountBits;
    const uint64_t cur_count = cur & Impl::kCountMask;
    uint64_t next = 0;
    if (cur_sec == sec) {
      if (cur_count >= kFailedPerSecond) {
        impl_->unsampled.fetch_add(1, std::memory_order_relaxed);
        return false;
      }
      next = (sec << Impl::kCountBits) | (cur_count + 1);
    } else {
      next = (sec << Impl::kCountBits) | uint64_t{1};
    }
    if (impl_->budget.compare_exchange_weak(cur, next,
                                            std::memory_order_relaxed,
                                            std::memory_order_relaxed)) {
      return true;
    }
  }
}

void Ja4Table::record(std::string_view ja4, Ja4Outcome outcome, int64_t unix_now) {
  if (ja4.empty()) return;
  const auto index = static_cast<std::size_t>(outcome);
  if (index >= kJa4Outcomes) return;
  std::lock_guard<std::mutex> lock(impl_->mutex);
  auto found = impl_->slots.find(ja4);
  if (found == impl_->slots.end()) {
    if (impl_->slots.size() >= impl_->capacity) {
      // O(capacity) scan, only when a new fingerprint meets a full table.
      auto victim = impl_->slots.begin();
      for (auto it = impl_->slots.begin(); it != impl_->slots.end(); ++it) {
        if (it->second.entry.total < victim->second.entry.total ||
            (it->second.entry.total == victim->second.entry.total &&
             it->second.touched < victim->second.touched)) {
          victim = it;
        }
      }
      impl_->slots.erase(victim);
      impl_->evictions.fetch_add(1, std::memory_order_relaxed);
    }
    Impl::Slot slot;
    slot.entry.ja4 = std::string(ja4);
    slot.entry.first_seen = unix_now;
    found = impl_->slots.emplace(slot.entry.ja4, std::move(slot)).first;
  }
  Impl::Slot& slot = found->second;
  ++slot.entry.counts[index];
  ++slot.entry.total;
  slot.entry.last_seen = unix_now;
  slot.touched = ++impl_->sequence;
}

Ja4Table::Snapshot Ja4Table::snapshot() const {
  Snapshot out;
  out.capacity = impl_->capacity;
  {
    std::lock_guard<std::mutex> lock(impl_->mutex);
    out.entries.reserve(impl_->slots.size());
    for (const auto& [key, slot] : impl_->slots) out.entries.push_back(slot.entry);
  }
  out.evictions = evictions();
  out.unsampled = unsampled();
  std::sort(out.entries.begin(), out.entries.end(), [](const Entry& a, const Entry& b) {
    if (a.total != b.total) return a.total > b.total;
    if (a.last_seen != b.last_seen) return a.last_seen > b.last_seen;
    return a.ja4 < b.ja4;
  });
  return out;
}

std::size_t Ja4Table::size() const {
  std::lock_guard<std::mutex> lock(impl_->mutex);
  return impl_->slots.size();
}

uint64_t Ja4Table::evictions() const noexcept {
  return impl_->evictions.load(std::memory_order_relaxed);
}

uint64_t Ja4Table::unsampled() const noexcept {
  return impl_->unsampled.load(std::memory_order_relaxed);
}

}  // namespace mtdd::control
