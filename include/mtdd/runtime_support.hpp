#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

namespace mtdd {

// Acknowledgment is sent only after every reactor has invalidated obsolete
// sessions. With N reactors the acknowledged revision is the minimum over all
// registered reactors, so a mutation waits for the slowest one.
class RevisionBarrier {
public:
    // Called once at startup, before run(): resets every worker's observed
    // revision to zero and clears a stop latched by a previous runtime that
    // shared this barrier. Must not race with acknowledge()/wait().
    void configure_workers(std::size_t workers) {
        const std::lock_guard lock{mutex_};
        observed_.assign(std::max<std::size_t>(workers, 1), 0);
        stopped_ = false;
    }

    // Acknowledgment without a worker id means "every worker observed this
    // revision". Kept for single-worker embedders and tests.
    void acknowledge(std::uint64_t revision) {
        {
            const std::lock_guard lock{mutex_};
            for (auto& observed : observed_) {
                if (revision > observed) observed = revision;
            }
        }
        changed_.notify_all();
    }

    void acknowledge(std::size_t worker, std::uint64_t revision) {
        {
            const std::lock_guard lock{mutex_};
            if (observed_.empty()) observed_.assign(1, 0);
            auto& observed = observed_[worker % observed_.size()];
            if (revision > observed) observed = revision;
        }
        changed_.notify_all();
    }

    bool wait(std::uint64_t revision, std::chrono::milliseconds timeout) {
        std::unique_lock lock{mutex_};
        changed_.wait_for(lock, timeout,
                          [&] { return stopped_ || minimum_observed_locked() >= revision; });
        return !stopped_ && minimum_observed_locked() >= revision;
    }

    void stop() {
        {
            const std::lock_guard lock{mutex_};
            stopped_ = true;
        }
        changed_.notify_all();
    }

private:
    std::uint64_t minimum_observed_locked() const noexcept {
        if (observed_.empty()) return 0;
        std::uint64_t minimum = observed_.front();
        for (const auto value : observed_) minimum = std::min(minimum, value);
        return minimum;
    }

    std::mutex mutex_;
    std::condition_variable changed_;
    std::vector<std::uint64_t> observed_{0};
    bool stopped_{};
};

// Exactly one deadline per live token, including after repeated reschedules.
// Tokens identify connection lifetimes, not reusable numeric file descriptors.
class Deadlines {
public:
    using Clock = std::chrono::steady_clock;
    using Time = Clock::time_point;

    Deadlines() = default;
    Deadlines(const Deadlines&) = delete;
    Deadlines& operator=(const Deadlines&) = delete;
    Deadlines(Deadlines&&) = delete;
    Deadlines& operator=(Deadlines&&) = delete;

    bool expired(std::uint64_t token, Time now) const noexcept {
        const auto idx = pos_find(token);
        return idx != kEmpty && heap_[idx].at <= now;
    }

    void set(std::uint64_t token, Time at) {
        if (const std::size_t idx = pos_find(token); idx != kEmpty) {
            const Entry previous = heap_[idx];
            heap_[idx].at = at;
            heap_[idx].seq = next_seq_++;
            if (less(heap_[idx], previous)) {
                sift_up(idx);
            } else {
                sift_down(idx);
            }
            return;
        }
        // Grow flat position table BEFORE appending to heap_ so bad_alloc
        // leaves both structures unchanged (strong exception guarantee).
        if ((pos_size_ + 1) * 2 >= pos_table_.size()) {
            pos_rehash(pos_table_.empty() ? 16U : pos_table_.size() * 2U);
        }
        const std::size_t idx = heap_.size();
        const std::uint64_t seq = next_seq_;
        heap_.push_back(Entry{at, seq, token});
        pos_insert_no_grow(token, idx);
        ++next_seq_;
        sift_up(idx);
    }

    void erase(std::uint64_t token) noexcept {
        const std::size_t idx = pos_erase(token);
        if (idx == kEmpty) return;
        const std::size_t last = heap_.size() - 1;
        if (idx != last) {
            const Entry removed = heap_[idx];
            heap_[idx] = heap_[last];
            pos_update(heap_[idx].token, idx);
            heap_.pop_back();
            if (less(heap_[idx], removed)) {
                sift_up(idx);
            } else {
                sift_down(idx);
            }
        } else {
            heap_.pop_back();
        }
    }

    std::optional<Time> next() const noexcept {
        if (heap_.empty()) return std::nullopt;
        return heap_.front().at;
    }

    void due(Time now, std::vector<std::uint64_t>& result, std::size_t limit = 256) {
        result.clear();
        // Hot path after every epoll batch: the earliest timer is usually still
        // in the future, so return before touching the vector.
        if (limit == 0 || heap_.empty() || heap_.front().at > now) return;
        const std::size_t wanted = std::min(limit, heap_.size());
        if (result.capacity() < wanted) result.reserve(wanted);
        while (!heap_.empty() && heap_.front().at <= now && result.size() < limit) {
            const auto token = heap_.front().token;
            result.push_back(token);
            pop_front();
        }
    }

    std::vector<std::uint64_t> due(Time now, std::size_t limit = 256) {
        // Hot path after every epoll batch: the earliest timer is usually still
        // in the future, so return before touching the allocator.
        if (limit == 0 || heap_.empty() || heap_.front().at > now) return {};
        std::vector<std::uint64_t> result;
        due(now, result, limit);
        return result;
    }

    std::size_t size() const noexcept { return heap_.size(); }
    bool empty() const noexcept { return heap_.empty(); }

private:
    static constexpr std::size_t kEmpty = ~std::size_t{0};

    struct Entry {
        Time at;
        std::uint64_t seq;
        std::uint64_t token;
    };

    struct PosSlot {
        std::uint64_t token{0};
        std::size_t idx{kEmpty};
    };

    static bool less(const Entry& a, const Entry& b) noexcept {
        return a.at < b.at || (a.at == b.at && a.seq < b.seq);
    }

    static std::size_t slot_hash(std::uint64_t token, std::size_t mask) noexcept {
        return static_cast<std::size_t>((token * 0x9e3779b97f4a7c15ULL) >> 32) & mask;
    }

    std::size_t pos_find(std::uint64_t token) const noexcept {
        if (pos_table_.empty()) return kEmpty;
        const std::size_t mask = pos_table_.size() - 1;
        std::size_t slot = slot_hash(token, mask);
        while (pos_table_[slot].idx != kEmpty) {
            if (pos_table_[slot].token == token) return pos_table_[slot].idx;
            slot = (slot + 1) & mask;
        }
        return kEmpty;
    }

    void pos_update(std::uint64_t token, std::size_t new_idx) noexcept {
        const std::size_t mask = pos_table_.size() - 1;
        std::size_t slot = slot_hash(token, mask);
        while (pos_table_[slot].token != token) {
            slot = (slot + 1) & mask;
        }
        pos_table_[slot].idx = new_idx;
    }

    void pos_insert_no_grow(std::uint64_t token, std::size_t idx) noexcept {
        const std::size_t mask = pos_table_.size() - 1;
        std::size_t slot = slot_hash(token, mask);
        while (pos_table_[slot].idx != kEmpty) {
            slot = (slot + 1) & mask;
        }
        pos_table_[slot] = PosSlot{token, idx};
        ++pos_size_;
    }

    // Backward-shift deletion: zero tombstones ever accumulate over long uptimes.
    std::size_t pos_erase(std::uint64_t token) noexcept {
        if (pos_table_.empty()) return kEmpty;
        const std::size_t mask = pos_table_.size() - 1;
        std::size_t slot = slot_hash(token, mask);
        while (pos_table_[slot].idx != kEmpty) {
            if (pos_table_[slot].token == token) {
                const std::size_t found_idx = pos_table_[slot].idx;
                --pos_size_;
                std::size_t hole = slot;
                std::size_t cur = (hole + 1) & mask;
                while (pos_table_[cur].idx != kEmpty) {
                    const std::size_t home = slot_hash(pos_table_[cur].token, mask);
                    if (((cur - home) & mask) >= ((cur - hole) & mask)) {
                        pos_table_[hole] = pos_table_[cur];
                        hole = cur;
                    }
                    cur = (cur + 1) & mask;
                }
                pos_table_[hole].idx = kEmpty;
                return found_idx;
            }
            slot = (slot + 1) & mask;
        }
        return kEmpty;
    }

    void pos_rehash(std::size_t new_cap) {
        std::vector<PosSlot> fresh(new_cap);
        const std::size_t mask = new_cap - 1;
        for (const auto& s : pos_table_) {
            if (s.idx == kEmpty) continue;
            std::size_t slot = slot_hash(s.token, mask);
            while (fresh[slot].idx != kEmpty) {
                slot = (slot + 1) & mask;
            }
            fresh[slot] = s;
        }
        pos_table_.swap(fresh);
    }

    // Hole-sifting: halves pos_table_ updates compared to swapping at every level.
    void sift_up(std::size_t idx) noexcept {
        const Entry moved = heap_[idx];
        bool shifted = false;
        while (idx > 0) {
            const std::size_t parent = (idx - 1) / 2;
            if (!less(moved, heap_[parent])) break;
            heap_[idx] = heap_[parent];
            pos_update(heap_[idx].token, idx);
            idx = parent;
            shifted = true;
        }
        if (shifted) {
            heap_[idx] = moved;
            pos_update(moved.token, idx);
        }
    }

    void sift_down(std::size_t idx) noexcept {
        const std::size_t n = heap_.size();
        const Entry moved = heap_[idx];
        bool shifted = false;
        while (true) {
            const std::size_t left = idx * 2 + 1;
            if (left >= n) break;
            std::size_t smallest = left;
            const std::size_t right = left + 1;
            if (right < n && less(heap_[right], heap_[left])) {
                smallest = right;
            }
            if (!less(heap_[smallest], moved)) break;
            heap_[idx] = heap_[smallest];
            pos_update(heap_[idx].token, idx);
            idx = smallest;
            shifted = true;
        }
        if (shifted) {
            heap_[idx] = moved;
            pos_update(moved.token, idx);
        }
    }

    void pop_front() noexcept {
        const auto token = heap_.front().token;
        (void)pos_erase(token);
        if (heap_.size() > 1) {
            heap_.front() = heap_.back();
            pos_update(heap_.front().token, 0);
            heap_.pop_back();
            sift_down(0);
        } else {
            heap_.pop_back();
        }
    }

    std::vector<Entry> heap_;
    std::vector<PosSlot> pos_table_;
    std::size_t pos_size_{0};
    std::uint64_t next_seq_{0};
};
} // namespace mtdd
