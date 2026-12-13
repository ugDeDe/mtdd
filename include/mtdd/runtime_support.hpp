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

    void set(std::uint64_t token, Time at) {
        const auto old = pos_.find(token);
        if (old != pos_.end()) {
            const std::size_t idx = old->second;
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
        const std::size_t idx = heap_.size();
        const std::uint64_t seq = next_seq_;
        heap_.push_back(Entry{at, seq, token});
        try {
            pos_.emplace(token, idx);
        } catch (...) {
            heap_.pop_back();
            throw;
        }
        ++next_seq_;
        sift_up(idx);
    }

    void erase(std::uint64_t token) noexcept {
        const auto found = pos_.find(token);
        if (found == pos_.end()) return;
        const std::size_t idx = found->second;
        pos_.erase(found);
        const std::size_t last = heap_.size() - 1;
        if (idx != last) {
            const Entry removed = heap_[idx];
            heap_[idx] = heap_[last];
            pos_.find(heap_[idx].token)->second = idx;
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

    std::vector<std::uint64_t> due(Time now, std::size_t limit = 256) {
        // Hot path after every epoll batch: the earliest timer is usually still
        // in the future, so return before touching the allocator.
        if (limit == 0 || heap_.empty() || heap_.front().at > now) return {};
        std::vector<std::uint64_t> result;
        result.reserve(std::min(limit, heap_.size()));
        while (!heap_.empty() && heap_.front().at <= now && result.size() < limit) {
            const auto token = heap_.front().token;
            result.push_back(token);
            pop_front();
        }
        return result;
    }

    std::size_t size() const noexcept { return heap_.size(); }

private:
    struct Entry {
        Time at;
        std::uint64_t seq;
        std::uint64_t token;
    };

    static bool less(const Entry& a, const Entry& b) noexcept {
        return a.at < b.at || (a.at == b.at && a.seq < b.seq);
    }

    void swap_entries(std::size_t i, std::size_t j) noexcept {
        std::swap(heap_[i], heap_[j]);
        pos_.find(heap_[i].token)->second = i;
        pos_.find(heap_[j].token)->second = j;
    }

    void sift_up(std::size_t idx) noexcept {
        while (idx > 0) {
            const std::size_t parent = (idx - 1) / 2;
            if (!less(heap_[idx], heap_[parent])) break;
            swap_entries(idx, parent);
            idx = parent;
        }
    }

    void sift_down(std::size_t idx) noexcept {
        const std::size_t n = heap_.size();
        while (true) {
            const std::size_t left = idx * 2 + 1;
            if (left >= n) break;
            std::size_t smallest = left;
            const std::size_t right = left + 1;
            if (right < n && less(heap_[right], heap_[left])) {
                smallest = right;
            }
            if (!less(heap_[smallest], heap_[idx])) break;
            swap_entries(idx, smallest);
            idx = smallest;
        }
    }

    void pop_front() noexcept {
        const auto token = heap_.front().token;
        pos_.erase(token);
        if (heap_.size() > 1) {
            heap_.front() = heap_.back();
            pos_.find(heap_.front().token)->second = 0;
            heap_.pop_back();
            sift_down(0);
        } else {
            heap_.pop_back();
        }
    }

    std::vector<Entry> heap_;
    std::unordered_map<std::uint64_t, std::size_t> pos_;
    std::uint64_t next_seq_{0};
};
} // namespace mtdd
