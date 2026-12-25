#pragma once

#include "mtdd/io.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace mtdd::detail {

class ClientExtraFdCounts {
public:
    explicit ClientExtraFdCounts(std::size_t workers) : counts_(workers) {}

    std::atomic<std::uint64_t>& operator[](std::size_t worker) noexcept {
        return counts_[worker].value;
    }

    std::uint64_t total() const noexcept {
        std::uint64_t total = 0;
        for (const auto& count : counts_) total += count.value.load(std::memory_order_relaxed);
        return total;
    }

private:
    // Each reactor writes its own line. Scrapes read each line once.
    struct alignas(64) Worker {
        std::atomic<std::uint64_t> value{0};
    };
    std::vector<Worker> counts_;
};

// Used only for additional descriptors owned by a Client's private links.
// The reactor (or its destructor after run() has exited) is the sole writer.
class ClientExtraFd {
public:
    ClientExtraFd() noexcept = default;
    ~ClientExtraFd() { close(); }
    ClientExtraFd(const ClientExtraFd&) = delete;
    ClientExtraFd& operator=(const ClientExtraFd&) = delete;

    [[nodiscard]] bool valid() const noexcept { return fd_.valid(); }
    [[nodiscard]] int get() const noexcept { return fd_.get(); }

    void adopt(io::UniqueFd fd, std::atomic<std::uint64_t>& count) noexcept {
        close();
        if (!fd.valid()) return;
        fd_ = std::move(fd);
        count_ = &count;
        count_->store(count_->load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);
    }

    void close() noexcept {
        if (count_ == nullptr) return;
        fd_.close();
        count_->store(count_->load(std::memory_order_relaxed) - 1, std::memory_order_relaxed);
        count_ = nullptr;
    }

private:
    io::UniqueFd fd_;
    std::atomic<std::uint64_t>* count_{nullptr};
};

}  // namespace mtdd::detail
