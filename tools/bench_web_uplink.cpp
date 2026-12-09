// Manual A/B microbenchmark for the WEB session uplink queue
// (docs/anti-dpi-runtime-audit-2026-12-09.md, finding 1): Session::apply()
// queues client DATA, the backend writes part of it, and in most scenarios
// always leaves a tail. Reports throughput, the heap high-water mark and the
// largest single allocation, and checks every delivered byte, the returned
// WINDOW credit and uplink_pending(). A microbenchmark of the session alone:
// no sockets, gateway, core or crypto.
//
// Build the same file against two session.cpp versions with identical flags
// (Release -O2, no -march=native), then run them alternately:
//   git show HEAD:src/web/session.cpp > /tmp/session_base.cpp
//   for v in base fixed; do
//     src=src/web/session.cpp; [ $v = base ] && src=/tmp/session_base.cpp
//     c++ -std=c++20 -O2 -DNDEBUG -Iinclude tools/bench_web_uplink.cpp "$src"
//         src/web/codec.cpp src/protocol/crypto.cpp -lcrypto -o build/bench_web_uplink_$v
//   done
//   build/bench_web_uplink_base [repetitions=5] [MiB per scenario=32]
#include "mtdd/web_session.hpp"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <span>
#include <string>
#include <vector>

namespace {

// Heap accounting: every operator new in the process (single-threaded).
struct Heap {
    std::size_t live{0};
    std::size_t peak{0};
    std::size_t largest{0};
    std::size_t allocations{0};
};
Heap heap;
constexpr std::size_t kHeader = 16;  // keeps max_align_t alignment, holds the size

void* allocate(std::size_t size) noexcept {
    void* raw = std::malloc(size + kHeader);
    if (raw == nullptr) return nullptr;
    *static_cast<std::size_t*>(raw) = size;
    heap.live += size;
    heap.peak = std::max(heap.peak, heap.live);
    heap.largest = std::max(heap.largest, size);
    ++heap.allocations;
    return static_cast<char*>(raw) + kHeader;
}

void release(void* p) noexcept {
    if (p == nullptr) return;
    void* raw = static_cast<char*>(p) - kHeader;
    heap.live -= *static_cast<std::size_t*>(raw);
    std::free(raw);
}

}  // namespace

void* operator new(std::size_t size) {
    if (void* p = allocate(size)) return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return operator new(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { return allocate(size); }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept { return allocate(size); }
void operator delete(void* p) noexcept { release(p); }
void operator delete[](void* p) noexcept { release(p); }
void operator delete(void* p, std::size_t) noexcept { release(p); }
void operator delete[](void* p, std::size_t) noexcept { release(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { release(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { release(p); }

namespace {

using namespace mtdd::web;

struct Scenario {
    const char* name;
    std::size_t batch;   // DATA bytes per client batch (one frame)
    std::size_t keep;    // backlog the backend leaves (it also arrives first, with OPEN)
    std::size_t piece;   // bytes per backend write (0: all above `keep` at once)
    std::size_t rounds;  // client batches after the first
};

struct Result {
    double seconds{0};
    std::size_t carried{0};
    std::size_t peak_heap{0};
    std::size_t largest{0};
    std::size_t allocations{0};
};

// Byte at stream position p is pattern[p % kPeriod]; a prime period shows
// any shift, drop or repeat.
constexpr std::size_t kPeriod = 1'000'003;

[[noreturn]] void fail(const Scenario& s, const char* what, std::size_t at) {
    std::fprintf(stderr, "FAIL %s: %s at %zu\n", s.name, what, at);
    std::exit(1);
}

std::uint64_t credit_in(std::span<const std::uint8_t> batch) {
    std::uint64_t credit = 0;
    while (!batch.empty()) {
        FrameView frame;
        std::size_t used = 0;
        if (parse_frame(batch, frame, used) != FrameStatus::ok) return ~std::uint64_t{0};
        if (frame.type == FrameType::window && frame.stream == 1) {
            credit += (static_cast<std::uint32_t>(frame.payload[0]) << 24) |
                      (static_cast<std::uint32_t>(frame.payload[1]) << 16) |
                      (static_cast<std::uint32_t>(frame.payload[2]) << 8) | frame.payload[3];
        }
        batch = batch.subspan(used);
    }
    return credit;
}

Result run(const Scenario& s, const std::vector<std::uint8_t>& pattern) {
    std::vector<std::uint8_t> batch;
    batch.reserve(kFrameHeaderBytes * 2 + std::max(s.batch, s.keep));
    std::vector<std::uint8_t> down;
    const auto start_live = heap.live;
    heap.peak = heap.live;
    heap.largest = 0;
    const auto start_allocations = heap.allocations;
    std::size_t sent = 0;
    std::size_t written = 0;
    std::uint64_t credit = 0;
    const auto t0 = std::chrono::steady_clock::now();
    {
        Session session({}, Session::Hooks{[](std::uint32_t) { return true; }, {}, {}});
        const auto send = [&](std::size_t size, bool open) {
            batch.clear();
            if (open) append_frame(batch, FrameType::open, 1);
            if (size != 0) {
                append_frame(batch, FrameType::data, 1,
                             std::span<const std::uint8_t>(pattern).subspan(sent % kPeriod, size));
            }
            if (session.apply(batch) != Session::Uplink::ok) fail(s, "apply", sent);
            sent += size;
        };
        const auto backend = [&](std::size_t keep) {
            for (;;) {
                const auto pending = session.uplink(1);
                if (pending.size() != sent - written) fail(s, "pending", written);
                if (pending.size() <= keep) return;
                std::size_t take = pending.size() - keep;
                if (s.piece != 0) take = std::min(take, s.piece);
                if (std::memcmp(pending.data(), pattern.data() + written % kPeriod, take) != 0) {
                    fail(s, "bytes", written);
                }
                session.uplink_written(1, take);
                written += take;
            }
        };
        const auto flush = [&] {
            down.clear();
            session.append_batch(down);
            credit += credit_in(down);
        };
        send(s.keep, true);
        for (std::size_t round = 0; round < s.rounds; ++round) {
            send(s.batch, false);
            backend(s.keep);
            if (round % 64 == 63) flush();
        }
        backend(0);
        flush();
        if (written != sent || session.uplink_pending() != 0) fail(s, "drain", written);
        if (credit != written) fail(s, "credit", static_cast<std::size_t>(credit));
    }
    const auto t1 = std::chrono::steady_clock::now();
    Result r;
    r.seconds = std::chrono::duration<double>(t1 - t0).count();
    r.carried = sent;
    r.peak_heap = heap.peak - start_live;
    r.largest = heap.largest;
    r.allocations = heap.allocations - start_allocations;
    return r;
}

std::string size_text(std::size_t bytes) {
    char out[32];
    if (bytes >= (1U << 20)) {
        std::snprintf(out, sizeof out, "%.1f MiB", static_cast<double>(bytes) / (1U << 20));
    } else {
        std::snprintf(out, sizeof out, "%.1f KiB", static_cast<double>(bytes) / 1024);
    }
    return out;
}

}  // namespace

int main(int argc, char** argv) {
    const std::size_t repetitions = argc > 1 ? std::strtoul(argv[1], nullptr, 10) : 5;
    const std::size_t mib = argc > 2 ? std::strtoul(argv[2], nullptr, 10) : 32;
    const std::size_t total = mib << 20;
    std::string label = argv[0];
    label = label.substr(label.find_last_of('/') + 1);

    std::vector<std::uint8_t> pattern(kPeriod + (1U << 20));
    std::uint64_t x = 0x9e3779b97f4a7c15ULL;
    for (auto& b : pattern) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        b = static_cast<std::uint8_t>(x);
    }
    for (std::size_t i = kPeriod; i < pattern.size(); ++i) pattern[i] = pattern[i - kPeriod];

    const Scenario scenarios[] = {
        // The common case: the backend takes everything (no tail, no compaction).
        {"drain-all 32K", 32U << 10, 0, 0, total / (32U << 10)},
        // The audit's reproduction: 32 KiB in, 32 KiB out, 32 KiB always left.
        {"tail 32K/32K", 32U << 10, 32U << 10, 0, total / (32U << 10)},
        // A lagging core taking 1400-byte pieces behind a 256 KiB backlog.
        {"lag 16K/1400", 16U << 10, 256U << 10, 1400, total / (16U << 10)},
        // Large bodies, small tail, 64 KiB core writes.
        {"big 256K/4K", 256U << 10, 4U << 10, 64U << 10, total / (256U << 10)},
        // Worst case for the copy rate: 1 byte in and out behind a 32 KiB tail.
        {"1-byte/32K tail", 1, 32U << 10, 0, 512U << 10},
    };
    std::printf("%-26s %-16s %9s %9s %9s %11s %11s %8s\n", "binary", "scenario", "MB/s med", "min",
                "max", "peak heap", "largest", "allocs/B");
    for (const auto& s : scenarios) {
        std::vector<double> rates;
        Result last;
        std::size_t peak = 0;
        std::size_t largest = 0;
        for (std::size_t rep = 0; rep < repetitions; ++rep) {
            last = run(s, pattern);
            rates.push_back(static_cast<double>(last.carried) / last.seconds / 1e6);
            peak = std::max(peak, last.peak_heap);
            largest = std::max(largest, last.largest);
        }
        std::sort(rates.begin(), rates.end());
        std::printf("%-26s %-16s %9.0f %9.0f %9.0f %11s %11s %8.5f\n", label.c_str(), s.name,
                    rates[rates.size() / 2], rates.front(), rates.back(), size_text(peak).c_str(),
                    size_text(largest).c_str(),
                    static_cast<double>(last.allocations) / static_cast<double>(last.carried));
    }
    std::printf("%s: every scenario verified (bytes, order, pending, credit)\n", label.c_str());
    return 0;
}
