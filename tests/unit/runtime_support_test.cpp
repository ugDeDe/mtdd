#include "mtdd/runtime_support.hpp"
#include "../../src/runtime/accept_steering.hpp"
#include "../../src/runtime/cpu_limits.hpp"

#include <array>
#include <atomic>
#include <cstdlib>
#include <future>
#include <new>
#include <gtest/gtest.h>

namespace {
std::atomic<bool> track_allocations{false};
std::atomic<std::size_t> allocations{0};
}

// Test-executable-only interposition: count C++ payload allocations made by the
// header under test. Never linked into mtdd or another test executable.
// GCC sees malloc/free behind the replaced operators and flags the pairing.
#pragma GCC diagnostic ignored "-Wmismatched-new-delete"
void* operator new(std::size_t size) {
    if (void* value = std::malloc(size == 0 ? 1 : size)) {
        if (track_allocations.load(std::memory_order_relaxed)) {
            allocations.fetch_add(1, std::memory_order_relaxed);
        }
        return value;
    }
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, std::size_t) noexcept { std::free(value); }
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete[](void* value) noexcept { ::operator delete(value); }
void operator delete[](void* value, std::size_t) noexcept { ::operator delete(value); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new(size); } catch (...) { return nullptr; }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    try { return ::operator new[](size); } catch (...) { return nullptr; }
}
void operator delete(void* value, const std::nothrow_t&) noexcept { ::operator delete(value); }
void operator delete[](void* value, const std::nothrow_t&) noexcept { ::operator delete[](value); }

namespace {
using namespace std::chrono_literals;

TEST(RuntimeCpu, UsesDistinctCoresBeforeSiblingsWithinAllowedMask) {
    const std::vector<int> allowed{1, 2, 3, 6, 8};
    const auto siblings = [](int cpu) {
        if (cpu == 1) return "0-1";
        if (cpu <= 3) return "2-3";
        return "6,8";
    };
    EXPECT_EQ(mtdd::detail::core_first(allowed, siblings), (std::vector<int>{1, 2, 6, 3, 8}));
    EXPECT_EQ(mtdd::detail::core_first(allowed, [](int) { return ""; }), allowed);
}

// The subset of classic BPF that accept_program() emits.
std::uint32_t run_program(const std::vector<sock_filter>& program, int cpu, std::uint32_t random) {
    std::uint32_t a = 0;
    for (std::size_t pc = 0; pc < program.size(); ++pc) {
        const auto& op = program[pc];
        switch (op.code) {
            case BPF_LD | BPF_W | BPF_ABS:
                a = op.k == static_cast<std::uint32_t>(SKF_AD_OFF + SKF_AD_CPU) ? static_cast<std::uint32_t>(cpu)
                                                                               : random;
                break;
            case BPF_JMP | BPF_JEQ | BPF_K: pc += a == op.k ? op.jt : op.jf; break;
            case BPF_JMP | BPF_JA: pc += op.k; break;
            case BPF_ALU | BPF_MOD | BPF_K: a %= op.k; break;
            case BPF_RET | BPF_K: return op.k;
            default: ADD_FAILURE() << "unexpected opcode " << op.code; return 0;
        }
    }
    ADD_FAILURE() << "the program has no end";
    return 0;
}

TEST(AcceptSteering, ParsesSysfsCpuLists) {
    using mtdd::detail::parse_cpu_list;
    EXPECT_EQ(parse_cpu_list("0-2,8\n"), (std::vector<int>{0, 1, 2, 8}));
    EXPECT_EQ(parse_cpu_list("5"), (std::vector<int>{5}));
    for (const char* bad : {"", "\n", "a", "3-1", "1,", "1-", "-1", "1;2", "0-99999999"}) {
        EXPECT_TRUE(parse_cpu_list(bad).empty()) << bad;
    }
}

TEST(AcceptSteering, TakesTheNearestLevelThatHasReactors) {
    const std::vector<int> reactors{0, 1, 8, 9};
    using mtdd::detail::nearest_reactors;
    using Indexes = std::vector<std::uint32_t>;
    EXPECT_EQ(nearest_reactors(reactors, {{8}, {8, 9}}), (Indexes{2}));
    EXPECT_EQ(nearest_reactors(reactors, {{10}, {10, 11}, {8, 9, 10, 11}}), (Indexes{2, 3}));
    EXPECT_TRUE(nearest_reactors(reactors, {{20}, {}, {20, 21}}).empty());
}

TEST(AcceptSteering, ProgramPicksReactorsOfTheCpuAndLeavesOthersToTheKernel) {
    const std::vector<mtdd::detail::CpuTargets> targets{
        {0, {3}}, {1, {0, 2}}, {2, {}}, {5, {1, 3, 4}}, {6, {0, 2}}, {300, {4}}};
    const auto program = mtdd::detail::accept_program(targets, 5);
    ASSERT_FALSE(program.empty());
    EXPECT_EQ(program.back().code, BPF_RET | BPF_K);  // the kernel's checker requires it
    for (std::uint32_t random = 0; random < 7; ++random) {
        EXPECT_EQ(run_program(program, 0, random), 3U);
        EXPECT_EQ(run_program(program, 300, random), 4U);
        for (const int cpu : {1, 6}) {
            EXPECT_EQ(run_program(program, cpu, random), (std::array{0U, 2U}[random % 2]));
        }
        EXPECT_EQ(run_program(program, 5, random), (std::array{1U, 3U, 4U}[random % 3]));
        for (const int cpu : {2, 3, 44}) EXPECT_GE(run_program(program, cpu, random), 5U);
    }
}

TEST(AcceptSteering, NoProgramWhenItWouldEqualTheHashOrNotFit) {
    using mtdd::detail::accept_program;
    EXPECT_TRUE(accept_program({}, 4).empty());
    EXPECT_TRUE(accept_program({{0, {0, 1}}, {1, {}}}, 2).empty());  // one NUMA node
    std::vector<mtdd::detail::CpuTargets> many;
    for (int cpu = 0; cpu < 2100; ++cpu) many.push_back({cpu, {static_cast<std::uint32_t>(cpu % 200)}});
    EXPECT_TRUE(accept_program(many, 256).empty());
    many.resize(1024);
    EXPECT_FALSE(accept_program(many, 256).empty());
}

TEST(AcceptSteering, ReportsOneReactorTakingMostConnections) {
    using mtdd::detail::overloaded_reactor;
    using Counts = std::vector<std::uint64_t>;
    EXPECT_EQ(overloaded_reactor(Counts{10, 990, 0, 0}), 1U);
    EXPECT_EQ(overloaded_reactor(Counts{300, 300, 300, 300}), std::nullopt);
    EXPECT_EQ(overloaded_reactor(Counts{0, 99, 0}), std::nullopt) << "too few to judge";
    EXPECT_EQ(overloaded_reactor(Counts{400, 600}), std::nullopt);
    EXPECT_EQ(overloaded_reactor(Counts{50, 950}), 1U);
    EXPECT_EQ(overloaded_reactor(Counts{5000}), std::nullopt);
}

TEST(RuntimeCpu, AppliesTightestVisibleQuotaAndRoundsUp) {
    const auto read = [](const std::string& path) {
        if (path == "/team/job") return "400000 100000";
        if (path == "/team") return "75000 50000";
        return "max 100000";
    };
    EXPECT_EQ(mtdd::detail::auto_workers(16, 8, "/team/job", read), 2U);
    EXPECT_EQ(mtdd::detail::auto_workers(16, 1, "/team/job", read), 1U);
    EXPECT_EQ(mtdd::detail::auto_workers(16, 0, "/team/job", [](auto) {
        return "25000 100000";
    }), 1U);
}

TEST(RuntimeCpu, FallsBackWhenLimitsAreUnavailable) {
    for (const auto* value : {"", "max 100000", "1 0", "0 1", "1 -1", "1 2x"}) {
        const auto read = [value](auto) { return value; };
        EXPECT_EQ(mtdd::detail::auto_workers(8, 3, "/", read), 3U);
        EXPECT_EQ(mtdd::detail::auto_workers(8, 0, "/", read), 8U);
        EXPECT_EQ(mtdd::detail::auto_workers(0, 0, "/", read), 1U);
    }
}

std::size_t count_due_allocations(mtdd::Deadlines& timers, mtdd::Deadlines::Time now,
                                  std::vector<std::uint64_t>& batch,
                                  std::size_t limit = 256) {
    allocations.store(0);
    track_allocations.store(true);
    try {
        batch = timers.due(now, limit);
    } catch (...) {
        track_allocations.store(false);
        throw;
    }
    track_allocations.store(false);
    return allocations.load();
}

TEST(RevisionBarrier, MonotonicAcknowledgmentsAndPendingTimeout) {
    mtdd::RevisionBarrier barrier;
    EXPECT_FALSE(barrier.wait(1, 0ms));
    barrier.acknowledge(2);
    EXPECT_TRUE(barrier.wait(2, 0ms));
    barrier.acknowledge(1);
    EXPECT_TRUE(barrier.wait(2, 0ms));
    EXPECT_FALSE(barrier.wait(3, 0ms));
}

TEST(RevisionBarrier, ShutdownReleasesWaitingMutationWithoutClaimingApplication) {
    mtdd::RevisionBarrier barrier;
    std::promise<void> started;
    auto waiter = std::async(std::launch::async, [&] {
        started.set_value();
        return barrier.wait(42, 5s);
    });
    started.get_future().wait();
    barrier.stop();
    ASSERT_EQ(waiter.wait_for(1s), std::future_status::ready);
    EXPECT_FALSE(waiter.get());
}

// With N reactors the revision is acknowledged only when the slowest reactor
// has applied it: the barrier exposes the minimum over per-worker observations.
TEST(RevisionBarrier, MultiWorkerRevisionNeedsEveryReactor) {
    mtdd::RevisionBarrier barrier;
    barrier.configure_workers(4);
    EXPECT_FALSE(barrier.wait(7, 0ms));
    barrier.acknowledge(0, 7);
    barrier.acknowledge(1, 8); // ahead of the others must not unblock revision 7
    barrier.acknowledge(2, 7);
    EXPECT_FALSE(barrier.wait(7, 0ms));
    barrier.acknowledge(3, 7);
    EXPECT_TRUE(barrier.wait(7, 0ms));
    // A worker that falls behind holds back the higher revision as well.
    barrier.acknowledge(0, 9);
    barrier.acknowledge(3, 9);
    EXPECT_FALSE(barrier.wait(9, 0ms));
    barrier.acknowledge(1, 9);
    barrier.acknowledge(2, 9);
    EXPECT_TRUE(barrier.wait(9, 0ms));
}

TEST(RevisionBarrier, ReconfigureForANewRuntimeClearsAPreviousStop) {
    mtdd::RevisionBarrier barrier;
    barrier.configure_workers(2);
    barrier.stop();
    EXPECT_FALSE(barrier.wait(1, 0ms));
    barrier.configure_workers(2);
    EXPECT_FALSE(barrier.wait(1, 0ms));
    barrier.acknowledge(0, 1);
    barrier.acknowledge(1, 1);
    EXPECT_TRUE(barrier.wait(1, 0ms));
}

TEST(Deadlines, ReschedulingDoesNotAccumulateStaleTimerEntries) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    for (int i{}; i < 10000; ++i) timers.set(7, epoch + std::chrono::seconds(i));
    EXPECT_EQ(timers.size(), 1U);
    EXPECT_TRUE(timers.due(epoch + 10s).empty());
    EXPECT_EQ(timers.due(epoch + 10000s), std::vector<std::uint64_t>{7});
    EXPECT_FALSE(timers.next().has_value());
}

TEST(Deadlines, ErasedConnectionLifetimesCannotExpireReusedDescriptors) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    timers.set(1, epoch);
    timers.erase(1);
    timers.set(2, epoch + 10s);
    EXPECT_TRUE(timers.due(epoch + 1s).empty());
    EXPECT_EQ(timers.due(epoch + 10s), std::vector<std::uint64_t>{2});
}

TEST(Deadlines, ProcessingHasFairnessLimit) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    for (std::uint64_t i{}; i < 10; ++i) timers.set(i, epoch);
    EXPECT_EQ(timers.due(epoch, 3).size(), 3U);
    EXPECT_EQ(timers.size(), 7U);
}

// CPU-01: the post-epoll deadline sweep must not touch the allocator when the
// earliest timer is still in the future, even though the heap is non-empty.
TEST(Deadlines, FutureOnlyCheckOnNonEmptyHeapAllocatesNothing) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    for (int i{}; i < 1024; ++i) {
        timers.set(static_cast<std::uint64_t>(i), epoch + 1h + std::chrono::seconds(i));
    }
    std::vector<std::uint64_t> batch;
    EXPECT_EQ(count_due_allocations(timers, epoch + 30min, batch), std::size_t{0});
    EXPECT_TRUE(batch.empty());
    EXPECT_EQ(timers.size(), 1024U);

    // Adjacent no-work paths stay allocation-free as well.
    mtdd::Deadlines empty;
    EXPECT_EQ(count_due_allocations(empty, epoch, batch), std::size_t{0});
    EXPECT_TRUE(batch.empty());
    EXPECT_EQ(count_due_allocations(timers, epoch + 30min, batch, 0), std::size_t{0});
    EXPECT_TRUE(batch.empty());
    EXPECT_EQ(timers.size(), 1024U);
}

// Positive control for the executable-local interposition: if this ever stops
// observing a real payload allocation, the CPU-01 regression above is vacuous.
TEST(Deadlines, AllocationProbeCountsOneExplicitAllocation) {
    allocations.store(0);
    track_allocations.store(true);
    std::size_t observed = 0;
    try {
        const std::vector<int> probe(64, 1);
        track_allocations.store(false);
        observed = allocations.load();
        EXPECT_EQ(probe.size(), 64U);
    } catch (...) {
        track_allocations.store(false);
        throw;
    }
    EXPECT_EQ(observed, std::size_t{1});
}

TEST(Deadlines, DuePreservesTimeThenInsertionOrder) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    timers.set(5, epoch + 3s);
    timers.set(3, epoch + 1s);
    timers.set(4, epoch + 1s);
    timers.set(6, epoch + 2s);
    const std::vector<std::uint64_t> expected{3, 4, 6};
    EXPECT_EQ(timers.due(epoch + 2s), expected);
    EXPECT_EQ(timers.size(), 1U);
    ASSERT_TRUE(timers.next().has_value());
    EXPECT_EQ(*timers.next(), epoch + 3s);
}

TEST(Deadlines, RearmAndEraseKeepOneLiveDeadlinePerToken) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    timers.set(7, epoch + 10s);
    timers.set(7, epoch + 5s);
    EXPECT_EQ(timers.size(), 1U);
    ASSERT_TRUE(timers.next().has_value());
    EXPECT_EQ(*timers.next(), epoch + 5s);
    EXPECT_TRUE(timers.due(epoch + 4s).empty());
    timers.set(7, epoch + 1s);
    EXPECT_EQ(timers.size(), 1U);
    ASSERT_TRUE(timers.next().has_value());
    EXPECT_EQ(*timers.next(), epoch + 1s);
    const std::vector<std::uint64_t> expected{7};
    EXPECT_EQ(timers.due(epoch + 1s), expected);
    EXPECT_EQ(timers.size(), 0U);
    EXPECT_FALSE(timers.next().has_value());
    timers.erase(7);
    timers.erase(999);
    EXPECT_EQ(timers.size(), 0U);
}

// A handler receives a stable snapshot: the batch is removed from the heap
// before iteration, and re-arming the same tokens schedules fresh deadlines.
TEST(Deadlines, DueBatchCanBeRearmedByTheHandler) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    timers.set(1, epoch);
    timers.set(2, epoch);
    const std::vector<std::uint64_t> first_expected{1, 2};
    EXPECT_EQ(timers.due(epoch), first_expected);
    EXPECT_EQ(timers.size(), 0U);
    timers.set(1, epoch + 1s);
    timers.set(2, epoch + 1s);
    const std::vector<std::uint64_t> second_expected{1, 2};
    EXPECT_EQ(timers.due(epoch + 1s), second_expected);
}

TEST(Deadlines, DefaultFairnessCapLeavesRemainingWork) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    for (int i{}; i < 300; ++i) timers.set(static_cast<std::uint64_t>(i), epoch);
    EXPECT_TRUE(timers.due(epoch, 0).empty());
    EXPECT_EQ(timers.size(), 300U);
    const auto first = timers.due(epoch);
    EXPECT_EQ(first.size(), 256U);
    EXPECT_EQ(timers.size(), 44U);
    ASSERT_FALSE(first.empty());
    EXPECT_EQ(first.front(), 0U);
    EXPECT_EQ(first.back(), 255U);
}

TEST(Deadlines, BinaryHeapMaintainsExactOrderAcrossReschedulesAndMiddleErases) {
    mtdd::Deadlines timers;
    const mtdd::Deadlines::Time epoch{};
    // Insert descending times, then reschedule some earlier and some later.
    for (std::uint64_t i = 1; i <= 50; ++i) {
        timers.set(i, epoch + std::chrono::seconds(100 - i));
    }
    EXPECT_EQ(timers.size(), 50U);
    // Reschedule token 1 (was +99s) to +5s, and token 50 (was +50s) to +120s.
    timers.set(1, epoch + 5s);
    timers.set(50, epoch + 120s);
    // Insert tie at +5s after token 1: token 1 must come before token 2.
    timers.set(2, epoch + 5s);
    // Erase interior elements.
    timers.erase(25);
    timers.erase(10);
    timers.erase(999);
    EXPECT_EQ(timers.size(), 48U);
    ASSERT_TRUE(timers.next().has_value());
    EXPECT_EQ(*timers.next(), epoch + 5s);

    const auto early = timers.due(epoch + 5s);
    EXPECT_EQ(early, (std::vector<std::uint64_t>{1, 2}));
    const auto rest = timers.due(epoch + 200s);
    ASSERT_EQ(rest.size(), 46U);
    EXPECT_EQ(rest.back(), 50U);
    EXPECT_EQ(timers.size(), 0U);
    EXPECT_FALSE(timers.next().has_value());
}
} // namespace
