// Unit tests for mtdd::io socket/buffer primitives.
//
// Build:
//   g++ -std=c++20 -Wall -Wextra -Wpedantic -Iinclude src/io/*.cpp
//       tests/unit/io_test.cpp -lgtest -lgtest_main -pthread
//       -o build/mtdd-io-tests

#include "mtdd/io.hpp"
#include "mtdd/reactor_ring.hpp"

#include <arpa/inet.h>
#include <dirent.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/epoll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <vector>

#include <atomic>
#include <cstdlib>
#include <new>

#include <gtest/gtest.h>

namespace {
std::atomic<bool> track_allocations{false};
std::atomic<std::size_t> allocations{0};
}  // namespace

// Test-executable-only interposition: counts C++ allocations while a test
// asks for it. Never linked into mtdd or another test executable.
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

// Allocations made by `body` (operator new calls).
template <typename Body>
std::size_t count_allocations(Body&& body) {
    allocations.store(0);
    track_allocations.store(true);
    body();
    track_allocations.store(false);
    return allocations.load();
}

using mtdd::io::AppendStatus;
using mtdd::io::ByteQueue;
using mtdd::io::connect_tcp;
using mtdd::io::Endpoint;
using mtdd::io::FlushStatus;
using mtdd::io::listen_tcp;
using mtdd::io::local_endpoint;
using mtdd::io::peer_endpoint;
using mtdd::io::UniqueFd;

constexpr std::size_t kChunk = ByteQueue::kChunkBytes;

std::vector<std::uint8_t> pattern(std::size_t size, unsigned seed = 0) {
    std::vector<std::uint8_t> out(size);
    for (std::size_t i = 0; i < size; ++i) {
        out[i] = static_cast<std::uint8_t>((i * 37U + seed * 11U + 5U) & 0xFFU);
    }
    return out;
}

// Creates a non-blocking CLOEXEC socketpair. Optionally shrinks the send buffer
// so that partial writes and EAGAIN are deterministic.
bool make_socketpair(int fds[2], int send_buffer = 0) {
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) != 0) {
        return false;
    }
    if (send_buffer > 0) {
        if (::setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &send_buffer, sizeof(send_buffer)) != 0) {
            ::close(fds[0]);
            ::close(fds[1]);
            return false;
        }
    }
    return true;
}

// Reads everything currently available without blocking.
std::vector<std::uint8_t> drain_fd(int fd) {
    std::vector<std::uint8_t> out;
    std::uint8_t buf[8192];
    for (;;) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) {
            out.insert(out.end(), buf, buf + n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    return out;
}

std::vector<std::uint8_t> concat(std::vector<std::uint8_t> a, std::vector<std::uint8_t> b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// Flushes until drained, consuming the receiver side in between. Fails the test
// on error or on a stalled queue.
void flush_until_drained(ByteQueue& queue, int writer, int reader,
                         std::vector<std::uint8_t>& received, std::size_t budget = 64 * 1024) {
    for (int spin = 0; spin < 10000 && !queue.empty(); ++spin) {
        const auto result = queue.flush_to(writer, budget);
        ASSERT_NE(result.status, FlushStatus::error)
            << "errno=" << result.error << " (" << std::strerror(result.error) << ")";
        received = concat(std::move(received), drain_fd(reader));
        if (result.status == FlushStatus::would_block) {
            continue;
        }
    }
    received = concat(std::move(received), drain_fd(reader));
    ASSERT_TRUE(queue.empty());
}

// ---------------------------------------------------------------------------
// UniqueFd
// ---------------------------------------------------------------------------

TEST(UniqueFdTest, DefaultIsInvalid) {
    const UniqueFd fd;
    EXPECT_FALSE(fd.valid());
    EXPECT_EQ(fd.get(), -1);
    EXPECT_FALSE(static_cast<bool>(fd));
}

TEST(UniqueFdTest, AdoptsAndClosesDescriptor) {
    const int raw = ::dup(STDIN_FILENO);
    ASSERT_GE(raw, 0);
    {
        UniqueFd owned(raw);
        EXPECT_TRUE(owned.valid());
        EXPECT_EQ(owned.get(), raw);
        EXPECT_TRUE(static_cast<bool>(owned));
    }
    errno = 0;
    EXPECT_EQ(::fcntl(raw, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST(UniqueFdTest, MoveConstructionTransfersOwnership) {
    const int raw = ::dup(STDIN_FILENO);
    ASSERT_GE(raw, 0);
    UniqueFd source(raw);
    UniqueFd target(std::move(source));
    EXPECT_FALSE(source.valid());
    EXPECT_EQ(target.get(), raw);
    source.reset();
}

TEST(UniqueFdTest, MoveAssignmentClosesPreviousTarget) {
    const int first = ::dup(STDIN_FILENO);
    const int second = ::dup(STDIN_FILENO);
    ASSERT_GE(first, 0);
    ASSERT_GE(second, 0);
    UniqueFd target(first);
    UniqueFd source(second);
    target = std::move(source);
    EXPECT_EQ(target.get(), second);
    errno = 0;
    EXPECT_EQ(::fcntl(first, F_GETFD), -1);
    EXPECT_EQ(errno, EBADF);
}

TEST(UniqueFdTest, ReleaseAndResetDoNotClose) {
    const int raw = ::dup(STDIN_FILENO);
    ASSERT_GE(raw, 0);
    UniqueFd owned(raw);
    const int released = owned.release();
    EXPECT_EQ(released, raw);
    EXPECT_FALSE(owned.valid());
    EXPECT_NE(::fcntl(raw, F_GETFD), -1);
    EXPECT_EQ(::close(raw), 0);

    const int again = ::dup(STDIN_FILENO);
    ASSERT_GE(again, 0);
    owned.reset(again);
    EXPECT_EQ(owned.get(), again);
    owned.close();
    EXPECT_FALSE(owned.valid());
    owned.close();  // idempotent
}

// ---------------------------------------------------------------------------
// ByteQueue: accounting and append
// ---------------------------------------------------------------------------

TEST(ByteQueueTest, StartsEmptyAndLazilyAllocated) {
    ByteQueue queue(1024);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(queue.bytes(), 0U);
    EXPECT_EQ(queue.capacity_bytes(), 0U);
    EXPECT_EQ(queue.max_bytes(), 1024U);
}

// Most queues of idle connections hold nothing: an empty queue, a moved one
// and one emptied by release_idle() own no heap block at all.
TEST(ByteQueueTest, EmptyQueuesOwnNoHeapMemory) {
    EXPECT_EQ(count_allocations([] {
        ByteQueue queue(1024);
        ByteQueue moved(std::move(queue));
        ByteQueue assigned(16);
        assigned = std::move(moved);
        EXPECT_EQ(assigned.append({}), AppendStatus::ok);
        EXPECT_EQ(assigned.drain_to([](auto) { return std::size_t{0}; }, 100), 0U);
        assigned.release_idle();
        assigned.clear();
    }), 0U);

    ByteQueue queue(256 * 1024);
    ASSERT_EQ(queue.append(pattern(3 * ByteQueue::kChunkBytes, 5)), AppendStatus::ok);
    std::vector<std::uint8_t> out;
    queue.drain_to([&](std::span<const std::uint8_t> data) {
        out.insert(out.end(), data.begin(), data.end());
        return data.size();
    }, queue.bytes());
    EXPECT_EQ(out, pattern(3 * ByteQueue::kChunkBytes, 5));
    queue.release_idle();
    EXPECT_EQ(queue.capacity_bytes(), 0U);
    // Refilling after the release works and starts from scratch.
    ASSERT_EQ(queue.append(pattern(10, 6)), AppendStatus::ok);
    EXPECT_EQ(queue.bytes(), 10U);
}

// A long backlog drained from the front while it keeps growing at the back
// (the front index compacts the chunk list): order and accounting hold.
TEST(ByteQueueTest, LongBacklogDrainedWhileGrowingKeepsOrder) {
    ByteQueue queue(4 * 1024 * 1024);
    std::vector<std::uint8_t> expected;
    std::vector<std::uint8_t> got;
    std::uint8_t seed = 0;
    const auto sink = [&](std::span<const std::uint8_t> data) {
        got.insert(got.end(), data.begin(), data.end());
        return data.size();
    };
    for (int round = 0; round < 40; ++round) {
        for (int i = 0; i < 6; ++i) {
            const auto part = pattern(ByteQueue::kChunkBytes / 2 + 777, ++seed);
            ASSERT_EQ(queue.append(part), AppendStatus::ok);
            expected.insert(expected.end(), part.begin(), part.end());
        }
        queue.drain_to(sink, 2 * ByteQueue::kChunkBytes + 13);
        EXPECT_EQ(queue.bytes(), expected.size() - got.size());
        EXPECT_LE(queue.capacity_bytes(), queue.bytes() + 3 * ByteQueue::kChunkBytes);
    }
    std::array<std::uint8_t, 64> head{};
    ASSERT_EQ(queue.peek(head), head.size());
    EXPECT_TRUE(std::equal(head.begin(), head.end(), expected.begin() + static_cast<std::ptrdiff_t>(got.size())));
    queue.drain_to(sink, queue.bytes());
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(got, expected);
}

TEST(ByteQueueTest, SpareChunkReusedWhileQueueIsNonEmpty) {
    ByteQueue queue(128 * 1024);
    const auto first = pattern(kChunk, 31);
    const auto second = pattern(kChunk, 32);
    const auto third = pattern(kChunk, 33);
    ASSERT_EQ(queue.append(first), AppendStatus::ok);
    ASSERT_EQ(queue.append(second), AppendStatus::ok);
    // Drain the first chunk into spare_ while the second chunk remains pending.
    std::vector<std::uint8_t> drained;
    const auto sink = [&](std::span<const std::uint8_t> data) {
        drained.insert(drained.end(), data.begin(), data.end());
        return data.size();
    };
    ASSERT_EQ(queue.drain_to(sink, kChunk), kChunk);
    EXPECT_EQ(drained, first);
    EXPECT_EQ(queue.bytes(), kChunk);
    // Appending another full chunk must reuse spare_ without allocating.
    const std::size_t allocs = count_allocations([&] {
        ASSERT_EQ(queue.append(third), AppendStatus::ok);
    });
    EXPECT_EQ(allocs, 0U);
    drained.clear();
    ASSERT_EQ(queue.drain_to(sink, queue.bytes()), 2 * kChunk);
    EXPECT_EQ(drained, concat(second, third));
}

TEST(ByteQueueTest, EmptyAppendIsAccepted) {
    ByteQueue queue(16);
    EXPECT_EQ(queue.append({}), AppendStatus::ok);
    EXPECT_EQ(queue.bytes(), 0U);
}

TEST(ByteQueueTest, AppendThenDrainPreservesBytesExactly) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(64 * 1024);
    const auto payload = pattern(5000, 1);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    EXPECT_EQ(queue.bytes(), payload.size());

    const auto result = queue.flush_to(writer.get());
    EXPECT_EQ(result.status, FlushStatus::drained);
    EXPECT_EQ(result.bytes_written, payload.size());
    EXPECT_EQ(result.error, 0);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(drain_fd(reader.get()), payload);
}

TEST(ByteQueueTest, DrainToStopsWhereTheSinkStopsAndKeepsTheRest) {
    ByteQueue queue(256 * 1024);
    const auto payload = pattern(3 * ByteQueue::kChunkBytes + 123, 7);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    std::vector<std::uint8_t> taken;
    std::size_t room = ByteQueue::kChunkBytes + 50;  // ends inside the second block
    const auto sink = [&](std::span<const std::uint8_t> data) {
        const std::size_t take = std::min(room, data.size());
        taken.insert(taken.end(), data.begin(), data.begin() + static_cast<std::ptrdiff_t>(take));
        room -= take;
        return take;
    };
    EXPECT_EQ(queue.drain_to(sink, queue.bytes()), ByteQueue::kChunkBytes + 50);
    EXPECT_EQ(queue.bytes(), payload.size() - taken.size());
    room = 10;  // the budget caps it too
    EXPECT_EQ(queue.drain_to(sink, 4), 4U);
    room = payload.size();
    EXPECT_EQ(queue.drain_to(sink, queue.bytes()), payload.size() - ByteQueue::kChunkBytes - 54);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(taken, payload);
    EXPECT_EQ(queue.drain_to(sink, 100), 0U);  // nothing pending: the sink is not called
}

TEST(ByteQueueTest, PeekCopiesTheFrontAcrossBlocksWithoutConsuming) {
    ByteQueue queue(256 * 1024);
    std::array<std::uint8_t, 5> head{};
    EXPECT_EQ(queue.peek(head), 0U);
    const auto payload = pattern(2 * ByteQueue::kChunkBytes + 9, 3);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    // Consume all but 2 bytes of the first block: the next peek spans two.
    const auto skip = [](std::span<const std::uint8_t> data) { return data.size(); };
    ASSERT_EQ(queue.drain_to(skip, ByteQueue::kChunkBytes - 2), ByteQueue::kChunkBytes - 2);
    EXPECT_EQ(queue.peek(head), head.size());
    EXPECT_TRUE(std::equal(head.begin(), head.end(), payload.begin() + ByteQueue::kChunkBytes - 2));
    EXPECT_EQ(queue.bytes(), payload.size() - ByteQueue::kChunkBytes + 2) << "peek consumes nothing";
    std::vector<std::uint8_t> all(queue.bytes() + 10);
    EXPECT_EQ(queue.peek(all), queue.bytes()) << "at most what is pending";
}

TEST(ByteQueueTest, RejectedAppendLeavesQueueUnchanged) {
    ByteQueue queue(100);
    const auto payload = pattern(60, 2);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    const std::size_t capacity_before = queue.capacity_bytes();

    const auto too_much = pattern(41, 3);
    EXPECT_EQ(queue.append(too_much), AppendStatus::exceeds_capacity);
    EXPECT_EQ(queue.bytes(), payload.size());
    EXPECT_EQ(queue.capacity_bytes(), capacity_before);

    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);
    EXPECT_EQ(queue.flush_to(writer.get(), 100).status, FlushStatus::drained);
    EXPECT_EQ(drain_fd(reader.get()), payload);
}

TEST(ByteQueueTest, OversizedAppendToEmptyQueueAllocatesNothing) {
    ByteQueue queue(1024);
    const auto payload = pattern(1025, 4);
    EXPECT_EQ(queue.append(payload), AppendStatus::exceeds_capacity);
    EXPECT_EQ(queue.bytes(), 0U);
    EXPECT_EQ(queue.capacity_bytes(), 0U);
}

TEST(ByteQueueTest, AcceptsExactlyCapacityAndRejectsOneMoreByte) {
    constexpr std::size_t kCap = 3 * kChunk;
    ByteQueue queue(kCap);
    const auto payload = pattern(kCap, 5);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    EXPECT_EQ(queue.bytes(), kCap);
    EXPECT_EQ(queue.append(std::span<const std::uint8_t>(payload).first(1)),
              AppendStatus::exceeds_capacity);
    EXPECT_EQ(queue.bytes(), kCap);
}

TEST(ByteQueueTest, AppendAcrossManyChunkBoundariesPreservesOrder) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(256 * 1024);
    std::vector<std::uint8_t> expected;
    for (std::size_t i = 0; i < 60; ++i) {
        auto piece = pattern(997 + i * 13, static_cast<unsigned>(i));
        expected = concat(std::move(expected), piece);
        ASSERT_EQ(queue.append(piece), AppendStatus::ok);
        EXPECT_EQ(queue.bytes(), expected.size());
        // Retention must stay proportional to pending bytes, not to history.
        EXPECT_LE(queue.capacity_bytes(), queue.bytes() + 2 * kChunk);
    }

    std::vector<std::uint8_t> received;
    flush_until_drained(queue, writer.get(), reader.get(), received, 8192);
    EXPECT_EQ(received, expected);
}

TEST(ByteQueueTest, CoalescedSmallAppendsFlushAsOneOrderedBatch) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(64 * 1024);
    const std::vector<std::uint8_t> first{1, 2};
    const std::vector<std::uint8_t> second{3};
    const std::vector<std::uint8_t> third{4, 5, 6};
    ASSERT_EQ(queue.append(first), AppendStatus::ok);
    ASSERT_EQ(queue.append(second), AppendStatus::ok);
    ASSERT_EQ(queue.append(third), AppendStatus::ok);

    const auto result = queue.flush_to(writer.get(), 64 * 1024);
    EXPECT_EQ(result.status, FlushStatus::drained);
    EXPECT_EQ(result.bytes_written, first.size() + second.size() + third.size());
    EXPECT_TRUE(queue.empty());

    const std::vector<std::uint8_t> expected{1, 2, 3, 4, 5, 6};
    EXPECT_EQ(drain_fd(reader.get()), expected);
}

// ---------------------------------------------------------------------------
// ByteQueue: flush semantics
// ---------------------------------------------------------------------------

TEST(ByteQueueTest, FlushEmptyQueueIsDrained) {
    ByteQueue queue(64);
    EXPECT_EQ(queue.flush_to(-1, 0).status, FlushStatus::drained);
}

TEST(ByteQueueTest, ZeroBudgetWithPendingBytesIsBudgetExhausted) {
    ByteQueue queue(64);
    const auto payload = pattern(10, 6);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    const auto result = queue.flush_to(-1, 0);
    EXPECT_EQ(result.status, FlushStatus::budget_exhausted);
    EXPECT_EQ(result.bytes_written, 0U);
    EXPECT_EQ(queue.bytes(), payload.size());
}

TEST(ByteQueueTest, BudgetLimitsBytesAcceptedByKernel) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(4096);
    const auto payload = pattern(300, 7);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);

    const auto first = queue.flush_to(writer.get(), 120);
    EXPECT_EQ(first.status, FlushStatus::budget_exhausted);
    EXPECT_EQ(first.bytes_written, 120U);
    EXPECT_EQ(queue.bytes(), payload.size() - 120);

    std::vector<std::uint8_t> received = drain_fd(reader.get());
    EXPECT_EQ(received.size(), 120U);
    EXPECT_TRUE(std::equal(received.begin(), received.end(), payload.begin()));

    const auto second = queue.flush_to(writer.get(), 4096);
    EXPECT_EQ(second.status, FlushStatus::drained);
    EXPECT_EQ(second.bytes_written, payload.size() - 120);
    received = concat(std::move(received), drain_fd(reader.get()));
    EXPECT_EQ(received, payload);
}

TEST(ByteQueueTest, InvalidDescriptorReportsErrorAndKeepsBytes) {
    ByteQueue queue(64);
    const auto payload = pattern(12, 8);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    const auto result = queue.flush_to(-1, 64);
    EXPECT_EQ(result.status, FlushStatus::error);
    EXPECT_EQ(result.error, EBADF);
    EXPECT_EQ(result.bytes_written, 0U);
    EXPECT_EQ(queue.bytes(), payload.size());
}

TEST(ByteQueueTest, PartialWriteThenEagainThenLaterFlushWithoutNewData) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds, 4096));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(256 * 1024);
    const auto payload = pattern(64 * 1024, 9);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);

    // The kernel send buffer is far smaller than the payload.
    const auto first = queue.flush_to(writer.get(), 64 * 1024);
    ASSERT_EQ(first.status, FlushStatus::would_block);
    ASSERT_GT(first.bytes_written, 0U);
    ASSERT_LT(first.bytes_written, payload.size());
    EXPECT_EQ(queue.bytes(), payload.size() - first.bytes_written);

    // Source is idle: no new appends. A second attempt must not lose data.
    const auto second = queue.flush_to(writer.get(), 64 * 1024);
    ASSERT_EQ(second.status, FlushStatus::would_block);
    EXPECT_EQ(second.bytes_written, 0U);
    EXPECT_EQ(queue.bytes(), payload.size() - first.bytes_written);

    std::vector<std::uint8_t> received = drain_fd(reader.get());
    EXPECT_EQ(received.size(), first.bytes_written);
    EXPECT_TRUE(std::equal(received.begin(), received.end(), payload.begin()));

    // Later flush, still without new source data, drains the remainder.
    flush_until_drained(queue, writer.get(), reader.get(), received);
    EXPECT_EQ(received, payload);
}

TEST(ByteQueueTest, SlowReceiverKeepsRetentionBounded) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds, 4096));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    constexpr std::size_t kCap = 96 * 1024;
    ByteQueue queue(kCap);
    const auto payload = pattern(kCap, 10);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    EXPECT_EQ(queue.append(std::span<const std::uint8_t>(payload).first(1)),
              AppendStatus::exceeds_capacity);

    // Receiver never reads: repeated flush attempts must not grow memory.
    for (int i = 0; i < 50; ++i) {
        const auto result = queue.flush_to(writer.get(), kCap);
        ASSERT_NE(result.status, FlushStatus::error);
        EXPECT_LE(queue.bytes(), kCap);
        EXPECT_LE(queue.capacity_bytes(), kCap + 2 * kChunk);
        if (result.status == FlushStatus::would_block) {
            continue;
        }
        break;
    }

    std::vector<std::uint8_t> received;
    flush_until_drained(queue, writer.get(), reader.get(), received);
    EXPECT_EQ(received, payload);
    EXPECT_LE(queue.capacity_bytes(), 2 * kChunk);
}

TEST(ByteQueueTest, IdleQueueRetainsNoLargeAllocation) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);

    ByteQueue queue(1024 * 1024);
    const auto payload = pattern(1024 * 1024, 11);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);

    std::vector<std::uint8_t> received;
    flush_until_drained(queue, writer.get(), reader.get(), received, 256 * 1024);
    EXPECT_EQ(received, payload);
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(queue.bytes(), 0U);
    // Bounded idle retention: one reusable 16 KiB chunk, not the 1 MiB peak.
    EXPECT_LE(queue.capacity_bytes(), 2 * kChunk);
}

TEST(ByteQueueTest, ReleaseIdleDropsRetainedBlockButKeepsPendingBytes) {
    ByteQueue pending(256 * 1024);
    ASSERT_EQ(pending.append(pattern(1000, 21)), AppendStatus::ok);
    const std::size_t pending_capacity = pending.capacity_bytes();
    pending.release_idle();
    EXPECT_EQ(pending.bytes(), 1000U);
    EXPECT_EQ(pending.capacity_bytes(), pending_capacity);

    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);
    ByteQueue queue(256 * 1024);
    ASSERT_EQ(queue.append(pattern(1000, 22)), AppendStatus::ok);
    ASSERT_EQ(queue.flush_to(writer.get()).status, FlushStatus::drained);
    EXPECT_TRUE(queue.empty());
    EXPECT_GT(queue.capacity_bytes(), 0U);  // one retained idle block
    queue.release_idle();
    EXPECT_EQ(queue.capacity_bytes(), 0U);
    EXPECT_EQ(queue.bytes(), 0U);
}

TEST(ByteQueueTest, ClearDropsPendingBytesAndKeepsRetentionBounded) {
    ByteQueue queue(256 * 1024);
    ASSERT_EQ(queue.append(pattern(200 * 1024, 12)), AppendStatus::ok);
    queue.clear();
    EXPECT_TRUE(queue.empty());
    EXPECT_EQ(queue.bytes(), 0U);
    EXPECT_LE(queue.capacity_bytes(), 2 * kChunk);

    const auto payload = pattern(100, 13);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);
    EXPECT_EQ(queue.bytes(), payload.size());
}

TEST(ByteQueueTest, MoveTransfersPendingBytesAndAccountedLimit) {
    ByteQueue source(1024);
    const auto payload = pattern(777, 15);
    ASSERT_EQ(source.append(payload), AppendStatus::ok);

    ByteQueue moved(std::move(source));
    EXPECT_TRUE(source.empty());
    EXPECT_EQ(source.max_bytes(), 0U);
    EXPECT_EQ(moved.bytes(), payload.size());
    EXPECT_EQ(moved.max_bytes(), 1024U);

    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    UniqueFd reader(fds[0]);
    EXPECT_EQ(moved.flush_to(writer.get()).status, FlushStatus::drained);
    EXPECT_EQ(drain_fd(reader.get()), payload);
}

TEST(ByteQueueTest, MovedFromQueueRejectsAppends) {
    ByteQueue source(64);
    ASSERT_EQ(source.append(pattern(8, 16)), AppendStatus::ok);

    ByteQueue moved(std::move(source));
    EXPECT_TRUE(source.empty());
    EXPECT_EQ(source.bytes(), 0U);
    EXPECT_EQ(source.max_bytes(), 0U);

    // Documented contract: a moved-from queue has a zero limit, so producers
    // must not keep appending to it after a move.
    const std::size_t capacity_before = source.capacity_bytes();
    EXPECT_EQ(source.append(pattern(1, 17)), AppendStatus::exceeds_capacity);
    EXPECT_TRUE(source.empty());
    EXPECT_EQ(source.capacity_bytes(), capacity_before);

    // The destination retained the original limit and pending bytes.
    EXPECT_EQ(moved.append(pattern(56, 18)), AppendStatus::ok);
    EXPECT_EQ(moved.append(pattern(1, 19)), AppendStatus::exceeds_capacity);
    EXPECT_EQ(moved.bytes(), 64U);
}

TEST(ByteQueueTest, PeerCloseReportsErrorWithoutSigpipe) {
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd writer(fds[1]);
    {
        UniqueFd reader(fds[0]);
    }  // peer closed

    ByteQueue queue(1024);
    const auto payload = pattern(16, 14);
    ASSERT_EQ(queue.append(payload), AppendStatus::ok);

    const auto result = queue.flush_to(writer.get(), 1024);
    EXPECT_EQ(result.status, FlushStatus::error);
    EXPECT_TRUE(result.error == EPIPE || result.error == ECONNRESET)
        << "unexpected errno " << result.error;
    // Data is retained: the write failed, nothing was acknowledged.
    EXPECT_EQ(queue.bytes(), payload.size());
    EXPECT_EQ(result.bytes_written, 0U);
}

// ---------------------------------------------------------------------------
// Socket helpers
// ---------------------------------------------------------------------------

TEST(SocketTest, ListenerIsNonBlockingCloexecAndReusable) {
    auto listener = listen_tcp("127.0.0.1", 0, 4);
    ASSERT_TRUE(listener.ok()) << std::strerror(listener.error);

    const int fd = listener.fd.get();
    const int status_flags = ::fcntl(fd, F_GETFL);
    ASSERT_NE(status_flags, -1);
    EXPECT_NE(status_flags & O_NONBLOCK, 0);

    const int descriptor_flags = ::fcntl(fd, F_GETFD);
    ASSERT_NE(descriptor_flags, -1);
    EXPECT_NE(descriptor_flags & FD_CLOEXEC, 0);

    int reuse = 0;
    socklen_t len = sizeof(reuse);
    ASSERT_EQ(::getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, &len), 0);
    EXPECT_NE(reuse, 0);

    const auto local = local_endpoint(fd);
    ASSERT_TRUE(local.has_value());
    EXPECT_EQ(local->address, "127.0.0.1");
    EXPECT_NE(local->port, 0);
    EXPECT_FALSE(peer_endpoint(fd).has_value());
}

TEST(SocketTest, ConnectOptionsBindTheSourceAndRefuseBadOptions) {
    auto listener = listen_tcp("127.0.0.1", 0, 8);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());

    mtdd::io::ConnectOptions source;
    source.bind_address = "127.0.0.2";
    auto client = connect_tcp("127.0.0.1", bound->port, source);
    ASSERT_TRUE(client.ok()) << std::strerror(client.error);
    const auto local = local_endpoint(client.fd.get());
    ASSERT_TRUE(local.has_value());
    EXPECT_EQ(local->address, "127.0.0.2");

    mtdd::io::ConnectOptions loopback;
    loopback.device = "lo";
    auto through_lo = connect_tcp("127.0.0.1", bound->port, loopback);
    // SO_BINDTODEVICE is unprivileged since Linux 5.7; older kernels say EPERM.
    if (!through_lo.ok()) {
        EXPECT_EQ(through_lo.error, EPERM);
    }

    mtdd::io::ConnectOptions missing;
    missing.device = "mtdd-no-such0";
    auto absent = connect_tcp("127.0.0.1", bound->port, missing);
    EXPECT_FALSE(absent.ok());
    mtdd::io::ConnectOptions too_long;
    too_long.device = "an-interface-name-too-long";
    EXPECT_EQ(connect_tcp("127.0.0.1", bound->port, too_long).error, EINVAL);
    mtdd::io::ConnectOptions wrong_family;
    wrong_family.bind_address = "::1";
    EXPECT_EQ(connect_tcp("127.0.0.1", bound->port, wrong_family).error, EAFNOSUPPORT);
}

TEST(SocketTest, NonBlockingConnectAndEndpointTuples) {
    auto listener = listen_tcp("127.0.0.1", 0, 8);
    ASSERT_TRUE(listener.ok()) << std::strerror(listener.error);
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());

    auto client = connect_tcp("127.0.0.1", bound->port);
    ASSERT_TRUE(client.ok()) << std::strerror(client.error);

    if (client.in_progress) {
        pollfd pfd{};
        pfd.fd = client.fd.get();
        pfd.events = POLLOUT;
        ASSERT_EQ(::poll(&pfd, 1, 2000), 1);
        int so_error = 0;
        socklen_t len = sizeof(so_error);
        ASSERT_EQ(::getsockopt(client.fd.get(), SOL_SOCKET, SO_ERROR, &so_error, &len), 0);
        ASSERT_EQ(so_error, 0) << std::strerror(so_error);
    }

    pollfd accept_pfd{};
    accept_pfd.fd = listener.fd.get();
    accept_pfd.events = POLLIN;
    ASSERT_EQ(::poll(&accept_pfd, 1, 2000), 1);
    UniqueFd server(
        ::accept4(listener.fd.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    ASSERT_TRUE(server.valid()) << std::strerror(errno);

    const auto server_local = local_endpoint(server.get());
    ASSERT_TRUE(server_local.has_value());
    EXPECT_EQ(server_local->address, "127.0.0.1");
    EXPECT_EQ(server_local->port, bound->port);

    const auto server_peer = peer_endpoint(server.get());
    ASSERT_TRUE(server_peer.has_value());
    EXPECT_EQ(server_peer->address, "127.0.0.1");

    const auto client_local = local_endpoint(client.fd.get());
    ASSERT_TRUE(client_local.has_value());
    EXPECT_EQ(client_local->address, "127.0.0.1");
    EXPECT_EQ(client_local->port, server_peer->port);

    const auto client_peer = peer_endpoint(client.fd.get());
    ASSERT_TRUE(client_peer.has_value());
    EXPECT_EQ(*client_peer, *bound);
}

TEST(SocketTest, ReusePortAllowsSecondListenerOnSamePort) {
    auto first = listen_tcp("127.0.0.1", 0, 8, true);
    if (!first.ok()) {
        GTEST_SKIP() << "SO_REUSEPORT unavailable: " << std::strerror(first.error);
    }
    const auto bound = local_endpoint(first.fd.get());
    ASSERT_TRUE(bound.has_value());

    auto second = listen_tcp("127.0.0.1", bound->port, 8, true);
    EXPECT_TRUE(second.ok()) << std::strerror(second.error);

    auto conflicting = listen_tcp("127.0.0.1", bound->port, 8, false);
    EXPECT_FALSE(conflicting.ok());
    EXPECT_TRUE(conflicting.error == EADDRINUSE || conflicting.error == EACCES)
        << "unexpected errno " << conflicting.error;
}

TEST(SocketTest, Ipv6LoopbackListenerAndConnect) {
    auto listener = listen_tcp("::1", 0, 4);
    if (!listener.ok()) {
        GTEST_SKIP() << "IPv6 loopback unavailable: " << std::strerror(listener.error);
    }
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    EXPECT_EQ(bound->address, "::1");

    auto client = connect_tcp("::1", bound->port);
    ASSERT_TRUE(client.ok()) << std::strerror(client.error);

    pollfd pfd{};
    pfd.fd = listener.fd.get();
    pfd.events = POLLIN;
    ASSERT_EQ(::poll(&pfd, 1, 2000), 1);
    UniqueFd server(
        ::accept4(listener.fd.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    ASSERT_TRUE(server.valid()) << std::strerror(errno);

    const auto peer = peer_endpoint(server.get());
    ASSERT_TRUE(peer.has_value());
    EXPECT_EQ(peer->address, "::1");
}

TEST(SocketTest, EndpointHelpersRejectInvalidAndNonIpDescriptors) {
    EXPECT_FALSE(local_endpoint(-1).has_value());
    EXPECT_FALSE(peer_endpoint(-1).has_value());

    int pipe_fds[2];
    ASSERT_EQ(::pipe(pipe_fds), 0);
    UniqueFd read_end(pipe_fds[0]);
    UniqueFd write_end(pipe_fds[1]);
    EXPECT_FALSE(local_endpoint(read_end.get()).has_value());
    EXPECT_FALSE(peer_endpoint(read_end.get()).has_value());

    UniqueFd unconnected(::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(unconnected.valid()) << std::strerror(errno);
    const auto local = local_endpoint(unconnected.get());
    ASSERT_TRUE(local.has_value());
    EXPECT_EQ(local->address, "0.0.0.0");
    EXPECT_EQ(local->port, 0);
    EXPECT_FALSE(peer_endpoint(unconnected.get()).has_value());
}

TEST(SocketTest, AddressParsingRejectsEmbeddedNulAndOverlongInput) {
    const char raw[] = "127.0.0.1\0evil";
    const std::string_view with_nul(raw, sizeof(raw) - 1);
    ASSERT_GT(with_nul.size(), std::string_view("127.0.0.1").size());

    const auto nul_listener = listen_tcp(with_nul, 0);
    EXPECT_FALSE(nul_listener.ok());
    EXPECT_EQ(nul_listener.error, EINVAL);

    const auto nul_connect = connect_tcp(with_nul, 443);
    EXPECT_FALSE(nul_connect.ok());
    EXPECT_EQ(nul_connect.error, EINVAL);

    // 46 characters exceeds INET6_ADDRSTRLEN's maximum presentation length.
    const std::string overlong(46, 'a');
    const auto long_listener = listen_tcp(overlong, 0);
    EXPECT_FALSE(long_listener.ok());
    EXPECT_EQ(long_listener.error, EINVAL);
}

TEST(SocketTest, InvalidNumericEndpointsAreRejected) {
    const auto bad_v4 = listen_tcp("999.999.999.999", 0);
    EXPECT_FALSE(bad_v4.ok());
    EXPECT_EQ(bad_v4.error, EINVAL);

    const auto bad_v6 = listen_tcp("::gg", 0);
    EXPECT_FALSE(bad_v6.ok());
    EXPECT_EQ(bad_v6.error, EINVAL);

    const auto empty = connect_tcp("", 80);
    EXPECT_FALSE(empty.ok());
    EXPECT_EQ(empty.error, EINVAL);

    // Hostnames are not resolved: numeric endpoints only.
    const auto hostname = connect_tcp("localhost", 80);
    EXPECT_FALSE(hostname.ok());
    EXPECT_EQ(hostname.error, EINVAL);
}

}  // namespace

TEST(SocketTest, NumericAddressHelpersStayOffline) {
    namespace io = mtdd::io;
    EXPECT_TRUE(io::is_numeric_address("127.0.0.1"));
    EXPECT_TRUE(io::is_numeric_address("::1"));
    EXPECT_TRUE(io::is_numeric_address("8.8.8.8"));
    EXPECT_FALSE(io::is_numeric_address("github.com"));
    EXPECT_FALSE(io::is_numeric_address(""));
    EXPECT_FALSE(io::is_numeric_address("999.999.999.999"));

    // Literal addresses pass through without DNS, so this is offline-safe.
    const auto resolved = io::resolve_numeric_host("127.0.0.1");
    ASSERT_TRUE(resolved.has_value());
    EXPECT_EQ(*resolved, "127.0.0.1");
    const auto v6 = io::resolve_numeric_host("::1");
    ASSERT_TRUE(v6.has_value());
    EXPECT_EQ(*v6, "::1");

    const auto hosts_v4 = io::resolve_numeric_hosts("127.0.0.1");
    ASSERT_EQ(hosts_v4.size(), 1U);
    EXPECT_EQ(hosts_v4[0], "127.0.0.1");
    const auto hosts_v6 = io::resolve_numeric_hosts("::1");
    ASSERT_EQ(hosts_v6.size(), 1U);
    EXPECT_EQ(hosts_v6[0], "::1");
    EXPECT_TRUE(io::resolve_numeric_hosts("").empty());
}

TEST(SocketOptionsTest, TcpNotsentLowatAcceptsValidTcpSocketAndRejectsInvalidFd) {
    mtdd::io::UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(fd.valid());
    EXPECT_FALSE(mtdd::io::set_tcp_notsent_lowat(-1, 32768U));
#ifdef TCP_NOTSENT_LOWAT
    EXPECT_TRUE(mtdd::io::set_tcp_notsent_lowat(fd.get(), 32768U));
#endif
}

TEST(SocketOptionsTest, UserTimeoutAndKeepaliveAreApplied) {
    mtdd::io::UniqueFd fd(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
    ASSERT_TRUE(fd.valid());
    ASSERT_TRUE(mtdd::io::set_tcp_user_timeout(fd.get(), 90000));
    unsigned timeout = 0;
    socklen_t length = sizeof(timeout);
    ASSERT_EQ(::getsockopt(fd.get(), IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, &length), 0);
    EXPECT_EQ(timeout, 90000U);
    // Zero restores the kernel default before close().
    EXPECT_TRUE(mtdd::io::set_tcp_user_timeout(fd.get(), 0));
    ASSERT_EQ(::getsockopt(fd.get(), IPPROTO_TCP, TCP_USER_TIMEOUT, &timeout, &length), 0);
    EXPECT_EQ(timeout, 0U);

    ASSERT_TRUE(mtdd::io::set_tcp_keepalive(fd.get(), 60, 15, 4));
    int idle = 0;
    length = sizeof(idle);
    ASSERT_EQ(::getsockopt(fd.get(), IPPROTO_TCP, TCP_KEEPIDLE, &idle, &length), 0);
    EXPECT_EQ(idle, 60);
    EXPECT_FALSE(mtdd::io::set_tcp_user_timeout(-1, 1000));
}

TEST(SocketOptionsTest, EndpointFromAcceptAddressMatchesPeerEndpoint) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(4433);
    ASSERT_EQ(::inet_pton(AF_INET, "203.0.113.7", &address.sin_addr), 1);
    const auto endpoint = mtdd::io::endpoint_from_address(&address, sizeof(address));
    ASSERT_TRUE(endpoint.has_value());
    EXPECT_EQ(endpoint->address, "203.0.113.7");
    EXPECT_EQ(endpoint->port, 4433);
    EXPECT_FALSE(mtdd::io::endpoint_from_address(&address, 2).has_value());
    EXPECT_FALSE(mtdd::io::endpoint_from_address(nullptr, 0).has_value());
}

// ---------------------------------------------------------------------------
// ReactorRing (raw io_uring). Each test skips when this host cannot create a
// ring (kernel older than 6.1, a seccomp profile, kernel.io_uring_disabled):
// the runtime then stays on epoll, which is not a failure here.
// ---------------------------------------------------------------------------

namespace {

using mtdd::io::ReactorRing;
using RingCompletion = ReactorRing::Completion;
using SteadyClock = std::chrono::steady_clock;

constexpr int kRingBuffers = static_cast<int>(ReactorRing::buffer_count);

std::unique_ptr<ReactorRing> try_make_ring(std::string& why) {
    try {
        return std::make_unique<ReactorRing>();
    } catch (const std::system_error& error) {
        why = std::string("io_uring unavailable: ") + error.what();
        return nullptr;
    }
}

// Waits until `count` completions arrived or `budget_ms` passed; completions
// beyond `count` stay in the ring.
std::vector<RingCompletion> collect(ReactorRing& ring, std::size_t count, int budget_ms = 3000) {
    std::vector<RingCompletion> out;
    std::array<RingCompletion, 64> batch{};
    const auto deadline = SteadyClock::now() + std::chrono::milliseconds(budget_ms);
    while (out.size() < count && SteadyClock::now() < deadline) {
        const std::size_t room = std::min(batch.size(), count - out.size());
        const std::size_t got = ring.wait(std::span<RingCompletion>(batch.data(), room), 50);
        out.insert(out.end(), batch.begin(), batch.begin() + static_cast<std::ptrdiff_t>(got));
    }
    return out;
}

// A loopback client whose non-blocking connect has completed.
UniqueFd connect_loopback(std::uint16_t port) {
    auto client = connect_tcp("127.0.0.1", port);
    if (!client.ok()) return {};
    if (client.in_progress) {
        pollfd writable{client.fd.get(), POLLOUT, 0};
        int error = 0;
        socklen_t length = sizeof(error);
        if (::poll(&writable, 1, 2000) != 1 ||
            ::getsockopt(client.fd.get(), SOL_SOCKET, SO_ERROR, &error, &length) != 0 ||
            error != 0) {
            return {};
        }
    }
    return std::move(client.fd);
}

// Connections waiting in a listener's accept queue: for a listening socket
// TCP_INFO reports that length in tcpi_unacked.
int accept_queue_length(int listener) {
    tcp_info info{};
    socklen_t length = sizeof(info);
    if (::getsockopt(listener, IPPROTO_TCP, TCP_INFO, &info, &length) != 0) return -1;
    return static_cast<int>(info.tcpi_unacked);
}

bool wait_for_accept_queue(int listener, int expected) {
    const auto deadline = SteadyClock::now() + std::chrono::seconds(2);
    while (SteadyClock::now() < deadline) {
        if (accept_queue_length(listener) == expected) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    return false;
}

// True when the peer of `fd` closes its end within `timeout_ms`.
bool peer_closed(int fd, int timeout_ms) {
    pollfd readable{fd, POLLIN, 0};
    if (::poll(&readable, 1, timeout_ms) != 1) return false;
    char byte = 0;
    return ::recv(fd, &byte, 1, MSG_DONTWAIT) == 0;
}

std::uint16_t local_port(int fd) {
    const auto endpoint = local_endpoint(fd);
    return endpoint ? endpoint->port : std::uint16_t{0};
}

std::uint16_t peer_port(int fd) {
    const auto endpoint = peer_endpoint(fd);
    return endpoint ? endpoint->port : std::uint16_t{0};
}

bool send_byte(int fd, std::uint8_t byte) {
    return ::send(fd, &byte, 1, MSG_NOSIGNAL) == 1;
}

int open_descriptor_count() {
    DIR* directory = ::opendir("/proc/self/fd");
    if (directory == nullptr) return -1;
    int count = 0;
    while (const dirent* entry = ::readdir(directory)) {
        if (entry->d_name[0] != '.') ++count;
    }
    ::closedir(directory);
    return count;
}

}  // namespace

TEST(ReactorRingTest, OffersAFixedPoolOfProvidedBuffers) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    const auto first = ring->buffer(0);
    const auto last = ring->buffer(kRingBuffers - 1);
    ASSERT_EQ(first.size(), ReactorRing::buffer_size);
    ASSERT_EQ(last.size(), ReactorRing::buffer_size);
    EXPECT_EQ(static_cast<std::size_t>(last.data() - first.data()),
              (ReactorRing::buffer_count - 1) * ReactorRing::buffer_size);
    EXPECT_TRUE(ring->buffer(-1).empty());
    EXPECT_TRUE(ring->buffer(kRingBuffers).empty());
    // Ids that no completion handed out are ignored, never queued twice.
    ring->recycle(-1);
    ring->recycle(0);
    ring->recycle(kRingBuffers);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
}

TEST(ReactorRingTest, WaitTimesOutWithNoCompletions) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    std::array<RingCompletion, 4> out{};
    const auto start = SteadyClock::now();
    EXPECT_EQ(ring->wait(out, 40), 0U);
    const auto elapsed = SteadyClock::now() - start;
    EXPECT_GE(elapsed, std::chrono::milliseconds(30));
    EXPECT_LT(elapsed, std::chrono::seconds(2));
    // No room for completions: submit only, never sleep.
    const auto again = SteadyClock::now();
    EXPECT_EQ(ring->wait(std::span<RingCompletion>(), 1000), 0U);
    EXPECT_LT(SteadyClock::now() - again, std::chrono::milliseconds(500));
}

TEST(ReactorRingTest, MultishotAcceptStaysArmedAndDeliversNonblockingCloexecSockets) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    auto listener = listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    ring->accept(listener.fd.get(), ReactorRing::accept_tag);
    ring->submit();

    std::vector<UniqueFd> clients;
    std::vector<UniqueFd> accepted;
    // One request keeps accepting across wait() calls.
    for (int round = 0; round < 2; ++round) {
        for (int i = 0; i < 3; ++i) {
            clients.push_back(connect_loopback(bound->port));
            ASSERT_TRUE(clients.back().valid());
        }
        const auto completions = collect(*ring, 3);
        ASSERT_EQ(completions.size(), 3U) << "round " << round;
        for (const auto& completion : completions) {
            EXPECT_EQ(completion.tag, ReactorRing::accept_tag);
            EXPECT_TRUE(completion.more);
            EXPECT_EQ(completion.buffer_id, -1);
            ASSERT_GE(completion.result, 0);
            accepted.emplace_back(completion.result);
        }
    }

    std::set<std::uint16_t> client_ports;
    for (const auto& client : clients) client_ports.insert(local_port(client.get()));
    std::set<std::uint16_t> peer_ports;
    for (const auto& peer : accepted) {
        const int status_flags = ::fcntl(peer.get(), F_GETFL);
        ASSERT_GE(status_flags, 0);
        EXPECT_NE(status_flags & O_NONBLOCK, 0);
        const int descriptor_flags = ::fcntl(peer.get(), F_GETFD);
        ASSERT_GE(descriptor_flags, 0);
        EXPECT_NE(descriptor_flags & FD_CLOEXEC, 0);
        peer_ports.insert(peer_port(peer.get()));
    }
    EXPECT_EQ(peer_ports, client_ports);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
}

TEST(ReactorRingTest, ReceiveTakesAProvidedBufferOnlyWhenDataArrives) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    constexpr std::uint64_t kTag = 42;

    ring->receive(reader.get(), kTag);
    std::array<RingCompletion, 4> out{};
    // POLL_FIRST: without data the receive is parked and holds no buffer.
    EXPECT_EQ(ring->wait(out, 0), 0U);
    const std::string hello = "hello";
    ASSERT_EQ(::send(writer.get(), hello.data(), hello.size(), MSG_NOSIGNAL), 5);
    const auto done = collect(*ring, 1);
    ASSERT_EQ(done.size(), 1U);
    EXPECT_EQ(done[0].tag, kTag);
    EXPECT_EQ(done[0].result, 5);
    EXPECT_FALSE(done[0].more);
    ASSERT_GE(done[0].buffer_id, 0);
    ASSERT_LT(done[0].buffer_id, kRingBuffers);
    const auto bytes = ring->buffer(done[0].buffer_id).first(5);
    EXPECT_EQ(std::string(bytes.begin(), bytes.end()), hello);
    ring->recycle(done[0].buffer_id);

    // One receive fills at most one buffer: 10000 bytes arrive in parts.
    const auto payload = pattern(10000, 3);
    ASSERT_EQ(::send(writer.get(), payload.data(), payload.size(), MSG_NOSIGNAL), 10000);
    std::vector<std::uint8_t> received;
    while (received.size() < payload.size()) {
        ring->receive(reader.get(), kTag);
        const auto part = collect(*ring, 1);
        ASSERT_EQ(part.size(), 1U);
        ASSERT_GT(part[0].result, 0);
        ASSERT_LE(part[0].result, static_cast<int>(ReactorRing::buffer_size));
        ASSERT_GE(part[0].buffer_id, 0);
        const auto chunk =
            ring->buffer(part[0].buffer_id).first(static_cast<std::size_t>(part[0].result));
        received.insert(received.end(), chunk.begin(), chunk.end());
        ring->recycle(part[0].buffer_id);
    }
    EXPECT_EQ(received, payload);
}

TEST(ReactorRingTest, RecycledBuffersCycleThroughTheWholePool) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    std::set<int> seen;
    for (std::size_t i = 0; i < 3 * ReactorRing::buffer_count; ++i) {
        ring->receive(reader.get(), 7);
        const auto byte = static_cast<std::uint8_t>(i);
        ASSERT_TRUE(send_byte(writer.get(), byte));
        const auto done = collect(*ring, 1);
        ASSERT_EQ(done.size(), 1U) << "receive " << i;
        ASSERT_EQ(done[0].result, 1);
        ASSERT_GE(done[0].buffer_id, 0);
        EXPECT_EQ(ring->buffer(done[0].buffer_id)[0], byte);
        seen.insert(done[0].buffer_id);
        ring->recycle(done[0].buffer_id);
    }
    EXPECT_EQ(seen.size(), ReactorRing::buffer_count);
}

TEST(ReactorRingTest, ExhaustedPoolFailsReceiveWithEnobufsAndDuplicateRecycleIsIgnored) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    const auto take = [&](std::uint64_t tag) {
        ring->receive(reader.get(), tag);
        EXPECT_TRUE(send_byte(writer.get(), 0x5a));
        const auto done = collect(*ring, 1);
        return done.empty() ? RingCompletion{0, -ETIMEDOUT, false, -1} : done[0];
    };

    // Recycling one buffer twice must not put it into the ring twice.
    const auto once = take(100);
    ASSERT_GE(once.buffer_id, 0);
    ring->recycle(once.buffer_id);
    ring->recycle(once.buffer_id);

    std::vector<int> held;
    for (std::size_t i = 0; i < ReactorRing::buffer_count; ++i) {
        const auto done = take(200 + i);
        ASSERT_EQ(done.result, 1) << "receive " << i;
        ASSERT_GE(done.buffer_id, 0);
        held.push_back(done.buffer_id);
    }
    // Every buffer is lent out: the next receive fails and its byte stays queued.
    const auto starved = take(900);
    EXPECT_EQ(starved.tag, 900U);
    EXPECT_EQ(starved.result, -ENOBUFS);
    EXPECT_EQ(starved.buffer_id, -1);
    EXPECT_FALSE(starved.more);

    for (const int id : held) ring->recycle(id);
    ring->receive(reader.get(), 901);
    const auto recovered = collect(*ring, 1);
    ASSERT_EQ(recovered.size(), 1U);
    EXPECT_EQ(recovered[0].result, 1);
    ASSERT_GE(recovered[0].buffer_id, 0);
    ring->recycle(recovered[0].buffer_id);
}

TEST(ReactorRingTest, ReceiveReportsEndOfStream) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    ring->receive(reader.get(), 8);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
    writer.close();
    const auto done = collect(*ring, 1);
    ASSERT_EQ(done.size(), 1U);
    EXPECT_EQ(done[0].tag, 8U);
    EXPECT_EQ(done[0].result, 0);
    EXPECT_FALSE(done[0].more);
    if (done[0].buffer_id >= 0) ring->recycle(done[0].buffer_id);
}

TEST(ReactorRingTest, FailedRequestsCompleteWithErrnoAndTheRestOfTheBatchRuns) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    // One submit in which every request but the cancel fails (SUBMIT_ALL).
    ring->receive(-1, 31);
    ring->poll_readable(-1, 32);
    ring->accept(-1, ReactorRing::accept_tag);
    ring->cancel(4242);
    const auto done = collect(*ring, 4);
    ASSERT_EQ(done.size(), 4U);
    for (const auto& completion : done) {
        EXPECT_FALSE(completion.more);
        EXPECT_EQ(completion.buffer_id, -1);
        if (completion.tag == 0) {
            EXPECT_TRUE(completion.result == 0 || completion.result == -ENOENT) << completion.result;
        } else {
            EXPECT_EQ(completion.result, -EBADF) << "tag " << completion.tag;
        }
    }
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
}

TEST(ReactorRingTest, CancelEndsTheRequestAndCompletesUnderTagZero) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    constexpr std::uint64_t kTag = 99;
    ring->receive(reader.get(), kTag);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);

    ring->cancel(kTag);
    const auto done = collect(*ring, 2);
    ASSERT_EQ(done.size(), 2U);
    const auto cancelled =
        std::find_if(done.begin(), done.end(), [](const auto& c) { return c.tag == 0; });
    const auto original =
        std::find_if(done.begin(), done.end(), [](const auto& c) { return c.tag == kTag; });
    ASSERT_NE(cancelled, done.end());
    ASSERT_NE(original, done.end());
    EXPECT_EQ(cancelled->result, 1);  // number of requests cancelled
    EXPECT_EQ(original->result, -ECANCELED);
    EXPECT_FALSE(original->more);
    EXPECT_EQ(original->buffer_id, -1);

    // The cancelled receive took nothing: later bytes reach a plain recv().
    ASSERT_TRUE(send_byte(writer.get(), 'x'));
    pollfd readable{reader.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&readable, 1, 1000), 1);
    char byte = 0;
    EXPECT_EQ(::recv(reader.get(), &byte, 1, MSG_DONTWAIT), 1);
    EXPECT_EQ(byte, 'x');

    // Cancelling a tag with nothing in flight still completes, harmlessly.
    ring->cancel(12345);
    const auto nothing = collect(*ring, 1);
    ASSERT_EQ(nothing.size(), 1U);
    EXPECT_EQ(nothing[0].tag, 0U);
    EXPECT_TRUE(nothing[0].result == 0 || nothing[0].result == -ENOENT) << nothing[0].result;
}

TEST(ReactorRingTest, PollReadableReportsAReadyEpollDescriptor) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    UniqueFd epoll(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(epoll.valid());
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    epoll_event interest{};
    interest.events = EPOLLIN;
    ASSERT_EQ(::epoll_ctl(epoll.get(), EPOLL_CTL_ADD, reader.get(), &interest), 0);

    ring->poll_readable(epoll.get(), 5);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
    ASSERT_TRUE(send_byte(writer.get(), 1));
    auto done = collect(*ring, 1);
    ASSERT_EQ(done.size(), 1U);
    EXPECT_EQ(done[0].tag, 5U);
    EXPECT_NE(done[0].result & POLLIN, 0);
    EXPECT_FALSE(done[0].more);
    EXPECT_EQ(done[0].buffer_id, -1);
    std::array<epoll_event, 4> events{};
    EXPECT_EQ(::epoll_wait(epoll.get(), events.data(), static_cast<int>(events.size()), 0), 1);

    // One-shot, checked when armed: still readable, so it fires at once.
    ring->poll_readable(epoll.get(), 6);
    done = collect(*ring, 1);
    ASSERT_EQ(done.size(), 1U);
    EXPECT_EQ(done[0].tag, 6U);
    EXPECT_NE(done[0].result & POLLIN, 0);
}

TEST(ReactorRingTest, AutoSubmitsWhenTheQueueFillsAndKeepsOverflowedCompletions) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    // Far more than 512 SQEs and 4096 CQEs: completions overflow (NODROP).
    // Each request fails at once (EBADF) under its own tag, so a lost or
    // overwritten SQE shows up as a missing or repeated tag.
    constexpr std::size_t kRequests = 20000;
    constexpr std::uint64_t kFirstTag = 1'000'000;
    for (std::size_t i = 0; i < kRequests; ++i) ring->receive(-1, kFirstTag + i);
    std::vector<int> arrivals(kRequests, 0);
    std::size_t seen = 0;
    std::size_t unexpected = 0;
    std::array<RingCompletion, 256> out{};
    const auto deadline = SteadyClock::now() + std::chrono::seconds(10);
    while (seen < kRequests && SteadyClock::now() < deadline) {
        const std::size_t got = ring->wait(out, 50);
        for (std::size_t i = 0; i < got; ++i) {
            const std::uint64_t index = out[i].tag - kFirstTag;
            if (out[i].tag < kFirstTag || index >= kRequests || out[i].result != -EBADF ||
                out[i].buffer_id != -1) {
                ++unexpected;
            } else {
                ++arrivals[index];
            }
        }
        seen += got;
    }
    EXPECT_EQ(seen, kRequests);
    EXPECT_EQ(unexpected, 0U);
    EXPECT_EQ(std::count(arrivals.begin(), arrivals.end(), 1), static_cast<std::ptrdiff_t>(kRequests));
    EXPECT_EQ(ring->wait(out, 0), 0U);
}

TEST(ReactorRingTest, AcceptThatCannotPostIntoAFullQueueStillDeliversItsSocket) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    auto listener = listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    ring->accept(listener.fd.get(), ReactorRing::accept_tag);
    ring->submit();

    // Fill the completion queue, and spill into the overflow list, unreaped.
    constexpr std::size_t kFill = 4096 + 64;
    for (std::size_t i = 0; i < kFill; ++i) ring->cancel(5'000'000 + i);
    ring->submit();
    auto client = connect_loopback(bound->port);
    ASSERT_TRUE(client.valid());
    ASSERT_TRUE(wait_for_accept_queue(listener.fd.get(), 1));
    // A queued request makes the next wait() enter the kernel and run the accept.
    ring->cancel(6'000'000);

    std::optional<RingCompletion> accepted;
    std::size_t cancels = 0;
    std::array<RingCompletion, 256> out{};
    const auto deadline = SteadyClock::now() + std::chrono::seconds(5);
    while ((!accepted || cancels < kFill + 1) && SteadyClock::now() < deadline) {
        const std::size_t got = ring->wait(out, 50);
        for (std::size_t i = 0; i < got; ++i) {
            if (out[i].tag == ReactorRing::accept_tag) {
                accepted = out[i];
            } else if (out[i].tag == 0) {
                ++cancels;
            }
        }
    }
    ASSERT_TRUE(accepted.has_value());
    EXPECT_EQ(cancels, kFill + 1);
    ASSERT_GE(accepted->result, 0);
    UniqueFd first(accepted->result);
    EXPECT_EQ(peer_port(first.get()), local_port(client.get()));
    // A multishot accept that cannot post directly ends (more == false) with
    // the socket in its last completion; the owner re-arms it.
    if (!accepted->more) ring->accept(listener.fd.get(), ReactorRing::accept_tag);

    auto second_client = connect_loopback(bound->port);
    ASSERT_TRUE(second_client.valid());
    const auto next = collect(*ring, 1);
    ASSERT_EQ(next.size(), 1U);
    EXPECT_EQ(next[0].tag, ReactorRing::accept_tag);
    ASSERT_GE(next[0].result, 0);
    UniqueFd second(next[0].result);
    EXPECT_TRUE(next[0].more);
}

TEST(ReactorRingTest, DestructorClosesAcceptedSocketsNobodyReaped) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    auto listener = listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    std::vector<UniqueFd> clients;
    for (int i = 0; i < 3; ++i) {
        clients.push_back(connect_loopback(bound->port));
        ASSERT_TRUE(clients.back().valid());
    }
    ASSERT_TRUE(wait_for_accept_queue(listener.fd.get(), 3));

    ring->accept(listener.fd.get(), ReactorRing::accept_tag);
    std::array<RingCompletion, 1> one{};
    ASSERT_EQ(ring->wait(one, 1000), 1U);
    ASSERT_EQ(one[0].tag, ReactorRing::accept_tag);
    ASSERT_GE(one[0].result, 0);
    UniqueFd kept(one[0].result);
    // The kernel drained the whole backlog in that call: two more sockets sit
    // in the completion queue, never returned by wait().
    ASSERT_EQ(accept_queue_length(listener.fd.get()), 0);
    ring.reset();

    const std::uint16_t kept_peer = peer_port(kept.get());
    int closed = 0;
    for (const auto& client : clients) {
        if (local_port(client.get()) == kept_peer) {
            EXPECT_FALSE(peer_closed(client.get(), 50));
        } else {
            EXPECT_TRUE(peer_closed(client.get(), 2000));
            ++closed;
        }
    }
    EXPECT_EQ(closed, 2);

    // The multishot accept was cancelled: new connections reach accept4().
    auto late = connect_loopback(bound->port);
    ASSERT_TRUE(late.valid());
    pollfd pending{listener.fd.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&pending, 1, 2000), 1);
    UniqueFd plain(::accept4(listener.fd.get(), nullptr, nullptr, SOCK_CLOEXEC));
    EXPECT_TRUE(plain.valid());
}

TEST(ReactorRingTest, DestructorCancelsEveryArmedRequestPromptly) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    auto listener = listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    UniqueFd epoll(::epoll_create1(EPOLL_CLOEXEC));
    ASSERT_TRUE(epoll.valid());

    ring->accept(listener.fd.get(), ReactorRing::accept_tag);
    ring->receive(reader.get(), 21);
    ring->poll_readable(epoll.get(), 22);
    std::array<RingCompletion, 4> out{};
    ASSERT_EQ(ring->wait(out, 0), 0U);  // all three parked in the kernel
    ring->receive(reader.get(), 23);    // prepared, never submitted
    const auto start = SteadyClock::now();
    ring.reset();
    EXPECT_LT(SteadyClock::now() - start, std::chrono::milliseconds(500));

    // Nothing survived the ring: bytes and connections reach plain syscalls.
    ASSERT_TRUE(send_byte(writer.get(), 'z'));
    pollfd readable{reader.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&readable, 1, 1000), 1);
    char byte = 0;
    EXPECT_EQ(::recv(reader.get(), &byte, 1, MSG_DONTWAIT), 1);
    EXPECT_EQ(byte, 'z');
    auto client = connect_loopback(bound->port);
    ASSERT_TRUE(client.valid());
    pollfd pending{listener.fd.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&pending, 1, 2000), 1);
    UniqueFd plain(::accept4(listener.fd.get(), nullptr, nullptr, SOCK_CLOEXEC));
    EXPECT_TRUE(plain.valid());
}

TEST(ReactorRingTest, CloseSaysWhetherTheKernelStillUsesCallerMemory) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd reader(fds[0]);
    UniqueFd writer(fds[1]);
    std::vector<std::uint8_t> memory(1U << 20);
    ring->receive_into(reader.get(), memory.data(), memory.size(), 42);
    ring->submit();
    EXPECT_TRUE(ring->close()) << "a cancelled receive has let go of its buffer";
    EXPECT_TRUE(ring->close());

    ring = try_make_ring(why);
    ASSERT_TRUE(ring);
    if (!ring->has_send_zc()) GTEST_SKIP() << "no SEND_ZC";
    auto listener = listen_tcp("127.0.0.1", 0);
    ASSERT_TRUE(listener.ok());
    const auto bound = local_endpoint(listener.fd.get());
    ASSERT_TRUE(bound.has_value());
    const UniqueFd silent = connect_loopback(bound->port);  // never reads
    ASSERT_TRUE(silent.valid());
    pollfd entry{listener.fd.get(), POLLIN, 0};
    ASSERT_EQ(::poll(&entry, 1, 2000), 1);
    const UniqueFd peer(::accept4(listener.fd.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
    ASSERT_TRUE(peer.valid());
    // Zero-copy sends until the socket is full: the last bytes wait in the send
    // queue, still in this memory.
    int result = 1;
    for (std::uint64_t tag = 100; result > 0 && tag < 200; ++tag) {
        ring->send_from(peer.get(), memory.data(), memory.size(), tag, true);
        std::array<RingCompletion, 4> out{};
        result = 0;
        for (int tries = 0; result == 0 && tries < 100; ++tries) {
            const std::size_t count = ring->wait(out, 20);
            for (std::size_t i = 0; i < count; ++i) {
                if (out[i].tag == tag && !out[i].notif) result = out[i].result;
            }
        }
    }
    ASSERT_EQ(result, -EAGAIN);
    if (ring->close()) GTEST_SKIP() << "this kernel copied the unsent bytes";
}

TEST(ReactorRingTest, RejectsReservedTagsWithoutQueueingAnything) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    int fds[2];
    ASSERT_TRUE(make_socketpair(fds));
    UniqueFd a(fds[0]);
    UniqueFd b(fds[1]);
    EXPECT_THROW(ring->poll_readable(a.get(), 0), std::invalid_argument);
    EXPECT_THROW(ring->receive(a.get(), 0), std::invalid_argument);
    EXPECT_THROW(ring->cancel(0), std::invalid_argument);
    EXPECT_THROW(ring->poll_readable(a.get(), ReactorRing::accept_tag), std::invalid_argument);
    EXPECT_THROW(ring->receive(a.get(), ReactorRing::accept_tag), std::invalid_argument);
    EXPECT_THROW(ring->accept(a.get(), ReactorRing::accept_tag + 1), std::invalid_argument);
    std::array<RingCompletion, 4> out{};
    EXPECT_EQ(ring->wait(out, 0), 0U);
}

TEST(ReactorRingTest, OnlyTheCreatingThreadDrivesTheRing) {
    std::string why;
    auto ring = try_make_ring(why);
    if (!ring) GTEST_SKIP() << why;
    ring->cancel(777);  // prepared here, submitted by nobody yet
    int submit_error = 0;
    int wait_error = 0;
    std::thread other([&] {
        try {
            ring->submit();
        } catch (const std::system_error& error) {
            submit_error = error.code().value();
        }
        std::array<RingCompletion, 4> out{};
        try {
            (void)ring->wait(out, 0);
        } catch (const std::system_error& error) {
            wait_error = error.code().value();
        }
    });
    other.join();
    EXPECT_EQ(submit_error, EEXIST);
    EXPECT_EQ(wait_error, EEXIST);
    // The owner thread still submits the queued request and reaps it.
    const auto done = collect(*ring, 1);
    ASSERT_EQ(done.size(), 1U);
    EXPECT_EQ(done[0].tag, 0U);
}

#if defined(__NR_io_uring_setup) && defined(__NR_io_uring_enter) && \
    defined(__NR_io_uring_register) && defined(SECCOMP_MODE_FILTER)
namespace {

// Runs in a forked child. Denies one io_uring system call with EPERM, as a
// container seccomp profile does, and expects a std::system_error carrying
// EPERM from a constructor that leaves no descriptor behind.
int construct_under_seccomp(long denied) {
    sock_filter filter[] = {
        {static_cast<std::uint16_t>(BPF_LD | BPF_W | BPF_ABS), 0, 0,
         static_cast<std::uint32_t>(offsetof(seccomp_data, nr))},
        {static_cast<std::uint16_t>(BPF_JMP | BPF_JEQ | BPF_K), 0, 1,
         static_cast<std::uint32_t>(denied)},
        {static_cast<std::uint16_t>(BPF_RET | BPF_K), 0, 0, SECCOMP_RET_ERRNO | EPERM},
        {static_cast<std::uint16_t>(BPF_RET | BPF_K), 0, 0, SECCOMP_RET_ALLOW},
    };
    sock_fprog program{static_cast<unsigned short>(std::size(filter)), filter};
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 10;
    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0) return 11;
    const int before = open_descriptor_count();
    try {
        ReactorRing ring;
        return 1;
    } catch (const std::system_error& error) {
        if (error.code().value() != EPERM) return 2;
    } catch (...) {
        return 3;
    }
    return open_descriptor_count() == before ? 0 : 4;
}

}  // namespace

TEST(ReactorRingTest, SeccompDeniedIoUringFailsWithSystemErrorAndLeaksNothing) {
    {
        std::string why;
        if (!try_make_ring(why)) GTEST_SKIP() << why;
    }
    for (const long denied :
         {long{__NR_io_uring_setup}, long{__NR_io_uring_register}, long{__NR_io_uring_enter}}) {
        const pid_t child = ::fork();
        ASSERT_GE(child, 0);
        if (child == 0) ::_exit(construct_under_seccomp(denied));
        int status = 0;
        ASSERT_EQ(::waitpid(child, &status, 0), child);
        ASSERT_TRUE(WIFEXITED(status)) << "syscall " << denied;
        EXPECT_EQ(WEXITSTATUS(status), 0) << "syscall " << denied;
    }
}
#endif
