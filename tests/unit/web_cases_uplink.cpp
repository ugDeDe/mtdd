// WEB session uplink storage: a backend that always leaves a tail must not
// make the stream's queue grow with every byte it ever carried, and dropping
// the written prefix must keep bytes, order, credit, duplicates and close
// accounting exactly as they were.

#include "mtdd/web_session.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace mtdd::web {

// Friend of Session: the uplink storage behind uplink(id).
struct SessionProbe {
    static std::size_t capacity(const Session& session, std::uint32_t id) {
        return session.streams_.at(id).up.capacity();
    }
    static std::size_t offset(const Session& session, std::uint32_t id) {
        return session.streams_.at(id).up_offset;
    }
};

namespace {

using Bytes = std::vector<std::uint8_t>;

// Position-dependent bytes: a shifted, dropped or repeated byte shows.
Bytes payload(std::size_t offset, std::size_t size) {
    Bytes bytes(size);
    for (std::size_t i = 0; i < size; ++i) {
        const auto pos = offset + i;
        bytes[i] = static_cast<std::uint8_t>((pos * 17) ^ (pos >> 8) ^ (pos >> 17));
    }
    return bytes;
}

bool same(std::span<const std::uint8_t> got, std::size_t offset) {
    const auto expected = payload(offset, got.size());
    return std::equal(got.begin(), got.end(), expected.begin());
}

Bytes data_frame(std::size_t offset, std::size_t size, std::uint32_t stream = 1) {
    Bytes batch;
    append_frame(batch, FrameType::data, stream, payload(offset, size));
    return batch;
}

Bytes message(std::uint64_t seq, const Bytes& batch) {
    Bytes out(kMessageBatchHeader);
    out[0] = kMessageBatch;
    for (std::size_t i = 0; i < 8; ++i) out[8 - i] = static_cast<std::uint8_t>(seq >> (i * 8));
    out.insert(out.end(), batch.begin(), batch.end());
    return out;
}

// Sum of the WINDOW deltas per stream in one downlink batch.
std::vector<std::uint64_t> windows(Session& session, std::uint32_t max_stream) {
    std::vector<std::uint64_t> credit(max_stream + 1, 0);
    const auto batch = session.take_batch();
    std::span<const std::uint8_t> rest(batch);
    while (!rest.empty()) {
        FrameView frame;
        std::size_t used = 0;
        if (parse_frame(rest, frame, used) != FrameStatus::ok) {
            ADD_FAILURE() << "unparsable downlink";
            break;
        }
        if (frame.type == FrameType::window && frame.stream <= max_stream) {
            credit[frame.stream] += (static_cast<std::uint32_t>(frame.payload[0]) << 24) |
                                    (static_cast<std::uint32_t>(frame.payload[1]) << 16) |
                                    (static_cast<std::uint32_t>(frame.payload[2]) << 8) | frame.payload[3];
        }
        rest = rest.subspan(used);
    }
    return credit;
}

void expect_window(Session& session, std::size_t bytes) { EXPECT_EQ(windows(session, 1)[1], bytes); }

Session::Hooks accept_streams() {
    return {[](std::uint32_t) { return true; }, {}, {}};
}

// Bytes of the unwritten queue that apply() relocated (a slide or a new
// buffer): the queue's start moved while it held them.
std::size_t moved(std::span<const std::uint8_t> before, std::span<const std::uint8_t> after) {
    return !before.empty() && after.data() != before.data() ? before.size() : 0;
}

class WebUplinkCompaction : public testing::TestWithParam<bool> {};

// The backend always takes one chunk and leaves one: the queue never empties.
TEST_P(WebUplinkCompaction, SustainedUploadBoundsStorageAndPreservesBytesCreditAndDuplicates) {
    constexpr std::size_t chunk = 32U * 1024U;
    constexpr std::size_t rounds = 1024;
    SessionLimits limits;
    limits.uplink_bytes = 2 * chunk;
    Session session(limits, accept_streams());
    const auto apply = [&](std::uint64_t seq, const Bytes& batch) {
        return GetParam() ? session.apply_message(message(seq, batch)) : session.apply_sequenced(seq, batch);
    };
    Bytes open;
    append_frame(open, FrameType::open, 1);
    append_frame(open, FrameType::data, 1, payload(0, chunk));
    ASSERT_EQ(apply(1, open), Session::Uplink::ok);
    std::size_t peak_capacity = 0;
    std::size_t relocated = 0;
    for (std::size_t i = 1; i <= rounds; ++i) {
        const Bytes batch = data_frame(i * chunk, chunk);
        const auto before = session.uplink(1);
        ASSERT_EQ(apply(i + 1, batch), Session::Uplink::ok);
        const auto pending = session.uplink(1);
        relocated += moved(before, pending);
        peak_capacity = std::max(peak_capacity, SessionProbe::capacity(session, 1));
        ASSERT_EQ(pending.size(), 2 * chunk);
        ASSERT_TRUE(same(pending, (i - 1) * chunk));
        // Short backend writes: the still-borrowed rest stays where it is.
        for (std::size_t written = 0; written < chunk;) {
            const auto take = std::min<std::size_t>(257, chunk - written);
            session.uplink_written(1, take);
            written += take;
            ASSERT_EQ(session.uplink(1).data(), pending.data() + written);
        }
        ASSERT_EQ(session.uplink_pending(), chunk);
        expect_window(session, chunk);
        if (i % 31 == 0) {
            // A resent batch: acknowledged, never applied or compacted again.
            const auto offset = SessionProbe::offset(session, 1);
            const auto capacity = SessionProbe::capacity(session, 1);
            const auto data = session.uplink(1).data();
            ASSERT_EQ(apply(i + 1, batch), Session::Uplink::ok);
            ASSERT_EQ(session.uplink_pending(), chunk);
            ASSERT_EQ(SessionProbe::offset(session, 1), offset);
            ASSERT_EQ(SessionProbe::capacity(session, 1), capacity);
            ASSERT_EQ(session.uplink(1).data(), data);
            ASSERT_FALSE(session.has_downlink()) << "a duplicate must not return credit twice";
            if (!GetParam()) {
                Bytes changed = batch;
                changed.back() ^= 1;
                EXPECT_EQ(apply(i + 1, changed), Session::Uplink::fail);
            }
        }
    }
    // Without compaction the queue's buffer reached the whole 32 MiB upload.
    EXPECT_LE(peak_capacity, 2 * limits.uplink_bytes) << "storage must follow the backlog";
    EXPECT_LE(relocated, rounds * chunk) << "at most one move per byte written";
    EXPECT_TRUE(same(session.uplink(1), rounds * chunk));
    session.uplink_written(1, chunk + 1);  // over-reporting is clamped
    EXPECT_EQ(session.uplink_pending(), 0U);
    EXPECT_TRUE(session.uplink(1).empty());
    expect_window(session, chunk);
}

INSTANTIATE_TEST_SUITE_P(Carriers, WebUplinkCompaction, testing::Bool(),
                         [](const testing::TestParamInfo<bool>& carrier) {
                             return carrier.param ? "WebSocketV2" : "Https";
                         });

// One byte in, one byte out, behind a 32 KiB tail in a buffer sized exactly
// to it: sliding the tail on every append would move 8 GiB here.
TEST(WebUplink, OneByteWritesAmortizeCompactionWithALargeLiveTail) {
    constexpr std::size_t tail_size = 32U * 1024U;
    constexpr std::size_t iterations = 256U * 1024U;
    Session session({}, accept_streams());
    Bytes open;
    append_frame(open, FrameType::open, 1);
    append_frame(open, FrameType::data, 1, payload(0, tail_size));
    ASSERT_EQ(session.apply(open), Session::Uplink::ok);
    std::size_t relocated = 0;
    std::size_t peak_capacity = 0;
    for (std::size_t i = 0; i < iterations; ++i) {
        ASSERT_TRUE(same(session.uplink(1).first(1), i));
        session.uplink_written(1, 1);
        const auto before = session.uplink(1);
        ASSERT_EQ(session.apply(data_frame(tail_size + i, 1)), Session::Uplink::ok);
        relocated += moved(before, session.uplink(1));
        peak_capacity = std::max(peak_capacity, SessionProbe::capacity(session, 1));
    }
    EXPECT_EQ(session.uplink_pending(), tail_size);
    EXPECT_LE(peak_capacity, 2 * tail_size);
    EXPECT_LE(relocated, 2 * (iterations + tail_size)) << "moves must stay linear in the bytes carried";
    EXPECT_TRUE(same(session.uplink(1), iterations));
    expect_window(session, iterations);
}

// Several DATA frames of two streams in one batch: the queue may be
// compacted between them, and each stream still gets its bytes in order.
TEST(WebUplink, CompactionInsideOneBatchKeepsEachStreamInOrder) {
    constexpr std::size_t rounds = 2000;
    constexpr std::size_t base[] = {0, std::size_t{1} << 30};  // stream 1, stream 2
    Session session({}, accept_streams());
    Bytes open;
    append_frame(open, FrameType::open, 1);
    append_frame(open, FrameType::open, 2);
    ASSERT_EQ(session.apply(open), Session::Uplink::ok);
    std::size_t sent[] = {0, 0};
    std::size_t got[] = {0, 0};
    std::size_t peak_backlog[] = {0, 0};
    std::size_t peak_capacity[] = {0, 0};
    const auto add = [&](Bytes& batch, std::size_t k, std::size_t size) {
        append_frame(batch, FrameType::data, static_cast<std::uint32_t>(k + 1), payload(base[k] + sent[k], size));
        sent[k] += size;
    };
    for (std::size_t i = 0; i < rounds; ++i) {
        Bytes batch;
        add(batch, 0, 1 + (i * 7919) % 9000);
        add(batch, 1, 1 + (i * 104729) % 5000);
        add(batch, 0, 1 + (i * 31) % 3000);
        ASSERT_EQ(session.apply(batch), Session::Uplink::ok);
        for (std::size_t k = 0; k < 2; ++k) {
            const auto id = static_cast<std::uint32_t>(k + 1);
            const auto pending = session.uplink(id);
            ASSERT_EQ(pending.size(), sent[k] - got[k]);
            peak_backlog[k] = std::max(peak_backlog[k], pending.size());
            peak_capacity[k] = std::max(peak_capacity[k], SessionProbe::capacity(session, id));
            // Every 97th round the backend catches up; otherwise it leaves a tail.
            const std::size_t keep = i % 97 == 0 ? 0 : 20000 + (i * 13) % 10000;
            const std::size_t take = pending.size() > keep ? pending.size() - keep : 0;
            ASSERT_TRUE(same(pending.first(take), base[k] + got[k]));
            session.uplink_written(id, take);
            got[k] += take;
        }
        ASSERT_EQ(session.uplink_pending(), (sent[0] - got[0]) + (sent[1] - got[1]));
    }
    for (std::size_t k = 0; k < 2; ++k) {
        EXPECT_TRUE(same(session.uplink(static_cast<std::uint32_t>(k + 1)), base[k] + got[k]));
        EXPECT_LE(peak_capacity[k], 2 * peak_backlog[k]);
    }
    const auto credit = windows(session, 2);
    EXPECT_EQ(credit[1], got[0]);
    EXPECT_EQ(credit[2], got[1]);
}

TEST(WebUplink, RejectedBatchesDoNotCompactOrApplyAnyPrefix) {
    constexpr std::size_t chunk = 32U * 1024U;
    SessionLimits limits;
    limits.uplink_bytes = 3 * chunk;
    Session session(limits, accept_streams());
    Bytes open;
    append_frame(open, FrameType::open, 1);
    append_frame(open, FrameType::data, 1, payload(0, 2 * chunk));
    ASSERT_EQ(session.apply_sequenced(1, open), Session::Uplink::ok);
    session.uplink_written(1, chunk);
    const auto borrowed = session.uplink(1);
    const auto capacity = SessionProbe::capacity(session, 1);
    // Valid frames, then the one that breaks or overflows the batch: the
    // append that would compact the queue comes first and must not happen.
    Bytes valid = data_frame(2 * chunk, 2 * chunk);
    append_frame(valid, FrameType::open, 2);
    auto invalid = valid;
    invalid.push_back(static_cast<std::uint8_t>(FrameType::close));  // truncated last frame
    EXPECT_EQ(session.apply_sequenced(2, invalid), Session::Uplink::fail);
    auto oversized = valid;
    append_frame(oversized, FrameType::data, 1, Bytes{1});
    EXPECT_EQ(session.apply_sequenced(2, oversized), Session::Uplink::retry);
    EXPECT_EQ(session.last_up_seq(), 1U);
    EXPECT_FALSE(session.live(2));
    EXPECT_EQ(session.uplink_pending(), chunk);
    EXPECT_EQ(SessionProbe::offset(session, 1), chunk);
    EXPECT_EQ(SessionProbe::capacity(session, 1), capacity);
    EXPECT_EQ(session.uplink(1).data(), borrowed.data());
    EXPECT_TRUE(same(borrowed, chunk));
    expect_window(session, chunk);
    EXPECT_EQ(session.apply_sequenced(2, valid), Session::Uplink::ok);
    EXPECT_TRUE(session.live(2));
    EXPECT_EQ(session.uplink_pending(), 3 * chunk);
    EXPECT_TRUE(same(session.uplink(1), chunk));
}

TEST(WebUplink, CompactedStreamsCloseWithExactPendingAndWindowAccounting) {
    constexpr std::size_t chunk = 32U * 1024U;
    for (const int close_kind : {0, 1, 2}) {  // client CLOSE, backend end, session end
        SCOPED_TRACE(close_kind);
        std::vector<std::uint32_t> closed;
        auto hooks = accept_streams();
        hooks.closed = [&](std::uint32_t id) { closed.push_back(id); };
        Session session({}, std::move(hooks));
        Bytes open;
        append_frame(open, FrameType::open, 1);
        append_frame(open, FrameType::open, 2);
        append_frame(open, FrameType::data, 1, payload(0, chunk));
        append_frame(open, FrameType::data, 2, Bytes(17, 0x7e));
        ASSERT_EQ(session.apply(open), Session::Uplink::ok);
        for (std::size_t i = 1; i <= 8; ++i) {
            ASSERT_EQ(session.apply(data_frame(i * chunk, chunk)), Session::Uplink::ok);
            session.uplink_written(1, chunk);
        }
        ASSERT_EQ(session.uplink(1).size(), chunk);
        session.uplink_written(2, 5);
        if (close_kind == 0) {
            Bytes close;
            append_frame(close, FrameType::close, 1);
            append_frame(close, FrameType::data, 1, Bytes{1});  // late DATA is ignored
            ASSERT_EQ(session.apply(close), Session::Uplink::ok);
        } else if (close_kind == 1) {
            session.backend_closed(1);
        } else {
            session.close_all();
        }
        EXPECT_FALSE(session.live(1));
        EXPECT_TRUE(session.uplink(1).empty());
        EXPECT_EQ(session.uplink_pending(), close_kind == 2 ? 0U : 12U);
        if (close_kind != 2) {
            EXPECT_EQ(session.uplink(2).size(), 12U);
            EXPECT_EQ(session.uplink(2).front(), 0x7e);
        }
        const auto credit = windows(session, 2);
        EXPECT_EQ(credit[1], 0U) << "no WINDOW for a closed stream";
        EXPECT_EQ(credit[2], close_kind == 2 ? 0U : 5U);
        EXPECT_EQ(closed.size(), close_kind == 0 ? 1U : close_kind == 1 ? 0U : 2U);
    }
}

TEST(WebUplink, DirectWriteResumesOnlyAfterTheCompactedQueueDrains) {
    constexpr std::size_t chunk = 32U * 1024U;
    Bytes delivered;
    std::size_t calls = 0;
    auto hooks = accept_streams();
    hooks.write = [&](std::uint32_t, std::span<const std::uint8_t> bytes) {
        ++calls;
        const auto take = std::min<std::size_t>(317, bytes.size());
        delivered.insert(delivered.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(take));
        return take;
    };
    Session session({}, std::move(hooks));
    Bytes open;
    append_frame(open, FrameType::open, 1);
    append_frame(open, FrameType::data, 1, payload(0, chunk));
    ASSERT_EQ(session.apply(open), Session::Uplink::ok);
    for (std::size_t i = 1; i <= 8; ++i) {
        ASSERT_EQ(session.apply(data_frame(i * chunk, chunk)), Session::Uplink::ok);
        const auto pending = session.uplink(1);
        delivered.insert(delivered.end(), pending.begin(), pending.begin() + static_cast<std::ptrdiff_t>(chunk));
        session.uplink_written(1, chunk);
    }
    EXPECT_EQ(calls, 1U) << "queued bytes go first";
    const auto tail = session.uplink(1);
    delivered.insert(delivered.end(), tail.begin(), tail.end());
    session.uplink_written(1, tail.size());
    ASSERT_EQ(session.apply(data_frame(9 * chunk, 17)), Session::Uplink::ok);
    EXPECT_EQ(calls, 2U);
    EXPECT_EQ(session.uplink_pending(), 0U);
    EXPECT_EQ(delivered, payload(0, 9 * chunk + 17));
    expect_window(session, delivered.size());
}

}  // namespace
}  // namespace mtdd::web
