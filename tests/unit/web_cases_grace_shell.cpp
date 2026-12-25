#include "mtdd/web_session.hpp"

#include <gtest/gtest.h>

#include <set>
#include <vector>

// The idle phase of a resumable session (web.idle_grace_seconds):
// Session::shed() keeps the sequence state and nothing else.

namespace mtdd::web {
namespace {

using Bytes = std::vector<std::uint8_t>;

struct ShellHarness {
    std::set<std::uint32_t> open;
    std::vector<std::uint32_t> closed;
    Session session;

    explicit ShellHarness(SessionLimits limits = {})
        : session(limits, Session::Hooks{[this](std::uint32_t id) {
                                             open.insert(id);
                                             return true;
                                         },
                                         [this](std::uint32_t id) {
                                             open.erase(id);
                                             closed.push_back(id);
                                         },
                                         {}}) {}
};

Bytes frames(std::initializer_list<std::tuple<FrameType, std::uint32_t, Bytes>> list) {
    Bytes out;
    for (const auto& [type, stream, payload] : list) append_frame(out, type, stream, payload);
    return out;
}

Bytes put64(Bytes out, std::uint64_t v) {
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(v >> shift));
    return out;
}

Bytes client_batch(std::uint64_t seq, std::uint64_t ack, const Bytes& relay) {
    Bytes out = put64(put64(Bytes{kMessageBatch}, seq), ack);
    out.push_back(0);
    out.push_back(0);
    out.insert(out.end(), relay.begin(), relay.end());
    return out;
}

std::uint64_t be64(std::span<const std::uint8_t> b) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | b[i];
    return v;
}

struct Batch {
    std::uint64_t seq{0};
    std::uint64_t ack{0};
    std::size_t pad{0};
    std::vector<std::pair<FrameType, std::uint32_t>> frames;
};

Batch parse(std::span<const std::uint8_t> message) {
    Batch out;
    EXPECT_GE(message.size(), kMessageBatchHeader);
    EXPECT_EQ(message[0], kMessageBatch);
    out.seq = be64(message.subspan(1));
    out.ack = be64(message.subspan(9));
    out.pad = (static_cast<std::size_t>(message[17]) << 8) | message[18];
    auto rest = message.subspan(kMessageBatchHeader, message.size() - kMessageBatchHeader - out.pad);
    while (!rest.empty()) {
        FrameView frame;
        std::size_t used = 0;
        EXPECT_EQ(parse_frame(rest, frame, used), FrameStatus::ok);
        if (used == 0) break;
        out.frames.emplace_back(frame.type, frame.stream);
        rest = rest.subspan(used);
    }
    return out;
}

// Streams 1 and 3 open with queued and journaled downlink, stream 2 ended by
// its backend (its CLOSE journaled), stream 4 ended with its CLOSE still queued.
void busy_session(ShellHarness& h) {
    ASSERT_EQ(h.session.apply_message(client_batch(1, 0,
                                                   frames({{FrameType::open, 1, {}},
                                                           {FrameType::open, 2, {}},
                                                           {FrameType::open, 3, {}},
                                                           {FrameType::open, 4, {}},
                                                           {FrameType::data, 1, Bytes(5000, 0x11)}}))),
              Session::Uplink::ok);
    h.session.push_downlink(1, Bytes(30000, 0x21));
    h.session.push_downlink(3, Bytes(100, 0x23));
    h.session.backend_closed(2);  // the backend is gone already: no hook
    h.open.erase(2);
    Bytes wire;
    h.session.append_message(wire);  // seq 1
    h.session.push_downlink(1, Bytes(20000, 0x31));
    wire.clear();
    h.session.append_message(wire);  // seq 2
    h.session.push_downlink(3, Bytes(40000, 0x33));
    h.session.backend_closed(4);
    h.open.erase(4);
}

TEST(WebGraceShell, ShedReleasesStreamsQueuesAndJournalBodies) {
    ShellHarness h;
    busy_session(h);
    ASSERT_EQ(h.session.journal_size(), 2U);
    const std::size_t before = h.session.queue_bytes();
    EXPECT_GT(before, 90000U);
    EXPECT_GT(h.session.uplink_pending(), 0U);

    ASSERT_TRUE(h.session.shed(512));
    EXPECT_EQ(h.session.stream_count(), 0U);
    EXPECT_TRUE(h.open.empty()) << "every backend closed through the hook";
    EXPECT_EQ(std::set<std::uint32_t>(h.closed.begin(), h.closed.end()), (std::set<std::uint32_t>{1, 3}));
    EXPECT_EQ(h.session.uplink_pending(), 0U);
    EXPECT_EQ(h.session.downlink_pending(), 0U);
    EXPECT_FALSE(h.session.has_downlink());
    // Two empty batches with the same numbers, then one with every CLOSE.
    ASSERT_EQ(h.session.journal_size(), 3U);
    EXPECT_EQ(h.session.last_down_seq(), 3U);
    for (std::size_t i = 0; i < 2; ++i) {
        const auto batch = parse(h.session.journal(i));
        EXPECT_EQ(batch.seq, i + 1);
        EXPECT_EQ(batch.ack, 1U) << "the ack it carried stays";
        EXPECT_TRUE(batch.frames.empty());
        EXPECT_EQ(h.session.journal(i).size(), kMessageBatchHeader);
    }
    const auto closes = parse(h.session.journal(2));
    EXPECT_EQ(closes.seq, 3U);
    std::set<std::uint32_t> closed;
    for (const auto& [type, stream] : closes.frames) {
        EXPECT_EQ(type, FrameType::close);
        closed.insert(stream);
    }
    EXPECT_EQ(closed, (std::set<std::uint32_t>{1, 2, 3, 4}));
    EXPECT_LT(h.session.queue_bytes(), 200U);
    EXPECT_EQ(h.session.queue_bytes(), h.session.journal_bytes());
}

TEST(WebGraceShell, AReturnReplaysInOrderIgnoresOldStreamsAndOpensNewOnes) {
    ShellHarness h;
    busy_session(h);
    ASSERT_TRUE(h.session.shed(512));
    // The bridge had batch 1: what it misses comes again, numbered on.
    ASSERT_TRUE(h.session.resume(1));
    ASSERT_EQ(h.session.journal_size(), 2U);
    EXPECT_EQ(h.session.journal_sequence(0), 2U);
    EXPECT_EQ(h.session.journal_sequence(1), 3U);
    // Its unacknowledged uplink again (applied: skipped), then late frames
    // of the old streams (ignored), then a new stream.
    EXPECT_EQ(h.session.apply_message(client_batch(1, 1, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    EXPECT_EQ(h.session.apply_message(client_batch(2, 3,
                                                   frames({{FrameType::data, 1, Bytes(10, 1)},
                                                           {FrameType::window, 3, Bytes{0, 0, 1, 0}},
                                                           {FrameType::close, 4, {}},
                                                           {FrameType::open, 9, {}},
                                                           {FrameType::data, 9, Bytes(7, 9)}}))),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.journal_size(), 0U) << "ack 3 releases the replay";
    EXPECT_TRUE(h.session.live(9));
    EXPECT_FALSE(h.session.live(1));
    EXPECT_EQ(h.session.uplink(9).size(), 7U);
    h.session.push_downlink(9, Bytes(5, 0x99));
    Bytes wire;
    h.session.append_message(wire);
    const auto next = parse(wire);
    EXPECT_EQ(next.seq, 4U) << "downlink numbering goes on";
    EXPECT_EQ(next.ack, 2U);
    ASSERT_FALSE(next.frames.empty());
    EXPECT_EQ(next.frames.back(), std::make_pair(FrameType::data, std::uint32_t{9}));
    // Reusing a closed id is still a protocol error.
    EXPECT_EQ(h.session.apply_message(client_batch(3, 4, frames({{FrameType::open, 3, {}}}))),
              Session::Uplink::fail);
}

TEST(WebGraceShell, EmptyBatchesKeepTheirPaddingBucket) {
    SessionLimits limits;
    limits.pad_bucket_max = 1024;
    ShellHarness h(limits);
    busy_session(h);
    ASSERT_TRUE(h.session.shed(512));
    ASSERT_EQ(h.session.journal_size(), 3U);
    for (std::size_t i = 0; i < 3; ++i) EXPECT_EQ(h.session.journal(i).size(), kPadMinBucket) << i;
    EXPECT_EQ(parse(h.session.journal(0)).pad, kPadMinBucket - kMessageBatchHeader);
    EXPECT_EQ(parse(h.session.journal(2)).frames.size(), 4U);
}

TEST(WebGraceShell, TooLongAJournalLeavesTheSessionAlone) {
    ShellHarness h;
    busy_session(h);
    EXPECT_FALSE(h.session.shed(1));
    EXPECT_EQ(h.session.stream_count(), 2U);
    EXPECT_EQ(h.session.journal_size(), 2U);
    EXPECT_TRUE(h.session.has_downlink());
}

TEST(WebGraceShell, PendingCloseSurvivesTombstoneTrimAndASecondDisconnect) {
    ShellHarness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}})), Session::Uplink::ok);
    h.session.backend_closed(1);
    h.session.journal_message();
    // These newer, client-initiated closes have no pending downlink.
    for (std::uint32_t id = 2; id <= 260; ++id) {
        ASSERT_EQ(h.session.apply(frames({{FrameType::open, id, {}}, {FrameType::close, id, {}}})),
                  Session::Uplink::ok);
    }
    ASSERT_TRUE(h.session.shed(512));
    ASSERT_TRUE(h.session.resume(1));
    ASSERT_TRUE(h.session.shed(512));
    ASSERT_EQ(h.session.journal_size(), 2U);
    EXPECT_TRUE(parse(h.session.journal(0)).frames.empty());
    EXPECT_EQ(parse(h.session.journal(1)).frames,
              (std::vector<std::pair<FrameType, std::uint32_t>>{{FrameType::close, 1}}));
    EXPECT_EQ(h.session.apply(frames({{FrameType::data, 1, Bytes{42}}})), Session::Uplink::ok);
    EXPECT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}})), Session::Uplink::fail);
}

TEST(WebGraceShell, ExcessPendingClosesRejectShellBeforeClosingLiveStreams) {
    SessionLimits limits;
    limits.tombstones = 1;
    ShellHarness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::open, 2, {}}})),
              Session::Uplink::ok);
    h.session.backend_closed(1);
    EXPECT_FALSE(h.session.shed(512));
    EXPECT_TRUE(h.session.live(2));
    EXPECT_TRUE(h.closed.empty());
    EXPECT_TRUE(h.session.has_downlink());
}

TEST(WebGraceShell, AnIdleSessionShedsToOneCloseBatch) {
    ShellHarness h;
    ASSERT_EQ(h.session.apply_message(client_batch(1, 0, frames({{FrameType::open, 5, {}}}))), Session::Uplink::ok);
    Bytes wire;
    h.session.append_message(wire);  // WINDOW-less: an empty batch is still journaled
    ASSERT_TRUE(h.session.resume(1));
    ASSERT_TRUE(h.session.shed(512));
    ASSERT_EQ(h.session.journal_size(), 1U);
    const auto batch = parse(h.session.journal(0));
    EXPECT_EQ(batch.seq, 2U);
    EXPECT_EQ(batch.frames, (std::vector<std::pair<FrameType, std::uint32_t>>{{FrameType::close, 5}}));
    // Nothing open: shedding again adds nothing.
    ASSERT_TRUE(h.session.resume(2));
    ASSERT_TRUE(h.session.shed(512));
    EXPECT_EQ(h.session.journal_size(), 0U);
    EXPECT_EQ(h.session.last_down_seq(), 2U);
}

}  // namespace
}  // namespace mtdd::web
