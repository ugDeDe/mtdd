#include "mtdd/web_session.hpp"

#include <gtest/gtest.h>

#include <set>
#include <vector>

namespace mtdd::web {
namespace {

using Bytes = std::vector<std::uint8_t>;

struct Harness {
    std::set<std::uint32_t> opened;
    std::vector<std::uint32_t> closed;
    std::set<std::uint32_t> refuse;
    Session session;

    explicit Harness(SessionLimits limits = {})
        : session(limits, Session::Hooks{
                              [this](std::uint32_t id) {
                                  if (refuse.count(id)) return false;
                                  opened.insert(id);
                                  return true;
                              },
                              [this](std::uint32_t id) { closed.push_back(id); },
                              {}}) {}
};

Bytes frames(std::initializer_list<std::tuple<FrameType, std::uint32_t, Bytes>> list) {
    Bytes out;
    for (const auto& [type, stream, payload] : list) append_frame(out, type, stream, payload);
    return out;
}

struct Parsed {
    FrameType type;
    std::uint32_t stream;
    Bytes payload;
};

std::vector<Parsed> parse_all(std::span<const std::uint8_t> batch) {
    std::vector<Parsed> out;
    std::size_t pos = 0;
    while (pos < batch.size()) {
        FrameView frame;
        std::size_t used = 0;
        EXPECT_EQ(parse_frame(batch.subspan(pos), frame, used), FrameStatus::ok);
        if (used == 0) break;
        out.push_back({frame.type, frame.stream, Bytes(frame.payload.begin(), frame.payload.end())});
        pos += used;
    }
    return out;
}

std::uint32_t window_delta(const Bytes& payload) {
    return (static_cast<std::uint32_t>(payload[0]) << 24) | (static_cast<std::uint32_t>(payload[1]) << 16) |
           (static_cast<std::uint32_t>(payload[2]) << 8) | payload[3];
}

TEST(WebSession, StreamLifecycleAndCreditBothWays) {
    Harness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}},
                                      {FrameType::data, 1, Bytes(100, 0x11)}})),
              Session::Uplink::ok);
    EXPECT_TRUE(h.opened.count(1));
    ASSERT_EQ(h.session.uplink(1).size(), 100U);
    EXPECT_EQ(h.session.uplink_pending(), 100U);
    h.session.uplink_written(1, 60);
    EXPECT_EQ(h.session.uplink(1).size(), 40U);
    h.session.uplink_written(1, 40);
    EXPECT_TRUE(h.session.uplink(1).empty());
    EXPECT_EQ(h.session.uplink_pending(), 0U);

    // Backend output, then the batch carries the returned credit first.
    EXPECT_EQ(h.session.downlink_room(1), kMaxRelayData);
    h.session.push_downlink(1, Bytes(10, 0x22));
    h.session.push_downlink(1, Bytes(5, 0x23));  // coalesced into one DATA
    EXPECT_TRUE(h.session.has_downlink());
    const auto batch = h.session.take_batch();
    const auto out = parse_all(batch);
    ASSERT_EQ(out.size(), 2U);
    EXPECT_EQ(out[0].type, FrameType::window);
    EXPECT_EQ(window_delta(out[0].payload), 100U);
    EXPECT_EQ(out[1].type, FrameType::data);
    EXPECT_EQ(out[1].payload.size(), 15U);
    EXPECT_FALSE(h.session.has_downlink());

    h.session.backend_closed(1);
    EXPECT_FALSE(h.session.live(1));
    const auto closing = parse_all(h.session.take_batch());
    ASSERT_EQ(closing.size(), 1U);
    EXPECT_EQ(closing[0].type, FrameType::close);
    EXPECT_EQ(closing[0].stream, 1U);
    // Late frames for the closed stream are ignored, not fatal.
    EXPECT_EQ(h.session.apply(frames({{FrameType::data, 1, Bytes(4, 1)},
                                      {FrameType::window, 1, Bytes{0, 0, 1, 0}},
                                      {FrameType::close, 1, {}}})),
              Session::Uplink::ok);
}

TEST(WebSession, RelaySendsOnlyWithinClientCredit) {
    Harness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 3, {}}})), Session::Uplink::ok);
    std::size_t sent = 0;
    while (const std::size_t room = h.session.downlink_room(3)) {
        h.session.push_downlink(3, Bytes(room, 0x44));
        sent += room;
        (void)h.session.take_batch();
    }
    EXPECT_EQ(sent, kInitialCredit);
    ASSERT_EQ(h.session.apply(frames({{FrameType::window, 3, Bytes{0, 0, 0x10, 0}}})),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.downlink_room(3), 0x1000U);
}

TEST(WebSession, ProtocolViolationsFailTheSession) {
    const std::vector<Bytes> bad = {
        frames({{FrameType::data, 9, Bytes(4, 1)}}),                          // never opened
        frames({{FrameType::open, 2, {}}, {FrameType::open, 2, {}}}),         // reused id
        frames({{FrameType::hello, 0, Bytes{1}}}),                            // HELLO after create
        frames({{FrameType::ping, 0, Bytes{1}}}),                             // PING from the client
        frames({{FrameType::open, 4, {}}, {FrameType::data, 4, Bytes(kInitialCredit + 1, 0)}}),
        Bytes{0x02, 0, 0},                                                    // truncated frame
    };
    for (const auto& batch : bad) {
        Harness h;
        EXPECT_EQ(h.session.apply(batch), Session::Uplink::fail);
        EXPECT_TRUE(h.opened.empty()) << "a failed batch must not open streams";
    }
    // An id closed by the relay cannot be reopened either.
    Harness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 5, {}}})), Session::Uplink::ok);
    h.session.backend_closed(5);
    EXPECT_EQ(h.session.apply(frames({{FrameType::open, 5, {}}})), Session::Uplink::fail);
}

TEST(WebSession, RefusedOpenClosesOnlyThatStream) {
    SessionLimits limits;
    limits.max_streams = 1;
    Harness h(limits);
    h.refuse.insert(7);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 7, {}},
                                      {FrameType::data, 7, Bytes(8, 1)},
                                      {FrameType::open, 8, {}},
                                      {FrameType::open, 9, {}}})),
              Session::Uplink::ok);
    EXPECT_FALSE(h.session.live(7));  // the hook refused it
    EXPECT_TRUE(h.session.live(8));
    EXPECT_FALSE(h.session.live(9));  // over max_streams
    const auto out = parse_all(h.session.take_batch());
    ASSERT_EQ(out.size(), 2U);
    EXPECT_EQ(out[0].type, FrameType::close);
    EXPECT_EQ(out[0].stream, 7U);
    EXPECT_EQ(out[1].stream, 9U);
    EXPECT_EQ(h.session.uplink_pending(), 0U) << "DATA for a refused stream is dropped";
}

TEST(WebSession, FullUplinkBudgetRetriesWithoutApplying) {
    SessionLimits limits;
    limits.uplink_bytes = 1000;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::data, 1, Bytes(900, 1)}})),
              Session::Uplink::ok);
    const auto batch = frames({{FrameType::open, 2, {}}, {FrameType::data, 1, Bytes(200, 2)}});
    EXPECT_EQ(h.session.apply(batch), Session::Uplink::retry);
    EXPECT_FALSE(h.session.live(2)) << "a retried batch applies nothing";
    EXPECT_EQ(h.session.uplink_pending(), 900U);
    h.session.uplink_written(1, 900);
    EXPECT_EQ(h.session.apply(batch), Session::Uplink::ok);
    EXPECT_TRUE(h.session.live(2));
}

TEST(WebSession, ClientCloseAbortsTheStreamBothWays) {
    Harness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::open, 2, {}},
                                      {FrameType::data, 1, Bytes(50, 1)}})),
              Session::Uplink::ok);
    h.session.push_downlink(1, Bytes(30, 3));
    h.session.push_downlink(2, Bytes(20, 4));
    ASSERT_EQ(h.session.apply(frames({{FrameType::close, 1, {}}})), Session::Uplink::ok);
    EXPECT_EQ(h.closed, std::vector<std::uint32_t>{1});
    EXPECT_EQ(h.session.uplink_pending(), 0U);
    const auto out = parse_all(h.session.take_batch());
    ASSERT_EQ(out.size(), 1U) << "queued output for the closed stream is dropped";
    EXPECT_EQ(out[0].stream, 2U);
    h.session.close_all();
    EXPECT_EQ(h.closed, (std::vector<std::uint32_t>{1, 2}));
}

TEST(WebSession, SequencedUplinkIsIdempotentForTheLastBody) {
    Harness h;
    const auto first = frames({{FrameType::open, 1, {}}});
    const auto second = frames({{FrameType::data, 1, Bytes(10, 1)}});
    EXPECT_EQ(h.session.apply_sequenced(2, first), Session::Uplink::fail);  // must start at 1
    EXPECT_EQ(h.session.apply_sequenced(1, first), Session::Uplink::ok);
    EXPECT_EQ(h.session.apply_sequenced(1, first), Session::Uplink::ok);    // lost response: again
    EXPECT_EQ(h.session.apply_sequenced(2, second), Session::Uplink::ok);
    EXPECT_EQ(h.session.uplink_pending(), 10U) << "the retry was not applied twice";
    EXPECT_EQ(h.session.apply_sequenced(2, first), Session::Uplink::fail);  // same seq, other body
    EXPECT_EQ(h.session.apply_sequenced(4, second), Session::Uplink::fail);
    EXPECT_EQ(h.session.last_up_seq(), 2U);
}

TEST(WebSession, DownlinkCursorReplaysUntilAcknowledged) {
    Harness h;
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}})), Session::Uplink::ok);
    auto down = h.session.poll_down(0);
    EXPECT_EQ(down.kind, Session::Down::Kind::wait);
    EXPECT_EQ(down.cursor, 0U);
    h.session.push_downlink(1, Bytes(10, 7));
    down = h.session.poll_down(0);
    ASSERT_EQ(down.kind, Session::Down::Kind::batch);
    EXPECT_EQ(down.cursor, 1U);
    const Bytes first(down.body.begin(), down.body.end());
    h.session.push_downlink(1, Bytes(5, 8));
    // The response was lost: the same cursor replays the same bytes.
    down = h.session.poll_down(0);
    ASSERT_EQ(down.kind, Session::Down::Kind::batch);
    EXPECT_EQ(Bytes(down.body.begin(), down.body.end()), first);
    EXPECT_EQ(down.cursor, 1U);
    // Acknowledged: the next batch.
    down = h.session.poll_down(1);
    ASSERT_EQ(down.kind, Session::Down::Kind::batch);
    EXPECT_EQ(down.cursor, 2U);
    EXPECT_EQ(parse_all(down.body)[0].payload, Bytes(5, 8));
    EXPECT_EQ(h.session.poll_down(0).kind, Session::Down::Kind::bad);
    EXPECT_EQ(h.session.poll_down(7).kind, Session::Down::Kind::bad);
    down = h.session.poll_down(2);
    EXPECT_EQ(down.kind, Session::Down::Kind::wait);
    EXPECT_EQ(down.cursor, 2U);
}

TEST(WebSession, BatchesRespectTheByteLimitAndCountUnackedRoom) {
    SessionLimits limits;
    limits.batch_bytes = 100 * 1024;
    limits.downlink_bytes = 300 * 1024;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}})), Session::Uplink::ok);
    std::size_t pushed = 0;
    while (const std::size_t room = h.session.downlink_room(1)) {
        h.session.push_downlink(1, Bytes(room, 1));
        pushed += room;
    }
    // A bulk stream leaves the last quarter (at most kInteractiveReserve) to interactive streams.
    EXPECT_GE(pushed, 220U * 1024U);
    EXPECT_LE(pushed, 300U * 1024U - 75U * 1024U + kMaxRelayData);
    auto down = h.session.poll_down(0);
    ASSERT_EQ(down.kind, Session::Down::Kind::batch);
    EXPECT_LE(down.body.size(), 100U * 1024U);
    // The unacknowledged batch still occupies the budget.
    EXPECT_EQ(h.session.downlink_room(1), 0U);
    (void)h.session.poll_down(1);
    EXPECT_GT(h.session.downlink_room(1), 0U);
}


// --- carrier protocol v2 ------------------------------------------------------

Bytes put64(std::uint8_t kind, std::uint64_t a) {
    Bytes out{kind};
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(a >> shift));
    return out;
}

// ACK with `pad` padding bytes.
Bytes v2_ack(std::uint64_t ack, std::uint16_t pad = 0) {
    Bytes out = put64(kMessageAck, ack);
    out.push_back(static_cast<std::uint8_t>(pad >> 8));
    out.push_back(static_cast<std::uint8_t>(pad));
    out.resize(out.size() + pad, 0x5a);
    return out;
}

Bytes v2_batch(std::uint64_t seq, std::uint64_t ack, const Bytes& body, std::uint16_t pad = 0) {
    Bytes out = put64(kMessageBatch, seq);
    for (int shift = 56; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(ack >> shift));
    out.push_back(static_cast<std::uint8_t>(pad >> 8));
    out.push_back(static_cast<std::uint8_t>(pad));
    out.insert(out.end(), body.begin(), body.end());
    out.resize(out.size() + pad, 0x5a);
    return out;
}

std::uint64_t rd64(std::span<const std::uint8_t> b, std::size_t at) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | b[at + i];
    return v;
}

TEST(WebSession, JournalOnlyCarrierReplaysTheSamePaddedWireAsWebSocket) {
    SessionLimits limits;
    limits.pad_bucket_max = 1024;
    Harness rtc(limits), ws(limits);
    for (auto* session : {&rtc.session, &ws.session}) {
        ASSERT_EQ(session->apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
        session->push_downlink(1, Bytes(300, 0x22));
    }
    Bytes wire;
    ws.session.append_message(wire);
    rtc.session.journal_message();
    ASSERT_EQ(rtc.session.journal_size(), 1U);
    const auto replay = rtc.session.journal(0);
    EXPECT_TRUE(std::equal(wire.begin(), wire.end(), replay.begin(), replay.end()));
    EXPECT_EQ(rtc.session.journal_bytes(), wire.size());
    EXPECT_FALSE(rtc.session.ack_due(0));
    ASSERT_EQ(rtc.session.apply_message(v2_ack(1)), Session::Uplink::ok);
    EXPECT_EQ(rtc.session.journal_bytes(), 0U);
}

TEST(WebSession, V2BatchesAreNumberedAndJournaledUntilAcknowledged) {
    SessionLimits limits;
    limits.downlink_bytes = 1000;  // below kMaxRelayData, so the journal shows in the room
    Harness h(limits);
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    EXPECT_TRUE(h.opened.count(1));
    EXPECT_TRUE(h.session.ack_due(0));

    h.session.push_downlink(1, Bytes(300, 0x22));
    Bytes out{0xaa};  // appended after what is there
    h.session.append_message(out);
    ASSERT_GE(out.size(), 1 + kMessageBatchHeader);
    EXPECT_EQ(out[1], kMessageBatch);
    EXPECT_EQ(rd64(out, 2), 1U);   // seq
    EXPECT_EQ(rd64(out, 10), 1U);  // acknowledges the client's batch 1
    EXPECT_FALSE(h.session.ack_due(0)) << "the batch carried the acknowledgment";
    ASSERT_EQ(h.session.journal_size(), 1U);
    EXPECT_TRUE(std::equal(out.begin() + 1, out.end(), h.session.journal(0).begin(), h.session.journal(0).end()));
    const std::size_t room = h.session.downlink_room(1);

    // The journal holds downlink room until the client acknowledges.
    ASSERT_EQ(h.session.apply_message(v2_ack(1)), Session::Uplink::ok);
    EXPECT_EQ(h.session.journal_size(), 0U);
    EXPECT_EQ(h.session.journal_bytes(), 0U);
    EXPECT_GT(h.session.downlink_room(1), room);
}

TEST(WebSession, V2ResentBatchesAreSkippedAndGapsFail) {
    Harness h;
    const Bytes first = v2_batch(1, 0, frames({{FrameType::open, 1, {}}, {FrameType::data, 1, Bytes(10, 1)}}));
    ASSERT_EQ(h.session.apply_message(first), Session::Uplink::ok);
    // A resume resends batch 1: no second OPEN (that would be fatal), no DATA.
    ASSERT_EQ(h.session.apply_message(first), Session::Uplink::ok);
    EXPECT_EQ(h.session.uplink_pending(), 10U);
    EXPECT_EQ(h.session.last_up_seq(), 1U);
    EXPECT_EQ(h.session.apply_message(v2_batch(3, 0, {})), Session::Uplink::fail) << "batch 2 is missing";
}

TEST(WebSession, V2MalformedMessagesAndImpossibleAcksFail) {
    Harness h;
    EXPECT_EQ(h.session.apply_message({}), Session::Uplink::fail);
    EXPECT_EQ(h.session.apply_message(Bytes{0x03, 0}), Session::Uplink::fail);
    EXPECT_EQ(h.session.apply_message(Bytes(10, 0x02)), Session::Uplink::fail);
    EXPECT_EQ(h.session.apply_message(Bytes(18, 0x01)), Session::Uplink::fail);
    EXPECT_EQ(h.session.apply_message(v2_ack(1)), Session::Uplink::fail) << "nothing was sent";
    EXPECT_EQ(h.session.apply_message(v2_batch(1, 4, {})), Session::Uplink::fail);
}

TEST(WebSession, V2ResumeReplaysOnlyWhatTheClientLacks) {
    Harness h;
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    for (int i = 0; i < 3; ++i) {
        h.session.push_downlink(1, Bytes(100, static_cast<std::uint8_t>(i)));
        Bytes out;
        h.session.append_message(out);
    }
    ASSERT_EQ(h.session.journal_size(), 3U);
    ASSERT_EQ(h.session.apply_message(v2_ack(1)), Session::Uplink::ok);
    // A stale acknowledgment (from a resent batch) changes nothing.
    ASSERT_EQ(h.session.apply_message(v2_ack(0)), Session::Uplink::ok);
    EXPECT_EQ(h.session.journal_size(), 2U);

    EXPECT_FALSE(h.session.resume(4)) << "a batch never sent";
    // A stale position (a rotation opened before the last ack) keeps the ack.
    ASSERT_TRUE(h.session.resume(0));
    EXPECT_EQ(h.session.journal_size(), 2U);
    ASSERT_TRUE(h.session.resume(2));
    ASSERT_EQ(h.session.journal_size(), 1U);
    EXPECT_EQ(rd64(h.session.journal(0), 1), 3U);
    ASSERT_TRUE(h.session.resume(3));
    EXPECT_EQ(h.session.journal_size(), 0U);
}

TEST(WebSession, V2UplinkRetryAppliesNothing) {
    SessionLimits limits;
    limits.uplink_bytes = 100;
    Harness h(limits);
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    const Bytes big = v2_batch(2, 0, frames({{FrameType::data, 1, Bytes(200, 1)}}));
    EXPECT_EQ(h.session.apply_message(big), Session::Uplink::retry);
    EXPECT_EQ(h.session.last_up_seq(), 1U) << "a held batch is not acknowledged";
    EXPECT_FALSE(h.session.ack_due(0) && h.session.last_up_seq() == 2U);
}

TEST(WebSession, V2PaddingBuckets) {
    EXPECT_EQ(padding_for(100, 0), 0U) << "off";
    EXPECT_EQ(padding_for(19, 4096), 128U - 19U);
    EXPECT_EQ(padding_for(128, 4096), 0U);
    EXPECT_EQ(padding_for(129, 4096), 256U - 129U);
    EXPECT_EQ(padding_for(3000, 4096), 4096U - 3000U);
    EXPECT_EQ(padding_for(4096, 4096), 0U) << "at the cap: as is";
    EXPECT_EQ(padding_for(70000, 4096), 0U);
    EXPECT_EQ(padding_for(300, 256), 0U);
}

TEST(WebSession, V2PaddedMessagesBothWays) {
    SessionLimits limits;
    limits.pad_bucket_max = 1024;
    Harness h(limits);
    // Client padding is skipped; the frames before it apply.
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}},
                                                              {FrameType::data, 1, Bytes(10, 7)}}),
                                               77)),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.uplink_pending(), 10U);
    ASSERT_EQ(h.session.apply_message(v2_ack(0, 300)), Session::Uplink::ok);
    Bytes cut = v2_batch(2, 0, {}, 20);
    cut.resize(cut.size() - 1);  // padding longer than the message
    EXPECT_EQ(h.session.apply_message(cut), Session::Uplink::fail);

    // Ours: BATCH and ACK land on bucket sizes; big ones go as they are.
    h.session.push_downlink(1, Bytes(200, 0x22));
    Bytes out;
    h.session.append_message(out);
    EXPECT_EQ(out.size(), 256U);
    const std::size_t pad = (static_cast<std::size_t>(out[17]) << 8) | out[18];
    const auto parsed = parse_all(std::span<const std::uint8_t>(out).subspan(19, out.size() - 19 - pad));
    ASSERT_EQ(parsed.size(), 1U);
    EXPECT_EQ(parsed[0].type, FrameType::data);
    EXPECT_EQ(parsed[0].payload.size(), 200U);
    Bytes ack;
    h.session.append_ack(ack);
    EXPECT_EQ(ack.size(), 128U);
    h.session.push_downlink(1, Bytes(5000, 0x33));
    Bytes big;
    h.session.append_message(big);
    EXPECT_EQ(big.size(), 19U + 8U + 5000U) << "above the cap: no padding";
}

TEST(WebSession, StripedUplinkKeepsBatchesAheadOfAGap) {
    SessionLimits limits;
    limits.reorder_bytes = 1000;
    Harness h(limits);
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    // Batches 3 and 4 overtake batch 2 on faster sockets: kept, not applied.
    ASSERT_EQ(h.session.apply_message(v2_batch(3, 0, frames({{FrameType::data, 1, Bytes(30, 3)}}))),
              Session::Uplink::ok);
    ASSERT_EQ(h.session.apply_message(v2_batch(4, 0, frames({{FrameType::data, 1, Bytes(40, 4)}}))),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.last_up_seq(), 1U) << "the acknowledgment stops at the gap";
    EXPECT_EQ(h.session.uplink_pending(), 0U);
    EXPECT_GT(h.session.early_bytes(), 0U);
    // A copy of a kept batch is not kept twice.
    const std::size_t kept = h.session.early_bytes();
    ASSERT_EQ(h.session.apply_message(v2_batch(3, 0, frames({{FrameType::data, 1, Bytes(30, 3)}}))),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.early_bytes(), kept);
    // Batch 2 fills the gap: 2, 3 and 4 apply in order.
    ASSERT_EQ(h.session.apply_message(v2_batch(2, 0, frames({{FrameType::data, 1, Bytes(20, 2)}}))),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.last_up_seq(), 4U);
    EXPECT_EQ(h.session.early_bytes(), 0U);
    const auto pending = h.session.uplink(1);
    ASSERT_EQ(pending.size(), 90U);
    EXPECT_EQ(pending[0], 2);
    EXPECT_EQ(pending[20], 3);
    EXPECT_EQ(pending[50], 4);
}

TEST(WebSession, StripedUplinkDropsWhatDoesNotFitAndWaitsForRoom) {
    SessionLimits limits;
    limits.reorder_bytes = 100;
    limits.uplink_bytes = 60;
    Harness h(limits);
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    ASSERT_EQ(h.session.apply_message(v2_batch(3, 0, frames({{FrameType::data, 1, Bytes(50, 3)}}))),
              Session::Uplink::ok);
    // No room to keep batch 4: dropped unacknowledged (the client resends).
    ASSERT_EQ(h.session.apply_message(v2_batch(4, 0, frames({{FrameType::data, 1, Bytes(80, 4)}}))),
              Session::Uplink::ok);
    // Batch 2 applies, batch 3 waits for uplink room: the ack stops at 2.
    ASSERT_EQ(h.session.apply_message(v2_batch(2, 0, frames({{FrameType::data, 1, Bytes(20, 2)}}))),
              Session::Uplink::ok);
    EXPECT_EQ(h.session.last_up_seq(), 2U);
    EXPECT_EQ(h.session.drain_early(), Session::Uplink::retry);
    h.session.uplink_written(1, 20);
    EXPECT_EQ(h.session.drain_early(), Session::Uplink::ok);
    EXPECT_EQ(h.session.last_up_seq(), 3U);
    // Without reordering a gap is still fatal.
    Harness strict;
    ASSERT_EQ(strict.session.apply_message(v2_batch(1, 0, {})), Session::Uplink::ok);
    EXPECT_EQ(strict.session.apply_message(v2_batch(3, 0, {})), Session::Uplink::fail);
}

TEST(WebSession, StripedDownlinkTracksCarriersAndOrphans) {
    SessionLimits limits;
    limits.data_frame = 1000;
    Harness h(limits);
    ASSERT_EQ(h.session.apply_message(v2_batch(1, 0, frames({{FrameType::open, 1, {}}}))), Session::Uplink::ok);
    const auto t0 = std::chrono::steady_clock::now();
    h.session.push_downlink(1, Bytes(3000, 0x44));
    // Small frames, and a message stops at max_bytes.
    Bytes a;
    h.session.append_message(a, 101, t0, 2100);
    const auto first = parse_all(std::span<const std::uint8_t>(a).subspan(kMessageBatchHeader));
    ASSERT_EQ(first.size(), 2U);
    EXPECT_EQ(first[0].payload.size(), 1000U);
    Bytes b;
    h.session.append_message(b, 202, t0 + std::chrono::milliseconds(5), 2100);
    EXPECT_EQ(h.session.inflight(101), a.size());
    EXPECT_EQ(h.session.inflight(202), b.size());
    auto head = h.session.oldest_unacked();
    ASSERT_TRUE(head.has_value());
    EXPECT_EQ(head->carrier, 101U);
    EXPECT_EQ(head->at, t0);

    // Socket 101 goes: its batch is an orphan until it goes out again.
    h.session.orphan(101);
    EXPECT_TRUE(h.session.has_orphans());
    EXPECT_EQ(h.session.inflight(101), 0U);
    EXPECT_EQ(h.session.oldest_unacked()->carrier, 0U);
    Bytes again;
    h.session.resend_orphan(again, 202, t0 + std::chrono::seconds(1));
    EXPECT_EQ(again, a) << "byte for byte, same seq";
    EXPECT_FALSE(h.session.has_orphans());
    EXPECT_EQ(h.session.inflight(202), a.size() + b.size());
    EXPECT_EQ(h.session.oldest_unacked()->carrier, 202U);

    // The acknowledgment releases both.
    ASSERT_EQ(h.session.apply_message(v2_ack(2)), Session::Uplink::ok);
    EXPECT_EQ(h.session.inflight(202), 0U);
    EXPECT_FALSE(h.session.oldest_unacked().has_value());
    // An orphan acknowledged before it went again is forgotten too.
    h.session.push_downlink(1, Bytes(10, 1));
    Bytes c;
    h.session.append_message(c, 303, t0, 2100);
    h.session.orphan(303);
    ASSERT_EQ(h.session.apply_message(v2_ack(3)), Session::Uplink::ok);
    EXPECT_FALSE(h.session.has_orphans());
}

TEST(WebSession, InteractiveStreamsGoAheadOfABulkDownload) {
    SessionLimits limits;
    limits.batch_bytes = 256 * 1024;
    limits.downlink_bytes = 1024 * 1024;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::open, 2, {}}})), Session::Uplink::ok);
    // The download fills what bulk streams may use.
    while (const std::size_t room = h.session.downlink_room(1)) h.session.push_downlink(1, Bytes(room, 1));
    EXPECT_EQ(h.session.downlink_room(1), 0U);
    // A new stream's handshake answer still has room, and goes in the next batch.
    ASSERT_GE(h.session.downlink_room(2), 100U);
    h.session.push_downlink(2, Bytes(100, 2));
    ASSERT_EQ(h.session.apply(frames({{FrameType::data, 2, Bytes(10, 3)}})), Session::Uplink::ok);
    h.session.uplink_written(2, 10);
    const auto out = parse_all(h.session.take_batch());
    ASSERT_GE(out.size(), 3U);
    EXPECT_EQ(out[0].type, FrameType::window);
    EXPECT_EQ(out[0].stream, 2U);
    EXPECT_EQ(out[1].type, FrameType::data);
    EXPECT_EQ(out[1].stream, 2U);
    EXPECT_EQ(out[1].payload.size(), 100U);
    for (std::size_t i = 2; i < out.size(); ++i) EXPECT_EQ(out[i].stream, 1U);
    // Within the reserve an interactive stream gets its share only, not the whole reserve.
    while (const std::size_t room = h.session.downlink_room(1)) h.session.push_downlink(1, Bytes(room, 1));
    std::size_t interactive = 0;
    while (const std::size_t room = h.session.downlink_room(2)) {
        h.session.push_downlink(2, Bytes(room, 2));
        interactive += room;
        ASSERT_LE(interactive, kInteractiveBytes);
    }
}

TEST(WebSession, AStreamKeepsItsOrderWhenItTurnsBulk) {
    SessionLimits limits;
    limits.batch_bytes = 8 * 1024;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::open, 2, {}}})), Session::Uplink::ok);
    h.session.push_downlink(1, Bytes(40 * 1024, 1));
    for (std::uint8_t i = 0; i < 4; ++i) h.session.push_downlink(2, Bytes(6 * 1024, static_cast<std::uint8_t>(10 + i)));
    h.session.backend_closed(2);
    std::vector<std::uint8_t> seen;
    bool closed = false;
    std::size_t bytes_one = 0;
    while (h.session.has_downlink()) {
        for (const auto& frame : parse_all(h.session.take_batch())) {
            if (frame.stream == 1) bytes_one += frame.payload.size();
            if (frame.stream != 2) continue;
            if (frame.type == FrameType::close) {
                closed = true;
                continue;
            }
            EXPECT_FALSE(closed);
            for (const auto byte : frame.payload) {
                if (seen.empty() || seen.back() != byte) seen.push_back(byte);
            }
        }
    }
    EXPECT_TRUE(closed);
    EXPECT_EQ(seen, (std::vector<std::uint8_t>{10, 11, 12, 13}));
    EXPECT_EQ(bytes_one, 40U * 1024U);
}

TEST(WebSession, ClosedShortStreamKeepsUrgentPriorityOverBulk) {
    SessionLimits limits;
    limits.batch_bytes = 4 * 1024;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}, {FrameType::open, 2, {}}})), Session::Uplink::ok);
    h.session.push_downlink(1, Bytes(64 * 1024, 1));
    h.session.push_downlink(2, Bytes(500, 2));
    h.session.backend_closed(2);
    const auto first = parse_all(h.session.take_batch());
    ASSERT_EQ(first.size(), 2U);
    EXPECT_EQ(first[0].type, FrameType::data);
    EXPECT_EQ(first[0].stream, 2U);
    EXPECT_EQ(first[0].payload.size(), 500U);
    EXPECT_EQ(first[1].type, FrameType::close);
    EXPECT_EQ(first[1].stream, 2U);
}

TEST(WebSession, SetBatchLimitsRestoresFullFrameSize) {
    SessionLimits limits;
    limits.batch_bytes = 48 * 1024;
    limits.data_frame = 4096;
    Harness h(limits);
    ASSERT_EQ(h.session.apply(frames({{FrameType::open, 1, {}}})), Session::Uplink::ok);
    h.session.set_batch_limits(2U << 20, kMaxRelayData);
    h.session.push_downlink(1, Bytes(kMaxRelayData, 0x55));
    const auto out = parse_all(h.session.take_batch());
    ASSERT_EQ(out.size(), 1U);
    EXPECT_EQ(out[0].type, FrameType::data);
    EXPECT_EQ(out[0].payload.size(), kMaxRelayData);
}

}  // namespace
}  // namespace mtdd::web
