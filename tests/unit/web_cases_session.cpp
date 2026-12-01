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
    EXPECT_GE(pushed, 290U * 1024U);
    EXPECT_LE(pushed, 300U * 1024U);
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

}  // namespace
}  // namespace mtdd::web
