#include "../support/control_fixture.hpp"

#include <algorithm>
#include <string_view>

namespace {

TEST(ApiStatsTest, MeSignedDcCountersMatchPrometheusAndStatus) {
  Harness h;
  auto& stats = h.stats();
  stats.me_pool(0, -2, 2, 1, 3);
  stats.me_writer_slot(-2, true);
  stats.me_writer_cap_refused(-2);
  stats.me_family_fallback(-2);
  stats.me_last_answer_age(-2, 0);
  stats.me_ping_pong(-2, 42);
  stats.me_ping_rtt(-2, 42);
  stats.me_request(-2, MeResult::success);
  stats.me_request(-2, MeResult::failure);
  stats.me_request(-2, MeResult::timeout);
  stats.me_request(2, MeResult::success);
  stats.me_event(-2, mtdd::control::MeEvent::clients_lost, 7);
  stats.relay_closed_me_lost(-2, mtdd::control::MeLostCause::connection_failure);
  stats.me_output_limit_rejected(0, -2, mtdd::control::MeOutputLimitReason::rate_paused);
  stats.me_output_extension(0, -2, mtdd::control::MeOutputExtensionEvent::entered);
  stats.me_first_reply(0, -2, mtdd::control::MeFirstReplyEvent::reply_ge_7s, 4);

  const auto response = h.req("GET", "/v1/stats/me");
  ASSERT_EQ(response.status, 200);
  const auto me = parse_json(response).at("data");
  EXPECT_EQ(me.at("requests_total"), 4);
  EXPECT_EQ(parse_json(h.req("GET", "/v1/status")).at("data").at("me"), me);

  const auto& dcs = me.at("dcs");
  const auto find_dc = [&](const char* label) {
    return std::find_if(dcs.begin(), dcs.end(),
                        [&](const auto& dc) { return dc.at("dc") == label; });
  };
  const auto dc = find_dc("-2");
  ASSERT_NE(dc, dcs.end());
  EXPECT_EQ(dc->at("waiting_clients"), 3);
  EXPECT_EQ(dc->at("writer_slots"), 1);
  EXPECT_EQ(dc->at("writer_cap_refusals_total"), 1);
  EXPECT_EQ(dc->at("family_fallbacks_total"), 1);
  EXPECT_EQ(dc->at("ping_rtt_valid"), true);
  EXPECT_EQ(dc->at("proxy_ans_seen"), true);
  EXPECT_EQ(dc->at("events").at("clients_lost"), 7);
  EXPECT_EQ(dc->at("requests_by_result").at("success"), 1);
  const auto other = find_dc("2");
  ASSERT_NE(other, dcs.end());
  EXPECT_EQ(other->at("ping_rtt_valid"), false);
  EXPECT_EQ(other->at("proxy_ans_seen"), false);
  EXPECT_EQ(other->at("events").at("clients_lost"), 0);

  const auto metrics = stats.prometheus_text();
  const auto check = [&](const char* field, const char* series, const char* dimension) {
    for (const auto& [key, count] : dc->at(field).items()) {
      // Prometheus omits zero-valued ME events.
      if (count == 0 && std::string_view(field) == "events") continue;
      const auto line = std::string("mtdd_me_") + series + "_total{dc=\"-2\"," +
                        dimension + "=\"" + key + "\"} " + count.dump() + "\n";
      EXPECT_NE(metrics.find(line), std::string::npos) << line;
    }
  };
  check("requests_by_result", "requests", "result");
  check("events", "events", "event");
  check("relay_closes_by_cause", "lost_relay_closes", "cause");
  check("output_events", "output", "event");
  check("output_limit_reasons", "output_limit_rejected", "reason");
  check("output_extension_events", "output_extension", "event");
  check("first_reply_events", "first_reply", "event");
}

}  // namespace
