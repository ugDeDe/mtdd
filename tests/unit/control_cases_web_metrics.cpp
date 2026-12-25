#include <regex>
#include <sstream>

#include "../support/control_fixture.hpp"

namespace {

// The WEB telemetry series: gone requests by origin and tombstone, resumes
// by reason, and the session histograms labelled by their own label name.
TEST(StatisticsTest, WebTelemetrySeriesAndHistogramsRender) {
  Statistics stats;
  stats.set_web_lister([] {
    Statistics::WebStats ws;
    ws.session_gone = {{"ws_4404", 3}};
    ws.session_gone_origin = {{"ws_4404", "local", "found", 2}, {"ws_4404", "foreign", "unknown", 1}};
    ws.resumes = {{"websocket", "stall", 4}, {"https", "none", 1}};
    Statistics::WebStats::Histogram gap;
    gap.name = "mtdd_web_resume_gap_seconds";
    gap.reason = "websocket";
    gap.label = "carrier";
    gap.scale = 1000.0;
    gap.bounds = {0, 1000};
    gap.counts = {1, 2, 3};
    gap.sum = 4500;
    Statistics::WebStats::Histogram https = gap;
    https.reason = "https";
    Statistics::WebStats::Histogram session;
    session.name = "mtdd_web_session_seconds";
    session.reason = "ws_closed";
    session.scale = 1000.0;
    session.bounds = {10000};
    session.counts = {0, 1};
    session.sum = 20000;
    ws.histograms = {gap, session, https};
    return ws;
  });
  const std::string text = stats.prometheus_text();
  stats.set_web_lister({});

  const auto has = [&](std::string_view line) { return text.find(line) != std::string::npos; };
  EXPECT_TRUE(has("mtdd_web_session_gone_total{request=\"ws_4404\"} 3\n")) << "the old series stays";
  EXPECT_TRUE(has("mtdd_web_session_gone_origin_total{request=\"ws_4404\",origin=\"local\",tombstone=\"found\"} 2\n"));
  EXPECT_TRUE(has("mtdd_web_session_gone_origin_total{request=\"ws_4404\",origin=\"foreign\",tombstone=\"unknown\"} 1\n"));
  EXPECT_TRUE(has("mtdd_web_resumes_total{carrier=\"websocket\",why=\"stall\"} 4\n"));
  EXPECT_TRUE(has("mtdd_web_resumes_total{carrier=\"https\",why=\"none\"} 1\n"));
  // Cumulative buckets, +Inf, sum and count in seconds, under the own label.
  EXPECT_TRUE(has("mtdd_web_resume_gap_seconds_bucket{carrier=\"websocket\",le=\"0\"} 1\n"));
  EXPECT_TRUE(has("mtdd_web_resume_gap_seconds_bucket{carrier=\"websocket\",le=\"1\"} 3\n"));
  EXPECT_TRUE(has("mtdd_web_resume_gap_seconds_bucket{carrier=\"websocket\",le=\"+Inf\"} 6\n"));
  EXPECT_TRUE(has("mtdd_web_resume_gap_seconds_sum{carrier=\"websocket\"} 4.5\n"));
  EXPECT_TRUE(has("mtdd_web_resume_gap_seconds_count{carrier=\"https\"} 6\n"));
  EXPECT_TRUE(has("mtdd_web_session_seconds_bucket{reason=\"ws_closed\",le=\"10\"} 0\n"));
  EXPECT_TRUE(has("mtdd_web_session_seconds_count{reason=\"ws_closed\"} 1\n"));

  // One TYPE line per histogram, its samples contiguous after it.
  const auto count = [&](std::string_view needle) {
    std::size_t n = 0;
    for (auto pos = text.find(needle); pos != std::string::npos; pos = text.find(needle, pos + needle.size())) ++n;
    return n;
  };
  EXPECT_EQ(count("# TYPE mtdd_web_resume_gap_seconds histogram\n"), 1U);
  EXPECT_EQ(count("# TYPE mtdd_web_session_seconds histogram\n"), 1U);
  const auto type = text.find("# TYPE mtdd_web_resume_gap_seconds histogram\n");
  const auto first_session = text.find("mtdd_web_session_seconds_bucket");
  EXPECT_LT(type, first_session);
  EXPECT_LT(text.rfind("mtdd_web_resume_gap_seconds_count"), first_session);

  // Every sample line is "name{labels} value" or "name value".
  const std::regex sample(R"(^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})? [-+0-9.eInf]+$)");
  std::istringstream lines(text);
  for (std::string line; std::getline(lines, line);) {
    if (line.empty() || line.front() == '#') continue;
    EXPECT_TRUE(std::regex_match(line, sample)) << line;
  }
}

}  // namespace
