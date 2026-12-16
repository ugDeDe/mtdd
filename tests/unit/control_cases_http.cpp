#include "../support/control_fixture.hpp"

namespace {

TEST(HttpAuthTest, AllRoutesRequireBearerTokenAndDoNotMutate) {
  Harness h;
  const std::vector<std::string> routes = {
      "/v1/health", "/v1/ready", "/v1/ready/dns", "/v1/status", "/v1/users",
      "/v1/users/alice", "/v1/users/alice/links", "/metrics"};
  for (const auto& route : routes) {
    auto missing = h.req("GET", route, {}, "");
    EXPECT_EQ(missing.status, 401) << route;
    EXPECT_NE(header_value(missing, "www-authenticate").find("Bearer"),
              std::string::npos);
    auto wrong = h.req("GET", route, {}, "wrong-token");
    EXPECT_EQ(wrong.status, 401) << route;
  }
  auto post_missing = h.req("POST", "/v1/users", R"({"name":"alice"})", "");
  EXPECT_EQ(post_missing.status, 401);
  auto post_wrong = h.req("POST", "/v1/users", R"({"name":"alice"})", "nope");
  EXPECT_EQ(post_wrong.status, 401);

  auto list = h.req("GET", "/v1/users");
  ASSERT_EQ(list.status, 200);
  auto j = parse_json(list);
  EXPECT_EQ(j["data"]["revision"], 0);
  EXPECT_TRUE(j["data"]["users"].empty());
  EXPECT_EQ(h.store().snapshot()->revision, 0u);
}

TEST(HttpLinksTest, WebLinksForAllowedUsersAndBasePath) {
  HttpOptions options;
  options.public_host = "proxy.example.org";
  options.public_port = 443;
  options.tls_domain = "proxy.example.org";
  options.web_hosts = {"proxy.example.org"};
  options.web_users = {"alice"};
  options.modes = mtdd::kModeEe | mtdd::kModeWeb;
  Harness h(StoreOptions{}, options);
  ASSERT_EQ(h.req("POST", "/v1/users", R"({"name":"alice","secret":"8561944064fc730cbfa4473562d8ec59"})").status, 201);
  ASSERT_EQ(h.req("POST", "/v1/users", R"({"name":"bob","secret":"00112233445566778899aabbccddeeff"})").status, 201);
  const auto alice = parse_json(h.req("GET", "/v1/users/alice/links"))["data"]["links"];
  ASSERT_EQ(alice["web"].size(), 1U);
  EXPECT_EQ(alice["web"][0]["native"],
            "tg://webproxy?server=proxy.example.org&secret=dd8561944064fc730cbfa4473562d8ec59");
  EXPECT_EQ(alice["web"][0]["telegram"],
            "https://t.me/webproxy?server=proxy.example.org&secret=dd8561944064fc730cbfa4473562d8ec59");
  EXPECT_FALSE(parse_json(h.req("GET", "/v1/users/bob/links"))["data"]["links"].contains("web"))
      << "web.users limits WEB to the listed users";

  HttpOptions pathed = options;
  pathed.web_base_path = "phcf2vfe7zgbrslg";
  pathed.web_users.clear();
  Harness p(StoreOptions{}, pathed);
  ASSERT_EQ(p.req("POST", "/v1/users", R"({"name":"alice","secret":"8561944064fc730cbfa4473562d8ec59"})").status, 201);
  const auto web = parse_json(p.req("GET", "/v1/users/alice/links"))["data"]["links"]["web"][0];
  // base64url(0x70 || 0xdd || secret): the marked dd secret under a base path.
  EXPECT_EQ(web["native"], "tg://webproxy?server=proxy.example.org%2Fphcf2vfe7zgbrslg&secret=cN2FYZRAZPxzDL-kRzVi2OxZ");
}

TEST(HttpLinksTest, LinksFollowServerAndUserModes) {
  HttpOptions options;
  options.public_host = "proxy.example.org";
  options.public_port = 443;
  options.tls_domain = "example.org";
  options.web_hosts = {"web.example.org"};
  options.modes = mtdd::kModeAll;
  Harness h(StoreOptions{}, options);
  ASSERT_EQ(h.req("POST", "/v1/users", R"({"name":"alice","secret":"00112233445566778899aabbccddeeff"})").status, 201);
  auto links = parse_json(h.req("GET", "/v1/users/alice/links"))["data"]["links"];
  EXPECT_EQ(links["ee"]["native"],
            "tg://proxy?server=proxy.example.org&port=443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e6f7267");
  EXPECT_EQ(links["telegram"], links["ee"]["telegram"]) << "the top level repeats ee for older readers";
  EXPECT_EQ(links["dd"]["native"], "tg://proxy?server=proxy.example.org&port=443&secret=dd00112233445566778899aabbccddeeff");
  EXPECT_EQ(links["dd"]["telegram"],
            "https://t.me/proxy?server=proxy.example.org&port=443&secret=dd00112233445566778899aabbccddeeff");
  EXPECT_EQ(links["web"][0]["native"], "tg://webproxy?server=web.example.org&secret=dd00112233445566778899aabbccddeeff");

  // The user's own modes narrow the server's.
  ASSERT_EQ(h.req("PATCH", "/v1/users/alice", R"({"modes":["web"]})").status, 200);
  const auto user = parse_json(h.req("GET", "/v1/users/alice"))["data"]["user"];
  EXPECT_EQ(user["modes"], nlohmann::json::array({"web"}));
  links = parse_json(h.req("GET", "/v1/users/alice/links"))["data"]["links"];
  EXPECT_FALSE(links.contains("ee"));
  EXPECT_FALSE(links.contains("telegram"));
  EXPECT_FALSE(links.contains("dd"));
  EXPECT_EQ(links["web"].size(), 1U);
  for (const char* bad : {R"({"modes":[]})", R"({"modes":["ee","ee"]})", R"({"modes":["quic"]})",
                          R"({"modes":"ee"})"}) {
    EXPECT_EQ(h.req("PATCH", "/v1/users/alice", bad).status, 400) << bad;
  }
  ASSERT_EQ(h.req("PATCH", "/v1/users/alice", R"({"modes":null})").status, 200);
  EXPECT_TRUE(parse_json(h.req("GET", "/v1/users/alice/links"))["data"]["links"].contains("dd"));
  ASSERT_EQ(h.req("POST", "/v1/users", R"({"name":"bob","modes":["dd"]})").status, 201);
  links = parse_json(h.req("GET", "/v1/users/bob/links"))["data"]["links"];
  EXPECT_TRUE(links.contains("dd"));
  EXPECT_FALSE(links.contains("ee"));
  EXPECT_FALSE(links.contains("web"));

  // A server mode left out of "modes" gives no link, whatever the user's list.
  HttpOptions ee_only = options;
  ee_only.modes = mtdd::kModeEe;
  Harness e(StoreOptions{}, ee_only);
  ASSERT_EQ(e.req("POST", "/v1/users", R"({"name":"carol","modes":["ee","dd"]})").status, 201);
  links = parse_json(e.req("GET", "/v1/users/carol/links"))["data"]["links"];
  EXPECT_TRUE(links.contains("ee"));
  EXPECT_FALSE(links.contains("dd"));
  EXPECT_FALSE(links.contains("web"));
}

TEST(HttpWebTest, ReportsGatewayStateWhenItRuns) {
  HttpOptions options;
  options.web_hosts = {"proxy.example.org"};
  options.web_carrier = "websocket";
  Harness h(StoreOptions{}, options);
  auto off = parse_json(h.req("GET", "/v1/web"))["data"];
  EXPECT_FALSE(off["enabled"]);
  mtdd::control::Statistics::WebStats stats;
  stats.sessions_live = 3;
  stats.queue_bytes = 12345;
  stats.sessions_websocket = 2;
  stats.decoy_requests = 7;
  stats.ws_errors = {{"reset", 4}};
  stats.session_gone = {{"ws_4404", 2}};
  h.stats().set_web_lister([stats] { return stats; });
  const auto on = parse_json(h.req("GET", "/v1/web"))["data"];
  EXPECT_TRUE(on["enabled"]);
  EXPECT_EQ(on["hosts"][0], "proxy.example.org");
  EXPECT_EQ(on["stats"]["sessions_live"], 3);
  EXPECT_EQ(on["stats"]["queue_bytes"], 12345);
  EXPECT_EQ(on["stats"]["ws_errors"]["reset"], 4);
  EXPECT_EQ(on["stats"]["session_gone"]["ws_4404"], 2);
  EXPECT_EQ(h.req("POST", "/v1/web").status, 405);
  const auto metrics = h.stats().prometheus_text();
  EXPECT_NE(metrics.find("mtdd_web_sessions{carrier=\"websocket\"} 2"), std::string::npos);
  EXPECT_NE(metrics.find("mtdd_web_ws_errors_total{cause=\"reset\"} 4\n"), std::string::npos);
  EXPECT_NE(metrics.find("mtdd_web_session_gone_total{request=\"ws_4404\"} 2\n"), std::string::npos);
  EXPECT_NE(metrics.find("mtdd_web_queue_bytes 12345\n"), std::string::npos);
  EXPECT_NE(metrics.find("mtdd_web_sessions{carrier=\"https\"} 1"), std::string::npos);
  EXPECT_NE(metrics.find("mtdd_web_decoy_requests_total 7"), std::string::npos);
  h.stats().set_web_lister(nullptr);
  EXPECT_EQ(h.stats().prometheus_text().find("mtdd_web_"), std::string::npos);
}

TEST(HttpLinksTest, ReturnsProtectedLinksAndTracksRotations) {
  HttpOptions options;
  options.public_host = "2001:db8::1";
  options.public_port = 8443;
  options.tls_domain = "example.org";
  Harness h(StoreOptions{}, options);
  auto created = h.req("POST", "/v1/users", R"({"name":"alice","secret":"00112233445566778899aabbccddeeff"})");
  ASSERT_EQ(created.status, 201) << created.body;
  auto response = h.req("GET", "/v1/users/alice/links");
  ASSERT_EQ(response.status, 200) << response.body;
  EXPECT_EQ(header_value(response, "cache-control"), "no-store");
  const auto data = parse_json(response)["data"];
  EXPECT_EQ(data["links"]["telegram"], "https://t.me/proxy?server=2001%3Adb8%3A%3A1&port=8443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e6f7267");
  EXPECT_EQ(data["links"]["native"], "tg://proxy?server=2001%3Adb8%3A%3A1&port=8443&secret=ee00112233445566778899aabbccddeeff6578616d706c652e6f7267");
  EXPECT_EQ(h.req("GET", "/v1/users/missing/links").status, 404);
  EXPECT_EQ(h.req("POST", "/v1/users/alice/links").status, 405);
  ASSERT_EQ(h.req("POST", "/v1/users/alice/rotate-secret", R"({"secret":"ffeeddccbbaa99887766554433221100"})").status, 200);
  EXPECT_NE(h.req("GET", "/v1/users/alice/links").body.find("eeffeeddccbbaa99887766554433221100"), std::string::npos);
  EXPECT_EQ(h.req("GET", "/v1/users").body.find("ffeeddccbbaa99887766554433221100"), std::string::npos);
  ASSERT_EQ(h.req("PATCH", "/v1/users/alice", R"({"enabled":false})").status, 200);
  EXPECT_FALSE(parse_json(h.req("GET", "/v1/users/alice/links"))["data"]["enabled"].get<bool>());
}

TEST(HttpLinksTest, RequiresConfiguredPublicAddress) {
  Harness h;
  ASSERT_EQ(h.req("POST", "/v1/users", R"({"name":"alice"})").status, 201);
  EXPECT_EQ(h.req("GET", "/v1/users/alice/links").status, 503);
}

TEST(HttpHealthTest, HealthAndReadiness) {
  Harness h;
  auto health = h.req("GET", "/v1/health");
  ASSERT_EQ(health.status, 200);
  auto health_json = parse_json(health);
  EXPECT_EQ(health_json["data"]["status"], "ok");
  EXPECT_EQ(health_json["data"]["revision"], 0);

  EXPECT_EQ(h.req("GET", "/v1/ready/dns").status, 503);
  auto ready_initial = h.req("GET", "/v1/ready");
  EXPECT_EQ(ready_initial.status, 503);
  EXPECT_EQ(parse_json(ready_initial)["data"]["ready"], false);

  h.stats().set_ready(true);
  auto ready = h.req("GET", "/v1/ready");
  EXPECT_EQ(ready.status, 200);
  EXPECT_EQ(parse_json(ready)["data"]["ready"], true);
}

TEST(HttpHealthTest, DnsRequiresFreshWorkersAndExactRequestedRoute) {
  Harness h;
  auto& stats = h.stats();
  stats.configure_workers(2);
  stats.set_ready(0, true);
  stats.set_ready(1, true);
  const auto probe = [&] { return h.req("GET", "/v1/ready/dns?dc=-2"); };
  EXPECT_EQ(probe().status, 503);
  stats.set_worker_heartbeat(0);
  stats.set_worker_heartbeat(1);
  EXPECT_EQ(h.req("GET", "/v1/ready/dns").status, 200);
  mtdd::control::MeWorkerSnapshot route;
  route.ready_connections = 1;
  stats.me_worker(0, -2, route);
  stats.me_worker(1, 2, route);
  EXPECT_EQ(probe().status, 503);
  stats.me_worker(1, -2, route);
  EXPECT_EQ(probe().status, 200);
  stats.set_worker_heartbeat_at(1, 1);
  EXPECT_EQ(probe().status, 503);
  EXPECT_EQ(h.req("GET", "/v1/ready").status, 200);
  EXPECT_EQ(h.req("GET", "/v1/ready/dns?dc=other").status, 400);
  EXPECT_EQ(h.req("POST", "/v1/ready/dns").status, 405);
}

TEST(HttpStatusTest, StatusReportsActualRuntimeStatistics) {
  Harness h;
  h.stats().set_ready(true);
  h.stats().set_build_info("9.9.9");
  h.stats().connection_accepted();
  h.stats().connection_accepted();
  h.stats().connection_closed();
  h.stats().connection_rejected(RejectReason::overload);
  h.stats().handshake(HandshakeResult::success);
  auto alice = h.stats().user("alice");
  ASSERT_NE(alice, nullptr);
  alice->connection_opened();
  alice->add_payload(Direction::client_to_server, 11);
  alice->add_payload(Direction::server_to_client, 22);
  alice->set_active_unique_ips(2);
  alice->set_qualified_unique_ips(1);
  h.stats().set_active_unique_ips(4);
  h.stats().set_qualified_unique_ips(3);
  h.stats().me_connected(3, true);
  h.stats().me_pending_buffer_bytes(4096);

  CreateUserRequest request;
  request.name = "alice";
  ASSERT_TRUE(h.store().create_user(request).ok());

  auto response = h.req("GET", "/v1/status");
  ASSERT_EQ(response.status, 200);
  auto data = parse_json(response)["data"];
  EXPECT_TRUE(data["ready"].get<bool>());
  EXPECT_EQ(data["revision"], 1);
  EXPECT_EQ(data["users_total"], 1);
  EXPECT_EQ(data["users_enabled"], 1);
  EXPECT_TRUE(data["uptime_seconds"].is_number_unsigned());
  EXPECT_EQ(data["connections_active"], 1);
  EXPECT_EQ(data["unique_ips_active"], 3);
  EXPECT_EQ(data["unique_ips_seen"], 4);
  EXPECT_EQ(data["connections_accepted_total"], 2);
  EXPECT_EQ(data["connections_rejected_total"], 1);
  EXPECT_EQ(data["handshakes_total"], 1);
  EXPECT_EQ(data["build"]["version"], "9.9.9");
  EXPECT_EQ(data["me"]["connected_dcs"], 1);
  EXPECT_EQ(data["me"]["pending_buffer_bytes"], 4096);
  EXPECT_TRUE(data["api_requests_total"].is_number_unsigned());

  auto user = h.req("GET", "/v1/users/alice");
  ASSERT_EQ(user.status, 200);
  auto user_data = parse_json(user)["data"]["user"];
  EXPECT_EQ(user_data["stats"]["active_connections"], 1);
  EXPECT_EQ(user_data["stats"]["unique_ips_active"], 1);
  EXPECT_EQ(user_data["stats"]["unique_ips_seen"], 2);
  EXPECT_EQ(user_data["stats"]["payload_bytes_c2s"], 11);
  EXPECT_EQ(user_data["stats"]["payload_bytes_s2c"], 22);
}

TEST(HttpStatusTest, StatusExposesBufferBudgetAndRefusals) {
  Harness h;
  h.stats().configure_workers(2);
  h.stats().set_buffer_budget_used(0, 30U << 20);
  h.stats().set_buffer_budget_used(1, 10U << 20);
  h.stats().set_worker_diagnostics(0, 30U << 20, 32U << 20, 100, 3);
  h.stats().set_worker_diagnostics(1, 10U << 20, 32U << 20, 50, 1);
  h.stats().budget_refusal(BudgetRefusal::client_read);
  h.stats().budget_refusal(BudgetRefusal::client_read);
  h.stats().budget_refusal(BudgetRefusal::me_dial);
  h.stats().connection_rejected(RejectReason::handshake_budget_stall);

  auto response = h.req("GET", "/v1/status");
  ASSERT_EQ(response.status, 200);
  auto data = parse_json(response)["data"];
  const auto& budget = data["buffer_budget"];
  EXPECT_EQ(budget["used_bytes"], 40U << 20);
  EXPECT_EQ(budget["limit_bytes"], 64U << 20);
  // 30 of 32 MiB: the fullest reactor, not the 62% aggregate.
  EXPECT_EQ(budget["fullest_worker_percent"], 93);
  EXPECT_EQ(budget["refusals_total"]["client_read"], 2);
  EXPECT_EQ(budget["refusals_total"]["me_dial"], 1);
  EXPECT_EQ(budget["refusals_total"]["accept"], 0);
  EXPECT_EQ(data["connections_rejected_by_reason"]["handshake_budget_stall"], 1);

  auto summary = h.req("GET", "/v1/stats/summary");
  ASSERT_EQ(summary.status, 200);
  auto summary_data = parse_json(summary)["data"];
  EXPECT_EQ(summary_data["buffer_budget"]["refusals_total"]["client_read"], 2);
  EXPECT_EQ(summary_data["connections"]["rejected_by_reason"]["handshake_budget_stall"], 1);

  auto metrics = h.req("GET", "/metrics");
  ASSERT_EQ(metrics.status, 200);
  EXPECT_NE(metrics.body.find(
                "mtdd_buffer_budget_refusals_total{kind=\"client_read\"} 2"),
            std::string::npos);
  EXPECT_NE(metrics.body.find(
                "mtdd_buffer_budget_refusals_total{kind=\"accept\"} 0"),
            std::string::npos);
  EXPECT_NE(metrics.body.find(
                "mtdd_connections_rejected_total{reason=\"handshake_budget_stall\"} 1"),
            std::string::npos);
}

TEST(HttpHistoryTest, StatusExposesCalendarEstimateContract) {
  Harness h(StoreOptions{}, HttpOptions{}, true);
  ASSERT_TRUE(h.stats().rotate_ip_history(kHistoryTue1030));
  ASSERT_TRUE(h.stats().observe_ip_history({1}));
  ASSERT_TRUE(h.stats().observe_ip_history({1}));
  ASSERT_TRUE(h.stats().observe_ip_history({2}));
  ASSERT_TRUE(h.stats().observe_ip_history_active({1}));
  h.stats().set_unique_ip_min_bytes(1048576);

  auto response = h.req("GET", "/v1/status");
  ASSERT_EQ(response.status, 200);
  auto data = parse_json(response)["data"];
  ASSERT_TRUE(data["unique_ip_history"].is_object());
  const auto& history = data["unique_ip_history"];
  EXPECT_EQ(history["hour"]["estimate"], 2);
  EXPECT_EQ(history["day"]["estimate"], 2);
  EXPECT_EQ(history["week"]["estimate"], 2);
  EXPECT_EQ(history["hour_active"]["estimate"], 1);
  EXPECT_EQ(history["day_active"]["estimate"], 1);
  EXPECT_EQ(history["week_active"]["estimate"], 1);
  EXPECT_EQ(history["min_bytes"], 1048576);
  EXPECT_EQ(history["hour"]["started_at"], kHistoryTue1030 - 1800);
  EXPECT_TRUE(history["approximate"].get<bool>());
  EXPECT_DOUBLE_EQ(history["relative_standard_error"].get<double>(), 0.0325);
  EXPECT_EQ(history["timezone"], "UTC");
  EXPECT_EQ(history["week_starts"], "Monday");
  EXPECT_FALSE(history["persistence_enabled"].get<bool>());
  EXPECT_EQ(history["persistence_failures"], 0);
  EXPECT_EQ(history["observation_failures"], 0);
  EXPECT_TRUE(data["unique_ips_active"].is_number_unsigned());
}

// ---------------------------------------------------------------------------
// HTTP: CRUD, redaction, ETag
// ---------------------------------------------------------------------------

TEST(HttpCrudTest, CrudLifecycleRedactsSecretsAndReturnsThemOnce) {
  Harness h;
  auto created = h.req("POST", "/v1/users", R"({"name":"alice"})");
  ASSERT_EQ(created.status, 201) << created.body;
  auto created_json = parse_json(created);
  EXPECT_EQ(created_json["data"]["revision"], 1);
  EXPECT_TRUE(created_json["data"]["applied"].get<bool>());
  EXPECT_EQ(created_json["data"]["user"]["name"], "alice");
  EXPECT_EQ(created_json["data"]["user"]["enabled"], true);
  EXPECT_TRUE(created_json["data"]["user"]["max_connections"].is_null());
  EXPECT_EQ(created_json["data"]["user"]["generation"], 1);
  ASSERT_TRUE(created_json["data"]["secret"].is_string());
  const std::string secret = created_json["data"]["secret"].get<std::string>();
  EXPECT_EQ(secret.size(), 32u);
  EXPECT_EQ(created_json["data"]["user"].contains("secret"), false);

  auto list = h.req("GET", "/v1/users");
  ASSERT_EQ(list.status, 200);
  EXPECT_EQ(header_value(list, "etag"), "\"1\"");
  EXPECT_EQ(list.body.find(secret), std::string::npos);
  EXPECT_EQ(parse_json(list)["data"]["users"].size(), 1u);

  auto detail = h.req("GET", "/v1/users/alice");
  ASSERT_EQ(detail.status, 200);
  EXPECT_EQ(detail.body.find(secret), std::string::npos);
  EXPECT_EQ(parse_json(detail)["data"]["user"]["name"], "alice");

  auto patched = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                       kToken, {{"If-Match", "\"1\""}});
  ASSERT_EQ(patched.status, 200) << patched.body;
  auto patched_json = parse_json(patched);
  EXPECT_EQ(patched_json["data"]["revision"], 2);
  EXPECT_EQ(patched_json["data"]["user"]["enabled"], false);
  EXPECT_EQ(patched_json["data"]["user"]["generation"], 2);
  EXPECT_EQ(header_value(patched, "etag"), "\"2\"");
  EXPECT_EQ(patched.body.find(secret), std::string::npos);

  auto rotated = h.req("POST", "/v1/users/alice/rotate-secret", "{}",
                       kToken, {{"If-Match", "\"2\""}});
  ASSERT_EQ(rotated.status, 200) << rotated.body;
  auto rotated_json = parse_json(rotated);
  const std::string new_secret = rotated_json["data"]["secret"].get<std::string>();
  EXPECT_NE(new_secret, secret);
  EXPECT_EQ(new_secret.size(), 32u);
  EXPECT_EQ(rotated_json["data"]["user"]["generation"], 3);
  EXPECT_EQ(rotated.body.find(secret), std::string::npos);

  auto capped = h.req("PATCH", "/v1/users/alice", R"({"max_connections":2})",
                      kToken, {{"If-Match", "\"3\""}});
  ASSERT_EQ(capped.status, 200) << capped.body;
  EXPECT_EQ(parse_json(capped)["data"]["user"]["max_connections"], 2);
  EXPECT_EQ(parse_json(capped)["data"]["user"]["generation"], 3);

  auto unlimited = h.req("PATCH", "/v1/users/alice",
                         R"({"max_connections":null})", kToken,
                         {{"If-Match", "\"4\""}});
  ASSERT_EQ(unlimited.status, 200) << unlimited.body;
  EXPECT_TRUE(parse_json(unlimited)["data"]["user"]["max_connections"].is_null());
  EXPECT_EQ(parse_json(unlimited)["data"]["user"]["generation"], 3);

  auto deleted = h.req("DELETE", "/v1/users/alice", "", kToken,
                       {{"If-Match", "\"5\""}});
  ASSERT_EQ(deleted.status, 200) << deleted.body;
  auto deleted_json = parse_json(deleted);
  EXPECT_TRUE(deleted_json["data"]["deleted"].get<bool>());
  EXPECT_EQ(deleted_json["data"]["revision"], 6);
  EXPECT_EQ(parse_json(h.req("GET", "/v1/users"))["data"]["users"].size(), 0u);
  EXPECT_EQ(h.req("GET", "/v1/users/alice").status, 404);
}

TEST(HttpCrudTest, RotationAcceptsSuppliedSecretOnce) {
  Harness h;
  ASSERT_EQ(h.req("POST", "/v1/users", make_user_body("alice")).status, 201);
  auto rotated = h.req("POST", "/v1/users/alice/rotate-secret",
                       std::string("{\"secret\":\"") + kHexC + "\"}");
  ASSERT_EQ(rotated.status, 200) << rotated.body;
  auto j = parse_json(rotated);
  EXPECT_EQ(j["data"]["secret"], kHexC);
  EXPECT_EQ(j["data"]["user"]["generation"], 2);
  EXPECT_EQ(h.store().snapshot()->find("alice")->secret_hex, kHexC);
}

TEST(HttpCrudTest, ETagConflictsAndValidation) {
  Harness h;
  CreateUserRequest seeded;
  seeded.name = "alice";
  ASSERT_TRUE(h.store().create_user(seeded).ok());

  auto stale_patch = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                           kToken, {{"If-Match", "\"999\""}});
  EXPECT_EQ(stale_patch.status, 412) << stale_patch.body;
  EXPECT_EQ(parse_json(stale_patch)["error"]["type"], "revision_conflict");
  EXPECT_TRUE(h.store().snapshot()->find("alice")->enabled);

  auto stale_delete = h.req("DELETE", "/v1/users/alice", "", kToken,
                            {{"If-Match", "\"999\""}});
  EXPECT_EQ(stale_delete.status, 412);
  EXPECT_NE(h.store().snapshot()->find("alice"), nullptr);

  auto invalid = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                       kToken, {{"If-Match", "not-an-etag"}});
  EXPECT_EQ(invalid.status, 400);

  auto multiple = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                        kToken, {{"If-Match", "\"1\", \"2\""}});
  EXPECT_EQ(multiple.status, 400) << multiple.body;
  EXPECT_EQ(parse_json(multiple)["error"]["type"], "invalid_field");
  EXPECT_TRUE(h.store().snapshot()->find("alice")->enabled);

  // A quoted but unknown ETag is a stale precondition, not a syntax error.
  auto quoted_stale = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                            kToken, {{"If-Match", "\"stale-revision\""}});
  EXPECT_EQ(quoted_stale.status, 412) << quoted_stale.body;
  EXPECT_TRUE(h.store().snapshot()->find("alice")->enabled);

  auto current = h.req("PATCH", "/v1/users/alice", R"({"enabled":false})",
                       kToken, {{"If-Match", "\"1\""}});
  EXPECT_EQ(current.status, 200);
  auto reuse = h.req("PATCH", "/v1/users/alice", R"({"enabled":true})",
                     kToken, {{"If-Match", "\"1\""}});
  EXPECT_EQ(reuse.status, 412);
  EXPECT_EQ(h.store().snapshot()->revision, 2u);
}

TEST(HttpCrudTest, PendingRuntimeAcknowledgementReturns202NotLies) {
  StoreOptions options;
  std::atomic<int> calls{0};
  options.ack_timeout = 30ms;
  options.ack_hook = [&calls](uint64_t, std::chrono::milliseconds) {
    calls.fetch_add(1);
    return false;
  };
  Harness h(options);
  auto response = h.req("POST", "/v1/users", R"({"name":"alice"})");
  ASSERT_EQ(response.status, 202) << response.body;
  auto j = parse_json(response);
  EXPECT_EQ(j["data"]["revision"], 1);
  EXPECT_FALSE(j["data"]["applied"].get<bool>());
  EXPECT_TRUE(j["data"]["pending"].get<bool>());
  EXPECT_EQ(header_value(response, "etag"), "\"1\"");
  EXPECT_EQ(calls.load(), 1);
  ASSERT_NE(h.store().snapshot()->find("alice"), nullptr);
  EXPECT_EQ(h.req("GET", "/v1/users/alice").status, 200);
}

TEST(HttpCrudTest, AcknowledgedRuntimeReturns201) {
  StoreOptions options;
  options.ack_hook = [](uint64_t revision, std::chrono::milliseconds) {
    return revision > 0;
  };
  Harness h(options);
  auto response = h.req("POST", "/v1/users", R"({"name":"alice"})");
  ASSERT_EQ(response.status, 201) << response.body;
  EXPECT_TRUE(parse_json(response)["data"]["applied"].get<bool>());
  EXPECT_EQ(parse_json(response)["data"].contains("pending"), false);
}

// ---------------------------------------------------------------------------
// HTTP: validation and method handling
// ---------------------------------------------------------------------------

TEST(HttpValidationTest, RejectsUnknownFieldsTypesAndOutOfRangeValues) {
  Harness h;
  auto expect_error = [&](const std::string& method, const std::string& path,
                          const std::string& body, int status,
                          const std::string& type) {
    auto r = h.req(method, path, body);
    EXPECT_EQ(r.status, status) << body << " -> " << r.body;
    if (status >= 400) {
      EXPECT_EQ(parse_json(r)["error"]["type"], type) << body;
    }
  };

  expect_error("POST", "/v1/users", R"({"name":"bob","quota":3})", 400,
               "unknown_field");
  expect_error("POST", "/v1/users", R"({"name":"bad name"})", 400,
               "invalid_name");
  expect_error("POST", "/v1/users", R"({"name":"bob","secret":"xyz"})", 400,
               "invalid_secret");
  expect_error("POST", "/v1/users", R"({"name":"bob","secret":null})", 400,
               "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","enabled":null})", 400,
               "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","enabled":"yes"})", 400,
               "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","max_connections":0})", 400,
               "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","max_connections":-1})", 400,
               "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","max_connections":1000001})",
               400, "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","max_connections":"3"})",
               400, "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":"bob","max_connections":1.5})",
               400, "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":123})", 400, "invalid_field");
  expect_error("POST", "/v1/users", R"({"name":null})", 400, "invalid_field");
  expect_error("POST", "/v1/users", R"({"secret":"00112233445566778899aabbccddeeff"})",
               400, "invalid_name");
  expect_error("POST", "/v1/users", "{", 400, "invalid_json");
  expect_error("POST", "/v1/users", "[]", 400, "invalid_request");
  expect_error("POST", "/v1/users", "", 400, "invalid_request");

  auto created_alice = h.req("POST", "/v1/users", make_user_body("alice"));
  ASSERT_EQ(created_alice.status, 201);
  const std::string alice_secret =
      parse_json(created_alice)["data"]["secret"].get<std::string>();
  expect_error("POST", "/v1/users", make_user_body("alice"), 409,
               "duplicate_name");
  expect_error("POST", "/v1/users",
               make_user_body("bob", alice_secret), 409,
               "duplicate_secret");
  expect_error("PATCH", "/v1/users/alice", R"({"quota":1})", 400,
               "unknown_field");
  expect_error("PATCH", "/v1/users/alice", "{}", 400, "invalid_request");
  expect_error("PATCH", "/v1/users/alice", R"({"enabled":null})", 400,
               "invalid_field");
  expect_error("PATCH", "/v1/users/alice", R"({"max_connections":0})", 400,
               "invalid_field");
  expect_error("PATCH", "/v1/users/ghost", R"({"enabled":false})", 404,
               "not_found");
  expect_error("DELETE", "/v1/users/ghost", "", 404, "not_found");
  expect_error("POST", "/v1/users/ghost/rotate-secret", "{}", 404,
               "not_found");
  expect_error("GET", "/v1/users/ghost", "", 404, "not_found");
  expect_error("GET", "/v1/unknown", "", 404, "not_found");
  expect_error("PUT", "/v1/users", "", 405, "method_not_allowed");
  EXPECT_EQ(h.store().snapshot()->revision, 1u);
}

TEST(HttpValidationTest, RejectsOversizedBodyWithoutMutation) {
  HttpOptions options;
  options.max_body_bytes = 128;
  Harness h({}, options);
  std::string large = R"({"name":"alice","padding":")" + std::string(400, 'x') +
                      R"("})";
  auto response = h.req("POST", "/v1/users", large);
  EXPECT_EQ(response.status, 413) << response.body;
  EXPECT_EQ(parse_json(response)["error"]["type"], "body_too_large");
  EXPECT_EQ(h.store().snapshot()->revision, 0u);
  // Server must still be usable after rejecting the oversized request.
  auto healthy = h.req("GET", "/v1/health");
  EXPECT_EQ(healthy.status, 200);
}

// ---------------------------------------------------------------------------
// HTTP: metrics and information leak checks
// ---------------------------------------------------------------------------

TEST(HttpMetricsTest, MetricsRequireTokenAndEscapeLabelsWithoutSecrets) {
  Harness h;
  h.stats().set_build_info("build\"quoted\nline");
  auto created = h.req("POST", "/v1/users", R"({"name":"alice"})");
  ASSERT_EQ(created.status, 201);
  const std::string secret = parse_json(created)["data"]["secret"].get<std::string>();

  auto response = h.req("GET", "/metrics");
  ASSERT_EQ(response.status, 200) << response.body;
  EXPECT_NE(header_value(response, "content-type").find("text/plain"),
            std::string::npos);
  EXPECT_EQ(header_value(response, "etag"), "\"1\"");
  EXPECT_NE(response.body.find("mtdd_build_info"), std::string::npos);
  EXPECT_NE(response.body.find("mtdd_connections_active"), std::string::npos);
  EXPECT_NE(response.body.find("mtdd_uptime_seconds"), std::string::npos);
  EXPECT_NE(response.body.find("mtdd_user_connections_active{user=\"alice\"}"),
            std::string::npos);
  EXPECT_EQ(response.body.find(secret), std::string::npos);
  EXPECT_EQ(response.body.find(kToken), std::string::npos);
  EXPECT_EQ(response.body.find("127.0.0.1"), std::string::npos);
  EXPECT_NE(response.body.find("version=\"build\\\"quoted\\nline\""),
            std::string::npos);

  // API request counting is exposed with bounded route templates, not raw paths.
  auto after = h.req("GET", "/metrics");
  EXPECT_NE(after.body.find(
                "mtdd_api_requests_total{route=\"/metrics\",method=\"GET\",status=\"200\"}"),
            std::string::npos);
  EXPECT_EQ(after.body.find("/v1/users/alice/secret"), std::string::npos);
}

TEST(HttpMetricsTest, RejectionsReasonsAreBoundedLabels) {
  Harness h;
  h.stats().connection_rejected(RejectReason::overload);
  h.stats().connection_rejected(RejectReason::auth_failed);
  h.stats().handshake(HandshakeResult::replay);
  auto response = h.req("GET", "/metrics");
  ASSERT_EQ(response.status, 200);
  EXPECT_NE(response.body.find(
                "mtdd_connections_rejected_total{reason=\"overload\"} 1"),
            std::string::npos);
  EXPECT_NE(response.body.find(
                "mtdd_handshakes_total{result=\"replay\"} 1"),
            std::string::npos);
  EXPECT_EQ(response.body.find("reason=\"raw-client-string\""), std::string::npos);
}

// ---------------------------------------------------------------------------
// HTTP: rate limiting, connection cap, lifecycle
// ---------------------------------------------------------------------------

TEST(HttpLimitsTest, PerSourceRateLimitRejectsWithoutBreakingServer) {
  HttpOptions options;
  options.rate_limit_per_second = 5.0;
  options.rate_limit_burst = 5.0;
  options.global_rate_limit_per_second = 1000.0;
  options.global_rate_limit_burst = 1000.0;
  Harness h({}, options);

  int ok = 0;
  int limited = 0;
  for (int i = 0; i < 10; ++i) {
    auto response = h.req("GET", "/v1/health");
    if (response.status == 200) ++ok;
    if (response.status == 429) ++limited;
    EXPECT_TRUE(response.status == 200 || response.status == 429)
        << response.status << " " << response.body;
  }
  EXPECT_GE(ok, 1);
  EXPECT_GE(limited, 1);
  auto after = h.req("GET", "/v1/health");
  EXPECT_TRUE(after.status == 200 || after.status == 429);
}

TEST(HttpLimitsTest, ConnectionCapPausesAcceptanceUntilCapacityReturns) {
  HttpOptions options;
  options.max_connections = 1;
  options.request_deadline = 5000ms;
  Harness h({}, options);

  // Occupy the only slot with a live keep-alive HTTP connection.
  int raw = connect_localhost(h.port(), 1000);
  ASSERT_GE(raw, 0);
  const std::string keep_alive =
      std::string("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ") +
      kToken + "\r\n\r\n";
  ASSERT_TRUE(send_all(raw, keep_alive, 1000));
  std::this_thread::sleep_for(150ms);

  // The cap pauses the listener, so this connection waits in the backlog and
  // never gets a response while the slot is occupied.
  auto queued = h.req("GET", "/v1/health", {}, kToken, {},
                      std::chrono::milliseconds(800));
  EXPECT_EQ(queued.status, 0) << queued.body;

  ::close(raw);
  std::this_thread::sleep_for(300ms);
  auto recovered = h.req("GET", "/v1/health", {}, kToken, {},
                         std::chrono::milliseconds(3000));
  EXPECT_EQ(recovered.status, 200) << recovered.body;
}

TEST(HttpLimitsTest, AcceptBurstRetainsNearCap) {
  HttpOptions options;
  options.max_connections = 4;
  options.request_deadline = 1000ms;
  Harness h({}, options);

  std::vector<int> clients;
  for (int i = 0; i < 24; ++i) {
    int fd = connect_localhost(h.port(), 300);
    if (fd >= 0) clients.push_back(fd);
  }
  std::this_thread::sleep_for(250ms);
  // Listener + at most the cap, with a small accept-batch allowance.
  EXPECT_LE(count_server_sockets(h.port()), 8u);

  for (int fd : clients) ::close(fd);
  bool healthy = false;
  const auto deadline = std::chrono::steady_clock::now() + 4000ms;
  while (std::chrono::steady_clock::now() < deadline) {
    auto response = h.req("GET", "/v1/health", {}, kToken, {},
                          std::chrono::milliseconds(500));
    if (response.status == 200) {
      healthy = true;
      break;
    }
    std::this_thread::sleep_for(50ms);
  }
  EXPECT_TRUE(healthy);
  EXPECT_LE(count_server_sockets(h.port()), 6u);
}

TEST(HttpLimitsTest, AbsolutePreRequestDeadlineReclaimsSlowloris) {
  HttpOptions options;
  options.max_connections = 2;
  options.request_deadline = 300ms;
  Harness h({}, options);

  std::vector<int> clients;
  const std::string partial = "GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\n";
  for (int i = 0; i < 8; ++i) {
    int fd = connect_localhost(h.port(), 1000);
    if (fd < 0) continue;
    clients.push_back(fd);
    ASSERT_TRUE(send_all(fd, partial, 1000));
    std::this_thread::sleep_for(20ms);
  }
  ASSERT_FALSE(clients.empty());

  std::size_t peak = 0;
  const auto deadline = std::chrono::steady_clock::now() + 1500ms;
  std::size_t next = 0;
  while (std::chrono::steady_clock::now() < deadline) {
    // One byte per interval keeps libevent's inactivity timer alive; only the
    // admission's absolute deadline may terminate these sockets.
    if (!clients.empty()) {
      const char byte = 'A';
      (void)::send(clients[next % clients.size()], &byte, 1, MSG_NOSIGNAL);
      ++next;
    }
    std::this_thread::sleep_for(100ms);
    peak = std::max(peak, count_server_sockets(h.port()));
  }
  EXPECT_LE(peak, 6u) << "server-side sockets must stay near the cap";

  for (int fd : clients) ::close(fd);

  bool healthy = false;
  const auto health_deadline = std::chrono::steady_clock::now() + 4000ms;
  while (std::chrono::steady_clock::now() < health_deadline) {
    auto response = h.req("GET", "/v1/health", {}, kToken, {},
                          std::chrono::milliseconds(500));
    if (response.status == 200) {
      healthy = true;
      break;
    }
    std::this_thread::sleep_for(50ms);
  }
  EXPECT_TRUE(healthy) << "authenticated health starved by slowloris";
  EXPECT_LE(count_server_sockets(h.port()), 6u);
}

TEST(HttpLimitsTest, EarlyEofBeforeFirstRequestDoesNotWedgeOrLeak) {
  HttpOptions options;
  options.max_connections = 2;
  options.request_deadline = 500ms;
  Harness h({}, options);

  for (int i = 0; i < 60; ++i) {
    int fd = connect_localhost(h.port(), 500);
    if (fd >= 0) ::close(fd);
  }

  bool healthy = false;
  const auto deadline = std::chrono::steady_clock::now() + 4000ms;
  while (std::chrono::steady_clock::now() < deadline) {
    auto response = h.req("GET", "/v1/health", {}, kToken, {},
                          std::chrono::milliseconds(500));
    if (response.status == 200) {
      healthy = true;
      break;
    }
    std::this_thread::sleep_for(50ms);
  }
  EXPECT_TRUE(healthy);
  EXPECT_LE(count_server_sockets(h.port()), 5u);
}

TEST(HttpLifecycleTest, StopWithActivePreRequestConnectionsJoinsSafely) {
  TempDir dir;
  auto store = open_store_or_throw(dir.file("users.json"));
  Statistics stats;
  HttpOptions options;
  options.bearer_token = kToken;
  options.max_connections = 8;
  options.request_deadline = 5000ms;
  ControlServer server(store, stats, options);
  ASSERT_TRUE(server.start().ok());

  std::vector<int> clients;
  for (int i = 0; i < 4; ++i) {
    int fd = connect_localhost(server.port(), 1000);
    if (fd >= 0) clients.push_back(fd);
  }
  std::this_thread::sleep_for(100ms);
  server.stop();
  EXPECT_FALSE(server.running());
  for (int fd : clients) ::close(fd);
}

TEST(HttpLifecycleTest, StopWithPendingInstallEventsIsSafe) {
  TempDir dir;
  auto store = open_store_or_throw(dir.file("users.json"));
  Statistics stats;
  HttpOptions options;
  options.bearer_token = kToken;
  options.max_connections = 8;
  options.request_deadline = 5000ms;

  // No sleep between connect and stop: the zero-time install event may still be
  // pending. stop() must cancel it before deleting the admission (ASan/LSan).
  for (int round = 0; round < 10; ++round) {
    ControlServer server(store, stats, options);
    auto started = server.start();
    ASSERT_TRUE(started.ok()) << started.error().message;
    std::vector<int> clients;
    for (int i = 0; i < 4; ++i) {
      int fd = connect_localhost(server.port(), 300);
      if (fd >= 0) clients.push_back(fd);
    }
    server.stop();
    EXPECT_FALSE(server.running());
    for (int fd : clients) ::close(fd);
  }
}

TEST(HttpLifecycleTest, StartStopIsIdempotentAndJoinsThread) {
  TempDir dir;
  auto store = open_store_or_throw(dir.file("users.json"));
  Statistics stats;
  HttpOptions options;
  options.bearer_token = kToken;
  ControlServer server(store, stats, options);
  auto started = server.start();
  ASSERT_TRUE(started.ok()) << started.error().message;
  EXPECT_TRUE(server.running());
  EXPECT_GT(started.value(), 0);
  auto again = server.start();
  EXPECT_FALSE(again.ok());
  EXPECT_EQ(again.error().code, ErrorCode::invalid_config);
  server.stop();
  EXPECT_FALSE(server.running());
  server.stop();
  EXPECT_EQ(server.port(), started.value());
}

TEST(HttpLifecycleTest, RejectsNonFiniteRateLimits) {
  TempDir dir;
  auto store = open_store_or_throw(dir.file("users.json"));
  Statistics stats;
  for (int variant = 0; variant < 4; ++variant) {
    HttpOptions options;
    options.bearer_token = kToken;
    const double inf = std::numeric_limits<double>::infinity();
    if (variant == 0) options.rate_limit_per_second = inf;
    if (variant == 1) options.rate_limit_burst = inf;
    if (variant == 2) options.global_rate_limit_per_second = inf;
    if (variant == 3) options.global_rate_limit_burst = inf;
    ControlServer server(store, stats, options);
    auto started = server.start();
    ASSERT_FALSE(started.ok()) << "variant " << variant;
    EXPECT_EQ(started.error().code, ErrorCode::invalid_config);
    EXPECT_FALSE(server.running());
  }
}

TEST(HttpLifecycleTest, EmptyTokenIsRejected) {
  TempDir dir;
  auto store = open_store_or_throw(dir.file("users.json"));
  Statistics stats;
  HttpOptions options;
  options.bearer_token.clear();
  ControlServer server(store, stats, options);
  auto started = server.start();
  ASSERT_FALSE(started.ok());
  EXPECT_EQ(started.error().code, ErrorCode::invalid_config);
  EXPECT_FALSE(server.running());
}

TEST(HttpLifecycleTest, ConcurrentRequestsAreSerializedSafely) {
  Harness h;
  std::atomic<int> ok{0};
  std::vector<std::thread> threads;
  for (int i = 0; i < 4; ++i) {
    threads.emplace_back([&] {
      for (int j = 0; j < 3; ++j) {
        auto response = h.req("GET", "/v1/status");
        if (response.status == 200) ok.fetch_add(1);
      }
    });
  }
  for (auto& thread : threads) thread.join();
  EXPECT_EQ(ok.load(), 12);
}

TEST(HttpSecurityHardeningTest, RejectsUnauthForbiddenAndRateLimitedWithConnectionClose) {
  HttpOptions options;
  options.rate_limit_per_second = 0.01;
  options.rate_limit_burst = 1.0;
  Harness h({}, options);

  const auto unauth = h.req("GET", "/v1/health", {}, "");
  ASSERT_EQ(unauth.status, 401);
  EXPECT_EQ(unauth.headers.count("connection"), 1u);
  EXPECT_EQ(ascii_lower(unauth.headers.at("connection")), "close");

  // Second request from same source hits 429 before auth and closes connection.
  const auto limited = h.req("GET", "/v1/health", {}, kToken);
  ASSERT_EQ(limited.status, 429);
  EXPECT_EQ(limited.headers.count("connection"), 1u);
  EXPECT_EQ(ascii_lower(limited.headers.at("connection")), "close");
}

TEST(HttpSecurityHardeningTest, AllowlistCheckedBeforeRateLimitAndReturnsConnectionClose) {
  HttpOptions options;
  options.allow_networks = {"203.0.113.0/24"};
  options.rate_limit_per_second = 0.01;
  options.rate_limit_burst = 1.0;
  options.global_rate_limit_per_second = 0.01;
  options.global_rate_limit_burst = 1.0;
  Harness h({}, options);

  for (int i = 0; i < 4; ++i) {
    const auto response = h.req("GET", "/v1/health");
    ASSERT_EQ(response.status, 403) << "attempt " << i << ": " << response.body;
    ASSERT_EQ(response.headers.count("connection"), 1u);
    EXPECT_EQ(ascii_lower(response.headers.at("connection")), "close");
  }
}

TEST(HttpSecurityHardeningTest, RejectsMalformedContentLengthHeaders) {
  Harness h;
  for (const std::string cl : {"-1", "10abc", "+5", "99999999999999999999999"}) {
    int fd = connect_localhost(h.port(), 1000);
    ASSERT_GE(fd, 0);
    const std::string raw =
        "POST /v1/users HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Authorization: Bearer " + std::string(kToken) + "\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + cl + "\r\n"
        "Connection: close\r\n\r\n";
    ASSERT_TRUE(send_all(fd, raw, 1000));
    std::string reply;
    char buf[512];
    const auto deadline = std::chrono::steady_clock::now() + 1000ms;
    while (std::chrono::steady_clock::now() < deadline) {
      pollfd pfd{fd, POLLIN, 0};
      if (::poll(&pfd, 1, 50) <= 0) continue;
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n <= 0) break;
      reply.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    EXPECT_TRUE(reply.find(" 400 ") != std::string::npos ||
                reply.find(" 413 ") != std::string::npos ||
                reply.empty())
        << "Content-Length: " << cl << " -> " << reply;
  }
}

TEST(HttpSecurityHardeningTest, MetricsHasNosniffAndPreconditionFailedHasEtag) {
  Harness h;
  const auto metrics = h.req("GET", "/metrics");
  ASSERT_EQ(metrics.status, 200);
  ASSERT_EQ(metrics.headers.count("x-content-type-options"), 1u);
  EXPECT_EQ(ascii_lower(metrics.headers.at("x-content-type-options")), "nosniff");

  const auto created = h.req("POST", "/v1/users", R"({"name":"alice"})");
  ASSERT_EQ(created.status, 201);
  const auto conflict = h.req("PATCH", "/v1/users/alice",
                              R"({"enabled":false})", kToken,
                              {{"If-Match", "\"999\""}});
  ASSERT_EQ(conflict.status, 412) << conflict.body;
  ASSERT_EQ(conflict.headers.count("etag"), 1u);
  EXPECT_EQ(conflict.headers.at("etag"), "\"1\"");
}

TEST(HttpSecurityHardeningTest, ConfigViewHookServesDynamicConfig) {
  std::atomic<int> version{1};
  HttpOptions options;
  options.config_view_hook = [&version] {
    return std::string(R"({"reload_version":)") + std::to_string(version.load()) + "}";
  };
  Harness h({}, options);
  auto first = h.req("GET", "/v1/config");
  ASSERT_EQ(first.status, 200);
  EXPECT_EQ(parse_json(first)["data"]["config"]["reload_version"], 1);
  version.store(2);
  auto second = h.req("GET", "/v1/config");
  ASSERT_EQ(second.status, 200);
  EXPECT_EQ(parse_json(second)["data"]["config"]["reload_version"], 2);
}

TEST(HttpSecurityHardeningTest, DevicesAndResetQuotaDoNotAllocateStatsForUntrackedUser) {
  // Seed "idle" directly in the store (as when loaded from users.json at startup)
  // so Statistics has no entry for it yet.
  Harness h;
  CreateUserRequest create;
  create.name = "idle";
  ASSERT_TRUE(h.store().create_user(create).ok());
  EXPECT_EQ(h.stats().find_user("idle"), nullptr);
  ASSERT_EQ(h.req("GET", "/v1/users/idle/devices").status, 200);
  EXPECT_EQ(h.stats().find_user("idle"), nullptr);
  ASSERT_EQ(h.req("POST", "/v1/users/idle/reset-quota", "{}").status, 200);
  EXPECT_EQ(h.stats().find_user("idle"), nullptr);
}

TEST(HttpLimitsTest, KeepAliveConnectionIsReclaimedOnStalledSecondRequest) {
  HttpOptions options;
  options.max_connections = 1;
  options.request_deadline = 300ms;
  Harness h({}, options);

  int raw = connect_localhost(h.port(), 1000);
  ASSERT_GE(raw, 0);
  const std::string first =
      std::string("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer ") +
      kToken + "\r\n\r\n";
  ASSERT_TRUE(send_all(raw, first, 1000));
  // Drain the 200 response then stall without sending a second request.
  char buf[512];
  pollfd pfd{raw, POLLIN, 0};
  ASSERT_GT(::poll(&pfd, 1, 1000), 0);
  ASSERT_GT(::recv(raw, buf, sizeof(buf), 0), 0);

  // After the re-armed per-request deadline expires, the server must close the
  // idle keep-alive slot so a fresh client succeeds without closing raw.
  std::this_thread::sleep_for(600ms);
  const auto fresh = h.req("GET", "/v1/health", {}, kToken, {}, 1500ms);
  EXPECT_EQ(fresh.status, 200) << fresh.body;
  ::close(raw);
}

}  // namespace
