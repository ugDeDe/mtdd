// Revoked secrets: what the store remembers of deleted users and rotated
// secrets ("<users file>.revoked"), and the attempts the API reports.
#include "../support/control_fixture.hpp"

#include <sys/stat.h>

#include <fstream>

namespace {

using mtdd::control::RevokedReason;

constexpr const char* kAlice = "8561944064fc730cbfa4473562d8ec59";
constexpr const char* kBob = "0123456789abcdef0123456789abcdef";
constexpr const char* kAliceNew = "fedcba9876543210fedcba9876543210";

struct Clock {
  int64_t now{1'700'000'000};
};

StoreOptions clocked(Clock& clock) {
  StoreOptions options;
  options.clock = [&clock] { return clock.now; };
  return options;
}

UserStore open_store(const std::string& path, StoreOptions options) {
  auto opened = UserStore::open(path, std::move(options));
  if (!opened.ok()) throw std::runtime_error("store open: " + opened.error().message);
  return std::move(opened).value();
}

void create(UserStore& store, const std::string& name, const std::string& secret) {
  CreateUserRequest request;
  request.name = name;
  request.secret = secret;
  ASSERT_TRUE(store.create_user(request).ok()) << name;
}

bool exists(const std::string& path) {
  struct stat st {};
  return ::lstat(path.c_str(), &st) == 0;
}

TEST(RevokedSecrets, ExpireWithoutRestartOrUserEdits) {
  TempDir dir;
  Clock clock;
  auto options = clocked(clock);
  options.revoked_retention = std::chrono::seconds(60);
  auto store = open_store(dir.file("users.json"), options);
  create(store, "alice", kAlice);
  DeleteUserRequest remove;
  remove.name = "alice";
  ASSERT_TRUE(store.delete_user(remove).ok());
  auto before = store.snapshot();
  ASSERT_EQ(before->revoked.size(), 1U);
  store.expire_revoked();
  EXPECT_EQ(before, store.snapshot());
  clock.now += 61;
  store.expire_revoked();
  EXPECT_EQ(before->revision, store.snapshot()->revision);
  EXPECT_TRUE(store.snapshot()->revoked.empty());
  EXPECT_FALSE(exists(store.path() + ".revoked"));
}

TEST(RevokedSecrets, DeletedAndRotatedSecretsAreKeptNewestFirstAndSurviveARestart) {
  TempDir dir;
  Clock clock;
  const std::string path = dir.file("users.json");
  {
    auto store = open_store(path, clocked(clock));
    create(store, "alice", kAlice);
    create(store, "bob", kBob);
    EXPECT_TRUE(store.snapshot()->revoked.empty());
    EXPECT_FALSE(exists(path + ".revoked")) << "nothing revoked, no file";

    clock.now += 10;
    RotateSecretRequest rotate;
    rotate.name = "alice";
    rotate.secret = kAliceNew;
    ASSERT_TRUE(store.rotate_secret(rotate).ok());
    clock.now += 10;
    DeleteUserRequest remove;
    remove.name = "bob";
    ASSERT_TRUE(store.delete_user(remove).ok());
    // A disable keeps the user (and its secret) in the users file.
    UpdateUserRequest disable;
    disable.name = "alice";
    disable.enabled = false;
    ASSERT_TRUE(store.update_user(disable).ok());

    const auto snapshot = store.snapshot();
    ASSERT_EQ(snapshot->revoked.size(), 2U);
    EXPECT_EQ(snapshot->revoked[0].name, "bob");
    EXPECT_EQ(snapshot->revoked[0].secret_hex, kBob);
    EXPECT_EQ(snapshot->revoked[0].reason, RevokedReason::deleted);
    EXPECT_EQ(snapshot->revoked[0].revoked_at, clock.now);
    EXPECT_EQ(snapshot->revoked[1].name, "alice");
    EXPECT_EQ(snapshot->revoked[1].secret_hex, kAlice);
    EXPECT_EQ(snapshot->revoked[1].reason, RevokedReason::rotated);
    EXPECT_LT(snapshot->revoked[1].revision, snapshot->revoked[0].revision);

    struct stat st {};
    ASSERT_EQ(::stat((path + ".revoked").c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 0777, 0600U) << "it holds secrets, like the users file";
  }
  auto reopened = open_store(path, clocked(clock));
  const auto before = reopened.snapshot()->revoked;
  ASSERT_EQ(before.size(), 2U);
  EXPECT_EQ(before[0].name, "bob");
  EXPECT_EQ(before[1].name, "alice");

  // Recreating a deleted user with its old secret: no longer revoked.
  create(reopened, "bob", kBob);
  ASSERT_EQ(reopened.snapshot()->revoked.size(), 1U);
  EXPECT_EQ(reopened.snapshot()->revoked[0].name, "alice");
}

TEST(RevokedSecrets, RetentionAndCapDropTheOldest) {
  TempDir dir;
  Clock clock;
  const std::string path = dir.file("users.json");
  auto options = clocked(clock);
  options.revoked_retention = std::chrono::hours(24);
  options.max_revoked = 2;
  {
    auto store = open_store(path, options);
    for (int i = 0; i < 3; ++i) {
      create(store, "u" + std::to_string(i), std::string(31, 'a') + std::to_string(i + 1));
      clock.now += 60;
      DeleteUserRequest remove;
      remove.name = "u" + std::to_string(i);
      ASSERT_TRUE(store.delete_user(remove).ok());
    }
    const auto& revoked = store.snapshot()->revoked;
    ASSERT_EQ(revoked.size(), 2U) << "max_revoked";
    EXPECT_EQ(revoked[0].name, "u2");
    EXPECT_EQ(revoked[1].name, "u1");
  }
  clock.now += 24 * 3600 - 30;  // u1 is now past the retention, u2 is not
  {
    auto store = open_store(path, options);
    ASSERT_EQ(store.snapshot()->revoked.size(), 1U);
    EXPECT_EQ(store.snapshot()->revoked[0].name, "u2");
  }
  clock.now += 3600;
  {
    auto store = open_store(path, options);
    EXPECT_TRUE(store.snapshot()->revoked.empty());
  }
  EXPECT_FALSE(exists(path + ".revoked")) << "emptied, so removed";
}

TEST(RevokedSecrets, ZeroRetentionKeepsNoneAndRemovesTheFile) {
  TempDir dir;
  Clock clock;
  const std::string path = dir.file("users.json");
  {
    auto store = open_store(path, clocked(clock));
    create(store, "alice", kAlice);
    DeleteUserRequest remove;
    remove.name = "alice";
    ASSERT_TRUE(store.delete_user(remove).ok());
    ASSERT_TRUE(exists(path + ".revoked"));
  }
  auto options = clocked(clock);
  options.revoked_retention = std::chrono::seconds(0);
  auto store = open_store(path, options);
  EXPECT_TRUE(store.snapshot()->revoked.empty());
  EXPECT_FALSE(exists(path + ".revoked"));
  create(store, "bob", kBob);
  DeleteUserRequest remove;
  remove.name = "bob";
  ASSERT_TRUE(store.delete_user(remove).ok());
  EXPECT_TRUE(store.snapshot()->revoked.empty());
  EXPECT_FALSE(exists(path + ".revoked"));
}

TEST(RevokedSecrets, AnUnsafeOrMalformedFileReadsAsEmpty) {
  TempDir dir;
  Clock clock;
  const std::string path = dir.file("users.json");
  {
    auto store = open_store(path, clocked(clock));
    create(store, "alice", kAlice);
    create(store, "bob", kBob);
    DeleteUserRequest remove;
    remove.name = "bob";
    ASSERT_TRUE(store.delete_user(remove).ok());
  }
  const std::string sidecar = path + ".revoked";
  ASSERT_EQ(::chmod(sidecar.c_str(), 0644), 0);
  {
    auto store = open_store(path, clocked(clock));
    EXPECT_TRUE(store.snapshot()->revoked.empty()) << "readable by others: not trusted";
    EXPECT_EQ(store.snapshot()->users.size(), 1U) << "the users file itself is fine";
  }
  {
    std::ofstream out(sidecar, std::ios::trunc);
    out << R"({"version":1,"revoked":[{"name":"bob","secret":"nothex","reason":"deleted",)"
        << R"("revision":3,"revoked_at":1700000000},{"name":"carol","secret":")" << kBob
        << R"(","reason":"rotated","revision":4,"revoked_at":1700000000}]})";
  }
  ASSERT_EQ(::chmod(sidecar.c_str(), 0600), 0);
  auto store = open_store(path, clocked(clock));
  ASSERT_EQ(store.snapshot()->revoked.size(), 1U) << "the malformed entry is skipped";
  EXPECT_EQ(store.snapshot()->revoked[0].name, "carol");
  EXPECT_EQ(store.snapshot()->revoked[0].reason, RevokedReason::rotated);
}

TEST(RevokedSecrets, ApiListsWhoStillUsesARevokedSecret) {
  Harness h;
  ASSERT_EQ(h.req("POST", "/v1/users", make_user_body("bob", std::string(kBob))).status, 201);
  ASSERT_EQ(h.req("DELETE", "/v1/users/bob").status, 200);
  const auto revision = h.store().snapshot()->revoked.at(0).revision;
  h.stats().hello_revoked(RevokedReason::deleted, "bob", revision, 1'700'000'100);
  h.stats().hello_revoked(RevokedReason::deleted, "bob", revision, 1'700'000'200);
  h.stats().hello_revoked(RevokedReason::disabled, "carol", 7, 1'700'000'150);

  const auto response = h.req("GET", "/v1/stats/revoked");
  ASSERT_EQ(response.status, 200);
  const auto j = parse_json(response);
  const auto& data = j["data"];
  EXPECT_EQ(data["attempts_total"]["deleted"], 2);
  EXPECT_EQ(data["attempts_total"]["disabled"], 1);
  EXPECT_EQ(data["attempts_total"]["rotated"], 0);
  EXPECT_EQ(data["total"], 2);
  ASSERT_EQ(data["secrets"].size(), 2U);
  const auto& bob = data["secrets"][0];  // the latest attempt first
  EXPECT_EQ(bob["name"], "bob");
  EXPECT_EQ(bob["reason"], "deleted");
  EXPECT_EQ(bob["attempts"], 2);
  EXPECT_EQ(bob["last_attempt_at"], "2023-11-14T22:16:40Z");
  EXPECT_TRUE(bob["revoked_at"].is_string());
  EXPECT_FALSE(bob.contains("secret"));
  EXPECT_EQ(response.body.find(kBob), std::string::npos) << "never the secret";
  const auto& carol = data["secrets"][1];
  EXPECT_EQ(carol["name"], "carol");
  EXPECT_TRUE(carol["revoked_at"].is_null()) << "not in the store's list";

  const auto paged = parse_json(h.req("GET", "/v1/stats/revoked?limit=1&offset=1"));
  ASSERT_EQ(paged["data"]["secrets"].size(), 1U);
  EXPECT_EQ(paged["data"]["secrets"][0]["name"], "carol");
  EXPECT_EQ(h.req("GET", "/v1/stats/revoked?limit=0").status, 400);
  EXPECT_EQ(h.req("POST", "/v1/stats/revoked").status, 405);
  const auto metrics = h.stats().prometheus_text();
  EXPECT_NE(metrics.find("mtdd_handshake_revoked_total{reason=\"deleted\"} 2\n"),
            std::string::npos);
}

}  // namespace
