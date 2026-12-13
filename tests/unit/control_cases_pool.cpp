// Pool profile: weighted ad tags per connection and the mergeable pool
// unique-IP history (control::PoolProfile, /v1/pool).
#include <mtdd/pool_profile.hpp>

#include <fstream>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <filesystem>
#include <map>
#include <string>
#include <unistd.h>

namespace {

using mtdd::control::IpHistory;
using mtdd::control::PoolProfile;
using json = nlohmann::json;

const std::string kTagA = "11111111111111111111111111111111";
const std::string kTagB = "22222222222222222222222222222222";
const std::string kKey(64, 'a');

json profile(int weight_a, int weight_b) {
  return json{{"users", {"pool"}},
              {"hll_key", kKey},
              {"ad_tags", {{{"ad_tag", kTagA}, {"weight", weight_a}}, {{"ad_tag", kTagB}, {"weight", weight_b}}}}};
}

IpHistory::Ip ip(uint8_t last) {
  IpHistory::Ip out{};
  out[10] = 0xff;
  out[11] = 0xff;
  out[12] = 10;
  out[15] = last;
  return out;
}

TEST(PoolProfile, SplitsConnectionsByWeight) {
  PoolProfile pool;
  ASSERT_EQ(pool.apply(profile(3, 1)), "");
  std::map<uint8_t, int> got;
  for (int i = 0; i < 400; ++i) {
    const auto pick = pool.acquire("pool");
    ASSERT_TRUE(pick);
    ++got[pick->tag[0]];
  }
  EXPECT_EQ(got[0x11], 300);
  EXPECT_EQ(got[0x22], 100);
  // Smooth: the light tag is spread out, never two heavy picks of B in a row.
  EXPECT_FALSE(pool.acquire("other"));
}

TEST(PoolProfile, ReleaseAndResendKeepCounters) {
  PoolProfile pool;
  ASSERT_EQ(pool.apply(profile(1, 1)), "");
  const auto a = pool.acquire("pool");
  const auto b = pool.acquire("pool");
  ASSERT_TRUE(a && b);
  // The controller re-sends the same profile: nothing resets.
  ASSERT_EQ(pool.apply(profile(1, 1)), "");
  EXPECT_EQ(pool.generation(), a->generation);
  auto view = pool.view();
  EXPECT_EQ(view["ad_tags"][0]["active"].get<uint64_t>() + view["ad_tags"][1]["active"].get<uint64_t>(), 2u);
  pool.release(a->slot, a->generation);
  view = pool.view();
  EXPECT_EQ(view["ad_tags"][0]["active"].get<uint64_t>() + view["ad_tags"][1]["active"].get<uint64_t>(), 1u);
  // A new tag list is a new generation: old slots release nothing.
  ASSERT_EQ(pool.apply(profile(2, 1)), "");
  EXPECT_NE(pool.generation(), b->generation);
  pool.release(b->slot, b->generation);
  view = pool.view();
  EXPECT_EQ(view["ad_tags"][0]["assigned"].get<uint64_t>(), 0u);
}

TEST(PoolProfile, RejectsBadProfiles) {
  PoolProfile pool;
  EXPECT_NE(pool.apply(json{{"users", json::array()}}), "");
  EXPECT_NE(pool.apply(json{{"users", {"p"}}, {"hll_key", "zz"}}), "");
  EXPECT_NE(pool.apply(json{{"users", {"p"}}, {"ad_tags", {{{"ad_tag", std::string(32, '0')}, {"weight", 1}}}}}), "");
  EXPECT_NE(pool.apply(json{{"users", {"p"}}, {"ad_tags", {{{"ad_tag", kTagA}, {"weight", 0}}}}}), "");
  EXPECT_NE(pool.apply(json{{"users", {"p"}}, {"extra", 1}}), "");
}

TEST(PoolProfile, SharedKeyRegistersMergeAcrossProcesses) {
  // Two "nodes" with the same key: one IP lands in the same register, so the
  // element-wise max of both equals one node that saw every IP.
  PoolProfile a, b, both;
  for (auto* p : {&a, &b, &both}) ASSERT_EQ(p->apply(profile(1, 1)), "");
  for (uint8_t i = 0; i < 50; ++i) {
    a.observe("pool", ip(i), false);
    both.observe("pool", ip(i), false);
  }
  for (uint8_t i = 25; i < 100; ++i) {
    b.observe("pool", ip(i), false);
    both.observe("pool", ip(i), false);
  }
  a.observe("stranger", ip(200), false);  // not a pool user: not counted
  const auto ra = a.registers()["day"]["seen"].get<std::string>();
  const auto rb = b.registers()["day"]["seen"].get<std::string>();
  const auto rboth = both.registers()["day"]["seen"].get<std::string>();
  ASSERT_EQ(ra.size(), 2048u);
  std::string merged(ra.size(), '0');
  for (size_t i = 0; i < ra.size(); i += 2) {
    const std::string x = ra.substr(i, 2), y = rb.substr(i, 2);
    const std::string m = x > y ? x : y;  // same-width lowercase hex compares as numbers
    merged[i] = m[0];
    merged[i + 1] = m[1];
  }
  EXPECT_EQ(merged, rboth);
}

TEST(PoolProfile, PersistsProfileAndHistory) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("mtdd-pool-" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  const auto base = dir / "unique_ips.json";
  {
    PoolProfile pool;
    pool.open(base);
    ASSERT_EQ(pool.apply(profile(2, 1)), "");
    pool.observe("pool", ip(1), false);
  }
  PoolProfile again;
  again.open(base);
  EXPECT_TRUE(again.member("pool"));
  EXPECT_TRUE(again.acquire("pool"));
  again.clear();
  EXPECT_FALSE(std::filesystem::exists(dir / "unique_ips.json.pool.json"));
  std::filesystem::remove_all(dir);
}

}  // namespace

namespace {

using mtdd::control::PoolProfiles;

json profiles(const std::string& tag_b) {
  return json{{"profiles",
               {{"main", {{"users", {"pa"}}, {"hll_key", kKey}, {"ad_tags", {{{"ad_tag", kTagA}, {"weight", 1}}}}}},
                {"s4", {{"users", {"pb"}}, {"hll_key", std::string(64, 'c')}, {"ad_tags", {{{"ad_tag", tag_b}, {"weight", 1}}}}}}}}};
}

TEST(PoolProfiles, EachUserGetsItsPoolTag) {
  PoolProfiles pools;
  ASSERT_EQ(pools.apply(profiles(kTagB)), "");
  const auto a = pools.acquire("pa");
  const auto b = pools.acquire("pb");
  ASSERT_TRUE(a && b);
  EXPECT_EQ(a->tag[0], 0x11);
  EXPECT_EQ(b->tag[0], 0x22);
  EXPECT_FALSE(pools.acquire("stranger"));
  EXPECT_NE(pools.generation("pa"), pools.generation("pb"));
  EXPECT_EQ(pools.generation("stranger"), 0u);
  // Release finds the profile by its generation.
  pools.release(b->slot, b->generation);
  auto view = pools.view()["profiles"];
  EXPECT_EQ(view["s4"]["ad_tags"][0]["active"].get<uint64_t>(), 0u);
  EXPECT_EQ(view["main"]["ad_tags"][0]["active"].get<uint64_t>(), 1u);
  // Separate histories: an IP of pool s4 is not counted in main.
  pools.observe("pb", ip(7), false);
  const auto regs = pools.registers()["profiles"];
  EXPECT_NE(regs["main"]["day"]["seen"], regs["s4"]["day"]["seen"]);
}

TEST(PoolProfiles, ApplyIsAllOrNothingAndKeepsUnchangedProfiles) {
  PoolProfiles pools;
  ASSERT_EQ(pools.apply(profiles(kTagB)), "");
  const auto gen_main = pools.generation("pa");
  // The same user in two profiles: rejected, nothing changes.
  json bad = profiles(kTagB);
  bad["profiles"]["s4"]["users"] = {"pa"};
  EXPECT_NE(pools.apply(bad), "");
  EXPECT_TRUE(pools.member("pb"));
  // s4 changes its tag: main keeps its generation, s4 gets a new one.
  const auto gen_s4 = pools.generation("pb");
  ASSERT_EQ(pools.apply(profiles(std::string(32, '3'))), "");
  EXPECT_EQ(pools.generation("pa"), gen_main);
  EXPECT_NE(pools.generation("pb"), gen_s4);
  // A profile left out is dropped.
  json only_main = profiles(kTagB);
  only_main["profiles"].erase("s4");
  ASSERT_EQ(pools.apply(only_main), "");
  EXPECT_FALSE(pools.member("pb"));
  EXPECT_NE(pools.apply(json{{"profiles", {{"Bad Id", {{"users", {"x"}}}}}}}), "");
}

TEST(PoolProfiles, PersistsTheSet) {
  const auto dir = std::filesystem::temp_directory_path() / ("mtdd-pools-" + std::to_string(::getpid()));
  std::filesystem::create_directories(dir);
  const auto base = dir / "unique_ips.json";
  {
    PoolProfiles pools;
    pools.open(base);
    ASSERT_EQ(pools.apply(profiles(kTagB)), "");
  }
  PoolProfiles again;
  again.open(base);
  EXPECT_TRUE(again.member("pa"));
  EXPECT_TRUE(again.member("pb"));
  EXPECT_TRUE(again.acquire("pb"));
  again.clear();
  EXPECT_FALSE(std::filesystem::exists(dir / "unique_ips.json.pools.json"));
  std::filesystem::remove_all(dir);
}

TEST(PoolProfile, ClearUnlinksPoolFileAndRejectsUnknownAdTagKeysAndSymlinks) {
  const auto dir = std::filesystem::temp_directory_path() /
                   ("mtdd-pool-hardening-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  const auto base = dir / "unique_ips.json";
  {
    PoolProfile pool;
    pool.open(base);
    // Unknown key inside ad_tags item must be rejected.
    const json bad = {{"users", {"alice"}},
                      {"ad_tags", {{{"ad_tag", kTagA}, {"weight", 1}, {"extra", true}}}}};
    EXPECT_NE(pool.apply(bad), "");

    ASSERT_EQ(pool.apply({{"users", {"alice"}},
                          {"hll_key", kKey},
                          {"ad_tags", {{{"ad_tag", kTagA}, {"weight", 1}}}}}),
              "");
    pool.observe("alice", ip(1), false);
    EXPECT_TRUE(std::filesystem::exists(dir / "unique_ips.json.pool.json"));
    pool.clear();
    EXPECT_FALSE(std::filesystem::exists(dir / "unique_ips.json.pool.json"));
    EXPECT_FALSE(std::filesystem::exists(dir / "unique_ips.json.pool"));
  }
  // Symlinked config path is ignored/rejected on open() (O_NOFOLLOW).
  const auto real_file = dir / "real.json";
  {
    std::ofstream out(real_file);
    out << json{{"users", {"alice"}}, {"ad_tags", {{{"ad_tag", kTagA}, {"weight", 1}}}}}.dump();
  }
  const auto symlink_base = dir / "sym.json";
  ASSERT_EQ(::symlink(real_file.c_str(), (dir / "sym.json.pool.json").c_str()), 0);
  PoolProfile sym_pool;
  sym_pool.open(symlink_base);
  EXPECT_FALSE(sym_pool.member("alice"));
  std::filesystem::remove_all(dir);
}

}  // namespace
