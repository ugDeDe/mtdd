// Pool profile: weighted ad tags per connection and a mergeable unique-IP
// history of the pool users. See include/mtdd/pool_profile.hpp.
#include <mtdd/pool_profile.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <fstream>
#include <sstream>
#include <utility>

namespace mtdd::control {
namespace {

using json = nlohmann::json;

int hex_digit(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

template <size_t N>
bool parse_hex(const std::string& text, std::array<uint8_t, N>& out) {
  if (text.size() != N * 2) return false;
  for (size_t i = 0; i < N; ++i) {
    const int high = hex_digit(text[2 * i]);
    const int low = hex_digit(text[2 * i + 1]);
    if (high < 0 || low < 0) return false;
    out[i] = static_cast<uint8_t>((high << 4) | low);
  }
  return true;
}

template <size_t N>
std::string to_hex(const std::array<uint8_t, N>& data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out(N * 2, '\0');
  for (size_t i = 0; i < N; ++i) {
    out[2 * i] = kHex[data[i] >> 4];
    out[2 * i + 1] = kHex[data[i] & 0x0f];
  }
  return out;
}

std::filesystem::path with_suffix(const std::filesystem::path& base, const char* suffix) {
  return std::filesystem::path(base.string() + suffix);
}

}  // namespace

PoolProfile::PoolProfile(std::atomic<std::uint64_t>* generations)
    : generations_(generations != nullptr ? generations : &own_generations_), generation_(++*generations_) {}

void PoolProfile::open(const std::filesystem::path& base) {
  std::lock_guard lock(mutex_);
  base_ = base;
  if (base_.empty()) return;
  std::ifstream in(with_suffix(base_, ".pool.json"));
  if (!in) return;
  std::stringstream text;
  text << in.rdbuf();
  const json body = json::parse(text.str(), nullptr, false);
  if (body.is_discarded() || !body.is_object()) return;
  try {
    (void)apply_locked(body, false);
  } catch (...) {
    // A broken saved profile is dropped: the controller re-applies it.
  }
}

std::string PoolProfile::apply(const json& body) {
  std::lock_guard lock(mutex_);
  return apply_locked(body, true);
}

std::string PoolProfile::apply_locked(const json& body, bool persist) {
  if (!body.is_object()) return "body must be a JSON object";
  for (auto it = body.begin(); it != body.end(); ++it) {
    if (it.key() != "users" && it.key() != "hll_key" && it.key() != "ad_tags") {
      return "unknown field '" + it.key() + "'";
    }
  }
  std::unordered_set<std::string> users;
  const auto u = body.find("users");
  if (u == body.end() || !u->is_array() || u->empty()) return "users must be a non-empty array";
  if (u->size() > kMaxUsers) return "too many users";
  for (const auto& name : *u) {
    if (!name.is_string() || name.get<std::string>().empty()) return "users must be non-empty strings";
    users.insert(name.get<std::string>());
  }
  std::optional<std::array<uint8_t, 32>> key;
  if (const auto k = body.find("hll_key"); k != body.end() && !k->is_null()) {
    std::array<uint8_t, 32> parsed{};
    if (!k->is_string() || !parse_hex(k->get<std::string>(), parsed)) {
      return "hll_key must be 64 hexadecimal characters";
    }
    key = parsed;
  }
  std::vector<Tag> tags;
  if (const auto t = body.find("ad_tags"); t != body.end() && !t->is_null()) {
    if (!t->is_array()) return "ad_tags must be an array";
    if (t->size() > kMaxTags) return "too many ad_tags";
    for (const auto& item : *t) {
      if (!item.is_object()) return "ad_tags items must be objects";
      Tag tag;
      const auto hex = item.find("ad_tag");
      bool nonzero = false;
      if (hex == item.end() || !hex->is_string() || !parse_hex(hex->get<std::string>(), tag.bytes)) {
        return "ad_tag must be 32 hexadecimal characters";
      }
      for (const auto b : tag.bytes) nonzero = nonzero || b != 0;
      if (!nonzero) return "ad_tag must not be all zero";
      const auto w = item.find("weight");
      if (w == item.end() || !w->is_number_integer() || w->get<int64_t>() <= 0 ||
          w->get<int64_t>() > static_cast<int64_t>(kMaxWeight)) {
        return "weight must be an integer 1.." + std::to_string(kMaxWeight);
      }
      tag.weight = static_cast<uint32_t>(w->get<int64_t>());
      tags.push_back(tag);
    }
  }

  // History: a new key (or none before) restarts it; the same key keeps it.
  if (key != key_) {
    history_.reset();
    if (key) {
      history_ = std::make_shared<IpHistory>(
          base_.empty() ? std::filesystem::path{} : with_suffix(base_, ".pool"), *key);
    }
  }
  const bool key_changed = key != key_;
  const bool users_changed = users != users_;
  // The controller re-sends the profile periodically: the same tag list keeps
  // the round-robin state and counters. A new list starts a new generation;
  // connections holding a slot of the old one release nothing.
  bool same_tags = tags.size() == tags_.size();
  for (size_t i = 0; same_tags && i < tags.size(); ++i) {
    same_tags = tags[i].bytes == tags_[i].bytes && tags[i].weight == tags_[i].weight;
  }
  key_ = key;
  users_ = std::move(users);
  if (!same_tags) {
    tags_ = std::move(tags);
    generation_ = ++*generations_;
  }
  if (persist && (key_changed || users_changed || !same_tags)) persist_locked();
  return {};
}

void PoolProfile::clear() {
  std::lock_guard lock(mutex_);
  users_.clear();
  tags_.clear();
  key_.reset();
  history_.reset();
  generation_ = ++*generations_;
  if (!base_.empty()) {
    std::error_code ignored;
    std::filesystem::remove(with_suffix(base_, ".pool.json"), ignored);
  }
}

void PoolProfile::persist_locked() const {
  if (base_.empty()) return;
  json body;
  body["users"] = json::array();
  for (const auto& name : users_) body["users"].push_back(name);
  body["hll_key"] = key_ ? json(to_hex(*key_)) : json(nullptr);
  body["ad_tags"] = json::array();
  for (const auto& tag : tags_) body["ad_tags"].push_back({{"ad_tag", to_hex(tag.bytes)}, {"weight", tag.weight}});
  // Owner-only: the file holds the pool's HMAC key.
  const auto path = with_suffix(base_, ".pool.json");
  const auto tmp = with_suffix(base_, ".pool.json.tmp");
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd < 0) return;
  const std::string text = body.dump();
  size_t offset = 0;
  bool ok = true;
  while (offset < text.size()) {
    const ssize_t n = ::write(fd, text.data() + offset, text.size() - offset);
    if (n <= 0) {
      ok = false;
      break;
    }
    offset += static_cast<size_t>(n);
  }
  ok = ::fsync(fd) == 0 && ok;
  ::close(fd);
  if (!ok || ::rename(tmp.c_str(), path.c_str()) != 0) {
    std::error_code ignored;
    std::filesystem::remove(tmp, ignored);
  }
}

bool PoolProfile::member(std::string_view user) const {
  std::lock_guard lock(mutex_);
  return users_.find(std::string(user)) != users_.end();
}

std::optional<PoolProfile::Pick> PoolProfile::acquire(std::string_view user) {
  std::lock_guard lock(mutex_);
  if (tags_.empty() || users_.find(std::string(user)) == users_.end()) return std::nullopt;
  // Smooth weighted round-robin (nginx): every tag gains its weight, the
  // largest current wins and pays back the total.
  int64_t total = 0;
  size_t best = 0;
  for (size_t i = 0; i < tags_.size(); ++i) {
    tags_[i].current += tags_[i].weight;
    total += tags_[i].weight;
    if (tags_[i].current > tags_[best].current) best = i;
  }
  Tag& chosen = tags_[best];
  chosen.current -= total;
  ++chosen.assigned;
  ++chosen.active;
  return Pick{chosen.bytes, static_cast<uint32_t>(best), generation_};
}

void PoolProfile::release(uint32_t slot, uint64_t generation) noexcept {
  std::lock_guard lock(mutex_);
  if (generation != generation_ || slot >= tags_.size()) return;
  if (tags_[slot].active > 0) --tags_[slot].active;
}

uint64_t PoolProfile::generation() const noexcept {
  std::lock_guard lock(mutex_);
  return generation_;
}

void PoolProfile::observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept {
  std::shared_ptr<IpHistory> history;
  {
    std::lock_guard lock(mutex_);
    if (!history_ || users_.find(std::string(user)) == users_.end()) return;
    history = history_;
  }
  try {
    (void)(active ? history->observe_active(ip) : history->observe(ip));
  } catch (...) {
  }
}

bool PoolProfile::rotate(int64_t unix_seconds) noexcept {
  std::shared_ptr<IpHistory> history;
  {
    std::lock_guard lock(mutex_);
    history = history_;
  }
  if (!history) return false;
  try {
    return history->rotate(unix_seconds);
  } catch (...) {
    return false;
  }
}

json PoolProfile::view() const {
  std::lock_guard lock(mutex_);
  json out;
  out["users"] = json::array();
  for (const auto& name : users_) out["users"].push_back(name);
  out["ad_tags"] = json::array();
  for (const auto& tag : tags_) {
    out["ad_tags"].push_back({{"ad_tag", to_hex(tag.bytes)}, {"weight", tag.weight},
                              {"assigned", tag.assigned}, {"active", tag.active}});
  }
  out["hll_key_set"] = key_.has_value();
  if (history_) {
    const auto s = history_->snapshot();
    out["hll"] = {{"hour", s.hour}, {"day", s.day}, {"week", s.week},
                  {"hour_active", s.hour_active}, {"day_active", s.day_active},
                  {"week_active", s.week_active}};
  } else {
    out["hll"] = nullptr;
  }
  return out;
}

json PoolProfile::registers() const {
  std::shared_ptr<IpHistory> history;
  {
    std::lock_guard lock(mutex_);
    history = history_;
  }
  if (!history) return nullptr;
  const auto r = history->registers();
  return json{
      {"registers", IpHistoryRegisters::kCount},
      {"hour", {{"started_at", r.hour_started_at}, {"seen", to_hex(r.hour)}, {"active", to_hex(r.hour_active)}}},
      {"day", {{"started_at", r.day_started_at}, {"seen", to_hex(r.day)}, {"active", to_hex(r.day_active)}}},
      {"week", {{"started_at", r.week_started_at}, {"seen", to_hex(r.week)}, {"active", to_hex(r.week_active)}}},
  };
}

// ---------- PoolProfiles ----------

namespace {

bool valid_profile_id(const std::string& id) {
  if (id.empty() || id.size() > 32) return false;
  for (const char c : id) {
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
  }
  return true;
}

std::filesystem::path profile_base(const std::filesystem::path& base, const std::string& id) {
  return base.empty() ? std::filesystem::path{} : std::filesystem::path(base.string() + ".p-" + id);
}

}  // namespace

void PoolProfiles::open(const std::filesystem::path& base) {
  std::lock_guard lock(mutex_);
  base_ = base;
  if (base_.empty()) return;
  std::ifstream in(with_suffix(base_, ".pools.json"));
  if (!in) return;
  std::stringstream text;
  text << in.rdbuf();
  const json ids = json::parse(text.str(), nullptr, false);
  if (!ids.is_array()) return;
  for (const auto& item : ids) {
    if (!item.is_string() || !valid_profile_id(item.get<std::string>())) continue;
    const std::string id = item.get<std::string>();
    auto profile = std::make_shared<PoolProfile>(&generations_);
    profile->open(profile_base(base_, id));
    profiles_[id] = profile;
  }
  owner_.clear();
  for (const auto& [id, profile] : profiles_) {
    const json view = profile->view();  // the loop must not iterate a temporary
    for (const auto& user : view["users"]) owner_[user.get<std::string>()] = id;
  }
}

std::string PoolProfiles::apply(const json& body) {
  if (!body.is_object()) return "body must be a JSON object";
  for (auto it = body.begin(); it != body.end(); ++it) {
    if (it.key() != "profiles") return "unknown field '" + it.key() + "'";
  }
  const auto p = body.find("profiles");
  if (p == body.end() || !p->is_object()) return "profiles must be an object";
  if (p->size() > kMaxProfiles) return "too many profiles";
  // Validate everything first: a bad profile changes nothing.
  std::unordered_map<std::string, std::string> owner;
  for (auto it = p->begin(); it != p->end(); ++it) {
    if (!valid_profile_id(it.key())) return "profile id '" + it.key() + "' must be 1..32 of a-z, 0-9, -, _";
    PoolProfile probe;
    if (const auto error = probe.apply(it.value()); !error.empty()) return it.key() + ": " + error;
    for (const auto& user : it.value()["users"]) {
      const std::string name = user.get<std::string>();
      if (const auto o = owner.find(name); o != owner.end()) {
        return "user '" + name + "' is in profiles " + o->second + " and " + it.key();
      }
      owner[name] = it.key();
    }
  }
  std::lock_guard lock(mutex_);
  for (auto it = profiles_.begin(); it != profiles_.end();) {
    if (p->find(it->first) == p->end()) {
      it->second->clear();
      it = profiles_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = p->begin(); it != p->end(); ++it) {
    auto& profile = profiles_[it.key()];
    if (!profile) {
      profile = std::make_shared<PoolProfile>(&generations_);
      profile->open(profile_base(base_, it.key()));
    }
    (void)profile->apply(it.value());
  }
  owner_ = std::move(owner);
  persist_locked();
  return {};
}

void PoolProfiles::clear() {
  std::lock_guard lock(mutex_);
  for (auto& [id, profile] : profiles_) profile->clear();
  profiles_.clear();
  owner_.clear();
  if (!base_.empty()) {
    std::error_code ignored;
    std::filesystem::remove(with_suffix(base_, ".pools.json"), ignored);
  }
}

void PoolProfiles::persist_locked() const {
  if (base_.empty()) return;
  json ids = json::array();
  for (const auto& [id, profile] : profiles_) ids.push_back(id);
  const auto path = with_suffix(base_, ".pools.json");
  const auto tmp = with_suffix(base_, ".pools.json.tmp");
  {
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) return;
    out << ids.dump();
    if (!out) return;
  }
  std::error_code ignored;
  std::filesystem::rename(tmp, path, ignored);
}

std::shared_ptr<PoolProfile> PoolProfiles::of(std::string_view user) const {
  std::lock_guard lock(mutex_);
  const auto o = owner_.find(std::string(user));
  if (o == owner_.end()) return nullptr;
  const auto p = profiles_.find(o->second);
  return p == profiles_.end() ? nullptr : p->second;
}

bool PoolProfiles::member(std::string_view user) const { return of(user) != nullptr; }

std::optional<PoolProfiles::Pick> PoolProfiles::acquire(std::string_view user) {
  const auto profile = of(user);
  return profile ? profile->acquire(user) : std::nullopt;
}

void PoolProfiles::release(uint32_t slot, uint64_t generation) noexcept {
  std::vector<std::shared_ptr<PoolProfile>> all;
  try {
    std::lock_guard lock(mutex_);
    for (const auto& [id, profile] : profiles_) all.push_back(profile);
  } catch (...) {
    return;
  }
  for (const auto& profile : all) {
    if (profile->generation() == generation) {
      profile->release(slot, generation);
      return;
    }
  }
}

uint64_t PoolProfiles::generation(std::string_view user) const noexcept {
  try {
    const auto profile = of(user);
    return profile ? profile->generation() : 0;
  } catch (...) {
    return 0;
  }
}

void PoolProfiles::observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept {
  try {
    if (const auto profile = of(user)) profile->observe(user, ip, active);
  } catch (...) {
  }
}

bool PoolProfiles::rotate(int64_t unix_seconds) noexcept {
  std::vector<std::shared_ptr<PoolProfile>> all;
  try {
    std::lock_guard lock(mutex_);
    for (const auto& [id, profile] : profiles_) all.push_back(profile);
  } catch (...) {
    return false;
  }
  bool any = false;
  for (const auto& profile : all) any = profile->rotate(unix_seconds) || any;
  return any;
}

json PoolProfiles::view() const {
  std::lock_guard lock(mutex_);
  json out = json::object();
  for (const auto& [id, profile] : profiles_) out[id] = profile->view();
  return json{{"profiles", std::move(out)}};
}

json PoolProfiles::registers() const {
  std::lock_guard lock(mutex_);
  json out = json::object();
  for (const auto& [id, profile] : profiles_) {
    json r = profile->registers();
    if (!r.is_null()) out[id] = std::move(r);
  }
  return json{{"profiles", std::move(out)}};
}

}  // namespace mtdd::control
