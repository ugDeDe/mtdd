// Pool profile: weighted ad tags per connection and a mergeable unique-IP
// history of the pool users. See include/mtdd/pool_profile.hpp.
#include <mtdd/pool_profile.hpp>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <utility>

namespace mtdd::control {
namespace {

using json = nlohmann::json;

constexpr uint64_t kMaxPoolFileBytes = 1024ull * 1024;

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

bool read_regular_file(const std::filesystem::path& path, std::string& out) {
  out.clear();
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return false;
  struct FdGuard {
    int fd;
    ~FdGuard() {
      if (fd >= 0) ::close(fd);
    }
  } guard{fd};
  struct stat st {};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
  if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > kMaxPoolFileBytes) return false;
  out.reserve(static_cast<size_t>(st.st_size));
  std::array<char, 4096> chunk{};
  while (true) {
    const ssize_t got = ::read(fd, chunk.data(), chunk.size());
    if (got == 0) break;
    if (got < 0) {
      if (errno == EINTR) continue;
      out.clear();
      return false;
    }
    if (out.size() + static_cast<size_t>(got) > kMaxPoolFileBytes) {
      out.clear();
      return false;
    }
    out.append(chunk.data(), static_cast<size_t>(got));
  }
  return true;
}

bool write_all(int fd, std::string_view data) {
  size_t offset = 0;
  while (offset < data.size()) {
    const ssize_t n = ::write(fd, data.data() + offset, data.size() - offset);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (n == 0) return false;
    offset += static_cast<size_t>(n);
  }
  return true;
}

bool write_atomic_private(const std::filesystem::path& path, std::string_view text) {
  const std::filesystem::path directory =
      path.parent_path().empty() ? std::filesystem::path(".") : path.parent_path();
  const std::string base = path.filename().string();
  if (base.empty()) return false;
  struct stat target {};
  if (::lstat(path.c_str(), &target) == 0) {
    if (S_ISLNK(target.st_mode) || !S_ISREG(target.st_mode)) return false;
  } else if (errno != ENOENT) {
    return false;
  }
  static std::atomic<uint64_t> sequence{0};
  std::string temp_path;
  int fd = -1;
  for (int attempt = 0; attempt < 8; ++attempt) {
    temp_path =
        (directory / ("." + base + ".tmp." + std::to_string(::getpid()) + "." +
                      std::to_string(sequence.fetch_add(1, std::memory_order_relaxed))))
            .string();
    fd = ::open(temp_path.c_str(),
                O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                static_cast<mode_t>(0600));
    if (fd >= 0) break;
    if (errno != EEXIST) return false;
  }
  if (fd < 0) return false;
  bool ok = ::fchmod(fd, static_cast<mode_t>(0600)) == 0;
  ok = ok && write_all(fd, text);
  ok = ok && ::fsync(fd) == 0;
  ::close(fd);
  if (!ok) {
    ::unlink(temp_path.c_str());
    return false;
  }
  if (::rename(temp_path.c_str(), path.c_str()) != 0) {
    ::unlink(temp_path.c_str());
    return false;
  }
  const int dir_fd =
      ::open(directory.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (dir_fd < 0) return false;
  const bool synced = ::fsync(dir_fd) == 0;
  ::close(dir_fd);
  return synced;
}

}  // namespace

PoolProfile::PoolProfile(std::atomic<std::uint64_t>* generations)
    : generations_(generations != nullptr ? generations : &own_generations_),
      generation_(++*generations_) {}

std::string PoolProfile::validate_body(
    const json& body,
    std::unordered_set<std::string, detail::PoolStringHash, detail::PoolStringEqual>& users,
    std::optional<std::array<uint8_t, 32>>& key,
    std::vector<Tag>& tags) {
  users.clear();
  key.reset();
  tags.clear();
  if (!body.is_object()) return "body must be a JSON object";
  for (auto it = body.begin(); it != body.end(); ++it) {
    if (it.key() != "users" && it.key() != "hll_key" && it.key() != "ad_tags") {
      return "unknown field '" + it.key() + "'";
    }
  }
  const auto u = body.find("users");
  if (u == body.end() || !u->is_array() || u->empty()) return "users must be a non-empty array";
  if (u->size() > kMaxUsers) return "too many users";
  for (const auto& name : *u) {
    if (!name.is_string()) return "users must be non-empty strings";
    std::string value = name.get<std::string>();
    if (value.empty() || value.find('\0') != std::string::npos) {
      return "users must be non-empty strings";
    }
    users.insert(std::move(value));
  }
  if (const auto k = body.find("hll_key"); k != body.end() && !k->is_null()) {
    std::array<uint8_t, 32> parsed{};
    if (!k->is_string() || !parse_hex(k->get<std::string>(), parsed)) {
      return "hll_key must be 64 hexadecimal characters";
    }
    key = parsed;
  }
  if (const auto t = body.find("ad_tags"); t != body.end() && !t->is_null()) {
    if (!t->is_array()) return "ad_tags must be an array";
    if (t->size() > kMaxTags) return "too many ad_tags";
    for (const auto& item : *t) {
      if (!item.is_object()) return "ad_tags items must be objects";
      for (auto it = item.begin(); it != item.end(); ++it) {
        if (it.key() != "ad_tag" && it.key() != "weight") {
          return "unknown ad_tags field '" + it.key() + "'";
        }
      }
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
  return {};
}

void PoolProfile::open(const std::filesystem::path& base) {
  std::lock_guard io_lock(io_mutex_);
  {
    std::lock_guard lock(mutex_);
    base_ = base;
  }
  if (base.empty()) return;
  std::string text;
  if (!read_regular_file(with_suffix(base, ".pool.json"), text)) return;
  const json body = json::parse(text, nullptr, false);
  if (body.is_discarded() || !body.is_object()) return;
  try {
    (void)apply_impl(body, false);
  } catch (...) {
    // A broken saved profile is dropped: the controller re-applies it.
  }
}

std::string PoolProfile::apply(const json& body) {
  std::lock_guard io_lock(io_mutex_);
  return apply_impl(body, true);
}

std::string PoolProfile::apply_impl(const json& body, bool persist) {
  std::unordered_set<std::string, detail::PoolStringHash, detail::PoolStringEqual> users;
  std::optional<std::array<uint8_t, 32>> key;
  std::vector<Tag> tags;
  if (auto error = validate_body(body, users, key, tags); !error.empty()) {
    return error;
  }

  std::filesystem::path base;
  bool key_changed = false;
  std::shared_ptr<IpHistory> old_history;
  {
    std::lock_guard lock(mutex_);
    base = base_;
    key_changed = (key != key_);
    if (key_changed) {
      // Detach the previous history before destroying it outside mutex_, so
      // its background thread and final checkpoint finish before a new
      // IpHistory opens the same .pool path.
      old_history = std::move(history_);
      key_.reset();
    }
  }
  old_history.reset();

  std::shared_ptr<IpHistory> new_history;
  if (key_changed && key) {
    new_history = std::make_shared<IpHistory>(
        base.empty() ? std::filesystem::path{} : with_suffix(base, ".pool"), *key);
  }

  std::string persist_text;
  {
    std::lock_guard lock(mutex_);
    const bool users_changed = (users != users_);
    // The controller re-sends the profile periodically: the same tag list keeps
    // the round-robin state and counters. A new list starts a new generation;
    // connections holding a slot of the old one release nothing.
    bool same_tags = tags.size() == tags_.size();
    for (size_t i = 0; same_tags && i < tags.size(); ++i) {
      same_tags = tags[i].bytes == tags_[i].bytes && tags[i].weight == tags_[i].weight;
    }
    if (key_changed) {
      history_ = std::move(new_history);
      key_ = key;
    }
    users_ = std::move(users);
    if (!same_tags) {
      tags_ = std::move(tags);
      generation_.store(++*generations_, std::memory_order_release);
    }
    if (persist && !base_.empty() && (key_changed || users_changed || !same_tags)) {
      json out;
      out["users"] = json::array();
      for (const auto& name : users_) out["users"].push_back(name);
      out["hll_key"] = key_ ? json(to_hex(*key_)) : json(nullptr);
      out["ad_tags"] = json::array();
      for (const auto& tag : tags_) {
        out["ad_tags"].push_back({{"ad_tag", to_hex(tag.bytes)}, {"weight", tag.weight}});
      }
      persist_text = out.dump();
    }
  }
  if (!persist_text.empty()) {
    (void)write_atomic_private(with_suffix(base, ".pool.json"), persist_text);
  }
  return {};
}

void PoolProfile::clear() {
  std::lock_guard io_lock(io_mutex_);
  std::shared_ptr<IpHistory> old_history;
  std::filesystem::path base;
  {
    std::lock_guard lock(mutex_);
    users_.clear();
    tags_.clear();
    key_.reset();
    old_history = std::move(history_);
    generation_.store(++*generations_, std::memory_order_release);
    base = base_;
  }
  // Destroy history outside mutex_ and before unlinking .pool so its final
  // destructor flush finishes first and never recreates the removed file.
  old_history.reset();
  if (!base.empty()) {
    std::error_code ignored;
    std::filesystem::remove(with_suffix(base, ".pool.json"), ignored);
    std::filesystem::remove(with_suffix(base, ".pool"), ignored);
  }
}

bool PoolProfile::member(std::string_view user) const {
  std::lock_guard lock(mutex_);
  return users_.find(user) != users_.end();
}

std::optional<PoolProfile::Pick> PoolProfile::acquire(std::string_view user) {
  std::lock_guard lock(mutex_);
  if (tags_.empty() || users_.find(user) == users_.end()) return std::nullopt;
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
  return Pick{chosen.bytes, static_cast<uint32_t>(best),
              generation_.load(std::memory_order_relaxed)};
}

void PoolProfile::release(uint32_t slot, uint64_t generation) noexcept {
  std::lock_guard lock(mutex_);
  if (generation != generation_.load(std::memory_order_relaxed) ||
      slot >= tags_.size()) {
    return;
  }
  if (tags_[slot].active > 0) --tags_[slot].active;
}

uint64_t PoolProfile::generation() const noexcept {
  return generation_.load(std::memory_order_acquire);
}

void PoolProfile::observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept {
  std::shared_ptr<IpHistory> history;
  {
    std::lock_guard lock(mutex_);
    if (!history_ || users_.find(user) == users_.end()) return;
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
  std::vector<std::string> users_copy;
  std::vector<Tag> tags_copy;
  bool key_set = false;
  std::shared_ptr<IpHistory> history;
  {
    std::lock_guard lock(mutex_);
    users_copy.assign(users_.begin(), users_.end());
    tags_copy = tags_;
    key_set = key_.has_value();
    history = history_;
  }
  json out;
  out["users"] = json::array();
  for (const auto& name : users_copy) out["users"].push_back(name);
  out["ad_tags"] = json::array();
  for (const auto& tag : tags_copy) {
    out["ad_tags"].push_back({{"ad_tag", to_hex(tag.bytes)}, {"weight", tag.weight},
                              {"assigned", tag.assigned}, {"active", tag.active}});
  }
  out["hll_key_set"] = key_set;
  if (history) {
    const auto s = history->snapshot();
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
  std::lock_guard io_lock(io_mutex_);
  {
    std::lock_guard lock(mutex_);
    base_ = base;
  }
  if (base.empty()) return;
  std::string text;
  if (!read_regular_file(with_suffix(base, ".pools.json"), text)) return;
  const json ids = json::parse(text, nullptr, false);
  if (!ids.is_array()) return;

  std::map<std::string, std::shared_ptr<PoolProfile>> loaded;
  std::unordered_map<std::string, std::string, detail::PoolStringHash, detail::PoolStringEqual> loaded_owner;
  for (const auto& item : ids) {
    if (!item.is_string() || !valid_profile_id(item.get<std::string>())) continue;
    const std::string id = item.get<std::string>();
    auto profile = std::make_shared<PoolProfile>(&generations_);
    profile->open(profile_base(base, id));
    loaded[id] = profile;
  }
  for (const auto& [id, profile] : loaded) {
    const json view = profile->view();  // the loop must not iterate a temporary
    for (const auto& user : view["users"]) loaded_owner[user.get<std::string>()] = id;
  }

  std::map<std::string, std::shared_ptr<PoolProfile>> old_profiles;
  {
    std::lock_guard lock(mutex_);
    old_profiles = std::move(profiles_);
    profiles_ = std::move(loaded);
    owner_ = std::move(loaded_owner);
    active_.store(!profiles_.empty(), std::memory_order_release);
  }
  // Destroy old profiles (and their IpHistory threads) outside mutex_.
  old_profiles.clear();
}

std::string PoolProfiles::apply(const json& body) {
  if (!body.is_object()) return "body must be a JSON object";
  for (auto it = body.begin(); it != body.end(); ++it) {
    if (it.key() != "profiles") return "unknown field '" + it.key() + "'";
  }
  const auto p = body.find("profiles");
  if (p == body.end() || !p->is_object()) return "profiles must be an object";
  if (p->size() > kMaxProfiles) return "too many profiles";
  // Validate everything first without touching locks or constructing IpHistory:
  // a bad profile changes nothing.
  std::unordered_map<std::string, std::string, detail::PoolStringHash, detail::PoolStringEqual> owner;
  for (auto it = p->begin(); it != p->end(); ++it) {
    if (!valid_profile_id(it.key())) return "profile id '" + it.key() + "' must be 1..32 of a-z, 0-9, -, _";
    std::unordered_set<std::string, detail::PoolStringHash, detail::PoolStringEqual> users;
    std::optional<std::array<uint8_t, 32>> key;
    std::vector<PoolProfile::Tag> tags;
    if (const auto error = PoolProfile::validate_body(it.value(), users, key, tags); !error.empty()) {
      return it.key() + ": " + error;
    }
    for (const auto& name : users) {
      if (const auto o = owner.find(name); o != owner.end()) {
        return "user '" + name + "' is in profiles " + o->second + " and " + it.key();
      }
      owner[name] = it.key();
    }
  }

  std::lock_guard io_lock(io_mutex_);
  std::filesystem::path base;
  std::map<std::string, std::shared_ptr<PoolProfile>> existing;
  {
    std::lock_guard lock(mutex_);
    base = base_;
    existing = profiles_;
  }

  std::vector<std::shared_ptr<PoolProfile>> removed;
  for (const auto& [id, profile] : existing) {
    if (p->find(id) == p->end()) removed.push_back(profile);
  }

  std::map<std::string, std::shared_ptr<PoolProfile>> next_profiles;
  for (auto it = p->begin(); it != p->end(); ++it) {
    std::shared_ptr<PoolProfile> profile;
    if (const auto found = existing.find(it.key()); found != existing.end()) {
      profile = found->second;
    } else {
      profile = std::make_shared<PoolProfile>(&generations_);
      profile->open(profile_base(base, it.key()));
    }
    (void)profile->apply(it.value());
    next_profiles.emplace(it.key(), std::move(profile));
  }

  json ids = json::array();
  for (const auto& [id, profile] : next_profiles) ids.push_back(id);

  {
    std::lock_guard lock(mutex_);
    profiles_ = std::move(next_profiles);
    owner_ = std::move(owner);
    active_.store(!profiles_.empty(), std::memory_order_release);
  }

  // Clear removed profiles and persist the profile list outside mutex_.
  for (auto& profile : removed) profile->clear();
  removed.clear();
  if (!base.empty()) {
    (void)write_atomic_private(with_suffix(base, ".pools.json"), ids.dump());
  }
  return {};
}

void PoolProfiles::clear() {
  std::lock_guard io_lock(io_mutex_);
  std::map<std::string, std::shared_ptr<PoolProfile>> old_profiles;
  std::filesystem::path base;
  {
    std::lock_guard lock(mutex_);
    old_profiles = std::move(profiles_);
    profiles_.clear();
    owner_.clear();
    active_.store(false, std::memory_order_release);
    base = base_;
  }
  for (auto& [id, profile] : old_profiles) profile->clear();
  old_profiles.clear();
  if (!base.empty()) {
    std::error_code ignored;
    std::filesystem::remove(with_suffix(base, ".pools.json"), ignored);
  }
}

std::shared_ptr<PoolProfile> PoolProfiles::of(std::string_view user) const {
  if (!active_.load(std::memory_order_acquire)) return nullptr;
  std::lock_guard lock(mutex_);
  const auto o = owner_.find(user);
  if (o == owner_.end()) return nullptr;
  const auto p = profiles_.find(o->second);
  return p == profiles_.end() ? nullptr : p->second;
}

bool PoolProfiles::member(std::string_view user) const {
  if (!active_.load(std::memory_order_acquire)) return false;
  return of(user) != nullptr;
}

std::optional<PoolProfiles::Pick> PoolProfiles::acquire(std::string_view user) {
  if (!active_.load(std::memory_order_acquire)) return std::nullopt;
  const auto profile = of(user);
  return profile ? profile->acquire(user) : std::nullopt;
}

void PoolProfiles::release(uint32_t slot, uint64_t generation) noexcept {
  if (!active_.load(std::memory_order_acquire)) return;
  std::shared_ptr<PoolProfile> target;
  {
    std::lock_guard lock(mutex_);
    for (const auto& [id, profile] : profiles_) {
      if (profile->generation() == generation) {
        target = profile;
        break;
      }
    }
  }
  if (target) target->release(slot, generation);
}

uint64_t PoolProfiles::generation(std::string_view user) const noexcept {
  if (!active_.load(std::memory_order_acquire)) return 0;
  try {
    const auto profile = of(user);
    return profile ? profile->generation() : 0;
  } catch (...) {
    return 0;
  }
}

void PoolProfiles::observe(std::string_view user, const IpHistory::Ip& ip, bool active) noexcept {
  if (!active_.load(std::memory_order_acquire)) return;
  try {
    if (const auto profile = of(user)) profile->observe(user, ip, active);
  } catch (...) {
  }
}

bool PoolProfiles::rotate(int64_t unix_seconds) noexcept {
  if (!active_.load(std::memory_order_acquire)) return false;
  std::vector<std::shared_ptr<PoolProfile>> all;
  try {
    std::lock_guard lock(mutex_);
    all.reserve(profiles_.size());
    for (const auto& [id, profile] : profiles_) all.push_back(profile);
  } catch (...) {
    return false;
  }
  bool any = false;
  for (const auto& profile : all) any = profile->rotate(unix_seconds) || any;
  return any;
}

json PoolProfiles::view() const {
  std::map<std::string, std::shared_ptr<PoolProfile>> copy;
  {
    std::lock_guard lock(mutex_);
    copy = profiles_;
  }
  json out = json::object();
  for (const auto& [id, profile] : copy) out[id] = profile->view();
  return json{{"profiles", std::move(out)}};
}

json PoolProfiles::registers() const {
  std::map<std::string, std::shared_ptr<PoolProfile>> copy;
  {
    std::lock_guard lock(mutex_);
    copy = profiles_;
  }
  json out = json::object();
  for (const auto& [id, profile] : copy) {
    json r = profile->registers();
    if (!r.is_null()) out[id] = std::move(r);
  }
  return json{{"profiles", std::move(out)}};
}

}  // namespace mtdd::control
