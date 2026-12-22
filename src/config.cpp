#include "mtdd/config.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sched.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>
#include <optional>
#include <set>
#include <string>
#include <stdexcept>

namespace mtdd {
namespace {
constexpr std::size_t max_config_bytes{64 * 1024};

std::uint64_t number(const nlohmann::json& value, const char* key, std::uint64_t fallback,
                     std::uint64_t minimum, std::uint64_t maximum) {
    if (!value.contains(key)) {
        if (fallback < minimum || fallback > maximum)
            throw std::invalid_argument(std::string(key) + " default is outside its supported range");
        return fallback;
    }
    const auto& field = value.at(key);
    if (!field.is_number_integer() || (!field.is_number_unsigned() && field.get<std::int64_t>() < 0))
        throw std::invalid_argument(std::string(key) + " must be a non-negative integer");
    const auto result = field.get<std::uint64_t>();
    if (result < minimum || result > maximum)
        throw std::invalid_argument(std::string(key) + " is outside its supported range");
    return result;
}

MediaShapingRule parse_shaping_rule(const nlohmann::json& value, const std::string& name,
                                    const MediaShapingRule& base) {
    const std::string prefix = "shaping." + name + ".";
    if (!value.is_object()) throw std::invalid_argument("shaping." + name + " must be an object");
    for (const auto& [key, ignored] : value.items()) {
        (void)ignored;
        if (key != "user_kbps" && key != "total_kbps" && key != "burst_kib" && key != "dcs")
            throw std::invalid_argument("unknown configuration option: " + prefix + key);
    }
    MediaShapingRule rule = base;
    try {
        rule.user_kbps = number(value, "user_kbps", base.user_kbps, 0, kMaxShapingRateKbps);
        rule.total_kbps = number(value, "total_kbps", base.total_kbps, 0, kMaxShapingRateKbps);
        rule.burst_kib = number(value, "burst_kib", base.burst_kib, 0, kMaxShapingBurstKib);
    } catch (const std::invalid_argument& error) {
        throw std::invalid_argument(prefix + error.what());
    }
    if (rule.burst_kib != 0 && rule.burst_kib < kMinShapingBurstKib)
        throw std::invalid_argument(prefix + "burst_kib must be 0 or at least " +
                                    std::to_string(kMinShapingBurstKib));
    if (value.contains("dcs")) {
        const auto& dcs = value.at("dcs");
        if (!dcs.is_array()) throw std::invalid_argument(prefix + "dcs must be an array");
        rule.dcs.clear();
        std::set<std::int16_t> seen;
        for (const auto& field : dcs) {
            if (!field.is_number_integer())
                throw std::invalid_argument(prefix + "dcs entries must be integers");
            const auto raw = field.get<std::int64_t>();
            if (raw < -5 || raw > -1)
                throw std::invalid_argument(prefix + "dcs supports only media DCs -1..-5");
            const auto dc = static_cast<std::int16_t>(raw);
            if (!seen.insert(dc).second)
                throw std::invalid_argument(prefix + "dcs contains a duplicate DC");
            rule.dcs.push_back(dc);
        }
    }
    return rule;
}

nlohmann::json shaping_rule_view(const MediaShapingRule& rule) {
    return {{"user_kbps", rule.user_kbps},
            {"total_kbps", rule.total_kbps},
            {"burst_kib", rule.burst_kib},
            {"dcs", rule.dcs}};
}

std::string text(const nlohmann::json& value, const char* key, const std::string& fallback) {
    if (!value.contains(key)) return fallback;
    if (!value.at(key).is_string()) throw std::invalid_argument(std::string(key) + " must be a string");
    auto result = value.at(key).get<std::string>();
    if (result.empty() || result.size() > 4096 || result.find('\0') != std::string::npos)
        throw std::invalid_argument(std::string(key) + " is empty or too long");
    return result;
}

bool boolean(const nlohmann::json& value, const char* key, bool fallback) {
    if (!value.contains(key)) return fallback;
    if (!value.at(key).is_boolean()) throw std::invalid_argument(std::string(key) + " must be boolean");
    return value.at(key).get<bool>();
}

bool valid_domain(const std::string& domain) {
    if (domain.empty() || domain.size() > 253) return false;
    std::size_t start{};
    while (start < domain.size()) {
        const auto end = domain.find('.', start);
        const auto length = (end == std::string::npos ? domain.size() : end) - start;
        if (length == 0 || length > 63 || domain[start] == '-' || domain[start + length - 1] == '-') return false;
        for (std::size_t i = start; i < start + length; ++i) {
            const auto c = static_cast<unsigned char>(domain[i]);
            if (!(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') && c != '-') return false;
        }
        if (end == std::string::npos) return true;
        start = end + 1;
    }
    return false;
}

struct ParsedIp {
    bool valid{false};
    std::array<std::uint8_t, 16> bytes{};
};

bool is_v4_mapped(const std::array<std::uint8_t, 16>& bytes) noexcept {
    for (std::size_t i = 0; i < 10; ++i) {
        if (bytes[i] != 0) return false;
    }
    return bytes[10] == 0xff && bytes[11] == 0xff;
}

ParsedIp parse_ip(const std::string& host) {
    ParsedIp out;
    if (host.empty() || host.find('\0') != std::string::npos) return out;
    in_addr v4{};
    if (inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        out.valid = true;
        out.bytes[10] = 0xff;
        out.bytes[11] = 0xff;
        std::memcpy(out.bytes.data() + 12, &v4, 4);
        return out;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        out.valid = true;
        std::memcpy(out.bytes.data(), v6.s6_addr, 16);
        return out;
    }
    return out;
}

bool numeric_ip(const std::string& host) { return parse_ip(host).valid; }

bool loopback(const std::string& host) {
    const auto parsed = parse_ip(host);
    if (!parsed.valid) return false;
    if (is_v4_mapped(parsed.bytes)) return parsed.bytes[12] == 127;
    for (std::size_t i = 0; i < 15; ++i) {
        if (parsed.bytes[i] != 0) return false;
    }
    return parsed.bytes[15] == 1;
}

bool env_name(const std::string& name) {
    return !name.empty() && std::all_of(name.begin(), name.end(), [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
    });
}

// Same grammar as the control server's allowlist parser: address[/prefix].
bool network(const std::string& entry) {
    if (entry.find('\0') != std::string::npos) return false;
    const auto slash = entry.find('/');
    const auto address = entry.substr(0, slash);
    std::array<unsigned char, 16> bytes{};
    unsigned limit = 0;
    if (inet_pton(AF_INET, address.c_str(), bytes.data()) == 1) limit = 32;
    else if (inet_pton(AF_INET6, address.c_str(), bytes.data()) == 1) limit = 128;
    else return false;
    if (slash == std::string::npos) return true;
    const auto digits = entry.substr(slash + 1);
    if (digits.empty() || digits.size() > 3 ||
        !std::all_of(digits.begin(), digits.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return false;
    return std::stoul(digits) <= limit;
}

std::vector<std::string> networks(const nlohmann::json& value, const char* key,
                                  std::vector<std::string> fallback) {
    if (!value.contains(key)) return fallback;
    const auto& field = value.at(key);
    if (!field.is_array() || field.size() > 64)
        throw std::invalid_argument(std::string(key) + " must be an array of at most 64 CIDR strings");
    std::vector<std::string> result;
    for (const auto& entry : field) {
        if (!entry.is_string() || !network(entry.get<std::string>()))
            throw std::invalid_argument(std::string(key) + " entries must be IP addresses or CIDR networks");
        result.push_back(entry.get<std::string>());
    }
    return result;
}

bool scope_name(const std::string& scope) {
    return !scope.empty() && scope.size() <= 32 && std::all_of(scope.begin(), scope.end(), [](char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
               c == '_' || c == '.' || c == '-';
    });
}

// "IPv4:port" or "[IPv6]:port", numeric only: an upstream never resolves names.
bool split_address(const std::string& text, std::string& host, std::uint16_t& port) {
    std::string port_text;
    if (!text.empty() && text.front() == '[') {
        const auto close = text.find("]:");
        if (close == std::string::npos) return false;
        host = text.substr(1, close - 1);
        port_text = text.substr(close + 2);
        if (host.find(':') == std::string::npos) return false;
    } else {
        const auto colon = text.rfind(':');
        if (colon == std::string::npos) return false;
        host = text.substr(0, colon);
        port_text = text.substr(colon + 1);
        if (host.find(':') != std::string::npos) return false;  // IPv6 needs brackets
    }
    if (!numeric_ip(host) || port_text.empty() || port_text.size() > 5 ||
        !std::all_of(port_text.begin(), port_text.end(), [](char c) { return c >= '0' && c <= '9'; }))
        return false;
    const auto value = std::stoul(port_text);
    if (value == 0 || value > 65535) return false;
    port = static_cast<std::uint16_t>(value);
    return true;
}

std::vector<UpstreamConfig> parse_upstreams(const nlohmann::json& value) {
    std::vector<UpstreamConfig> result;
    if (!value.contains("upstreams")) return result;
    const auto& list = value.at("upstreams");
    if (!list.is_array() || list.size() > 32)
        throw std::invalid_argument("upstreams must be an array of at most 32 objects");
    const std::set<std::string> allowed{"name",     "type",     "interface", "bind_address", "address",
                                        "username", "password", "weight",    "scopes",       "enabled"};
    for (const auto& entry : list) {
        if (!entry.is_object()) throw std::invalid_argument("upstreams entries must be objects");
        for (const auto& [key, ignored] : entry.items()) {
            (void)ignored;
            if (!allowed.contains(key)) throw std::invalid_argument("unknown upstreams option: " + key);
        }
        if (!boolean(entry, "enabled", true)) continue;
        UpstreamConfig upstream;
        upstream.name = text(entry, "name", "");
        if (upstream.name.size() > 64) throw std::invalid_argument("upstreams name is too long");
        const auto type = text(entry, "type", "direct");
        if (type == "direct") {
            upstream.type = UpstreamConfig::Type::direct;
        } else if (type == "socks5") {
            upstream.type = UpstreamConfig::Type::socks5;
        } else {
            throw std::invalid_argument("upstreams type must be direct or socks5");
        }
        upstream.interface = text(entry, "interface", "");
        if (!upstream.interface.empty() &&
            (upstream.interface.size() > 15 ||
             !std::all_of(upstream.interface.begin(), upstream.interface.end(), [](char c) {
                 return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                        c == '_' || c == '.' || c == '-' || c == '@';
             })))
            throw std::invalid_argument("upstreams interface must be a network interface name");
        upstream.bind_address = text(entry, "bind_address", "");
        if (!upstream.bind_address.empty() && !numeric_ip(upstream.bind_address))
            throw std::invalid_argument("upstreams bind_address must be a numeric IP address");
        if (upstream.type == UpstreamConfig::Type::socks5) {
            if (!split_address(text(entry, "address", ""), upstream.host, upstream.port))
                throw std::invalid_argument("socks5 upstreams need address IP:port or [IPv6]:port");
            for (const auto& [key, target] : {std::pair{"username", &upstream.username},
                                              std::pair{"password", &upstream.password}}) {
                if (!entry.contains(key)) continue;
                if (!entry.at(key).is_string())
                    throw std::invalid_argument(std::string("socks5 ") + key + " must be a string");
                *target = entry.at(key).get<std::string>();
                if (target->find('\0') != std::string::npos)
                    throw std::invalid_argument(std::string("socks5 ") + key + " must not contain NUL bytes");
            }
            if (upstream.username.size() > 255 || upstream.password.size() > 255 ||
                upstream.username.empty() != upstream.password.empty())
                throw std::invalid_argument(
                    "socks5 username and password are set together, at most 255 bytes each");
        } else if (entry.contains("address") || entry.contains("username") || entry.contains("password")) {
            throw std::invalid_argument("address, username and password apply to socks5 upstreams only");
        }
        upstream.weight = static_cast<std::uint32_t>(number(entry, "weight", 1, 1, 65535));
        if (entry.contains("scopes")) {
            const auto& scopes = entry.at("scopes");
            std::vector<std::string> names;
            if (scopes.is_string()) {
                // telemt spelling: "a,b"
                std::string all = scopes.get<std::string>();
                std::size_t start = 0;
                while (start <= all.size()) {
                    const auto comma = all.find(',', start);
                    names.push_back(all.substr(start, comma == std::string::npos ? std::string::npos
                                                                                   : comma - start));
                    if (comma == std::string::npos) break;
                    start = comma + 1;
                }
                if (all.empty()) names.clear();
            } else if (scopes.is_array()) {
                for (const auto& scope : scopes) {
                    if (!scope.is_string()) throw std::invalid_argument("upstreams scopes must be strings");
                    names.push_back(scope.get<std::string>());
                }
            } else {
                throw std::invalid_argument("upstreams scopes must be an array or a comma-separated string");
            }
            for (const auto& scope : names) {
                if (!scope_name(scope))
                    throw std::invalid_argument("upstreams scope names are 1..32 characters [A-Za-z0-9_.-]");
            }
            upstream.scopes = std::move(names);
        }
        result.push_back(std::move(upstream));
    }
    return result;
}

bool wildcard(const std::string& host) {
    const auto parsed = parse_ip(host);
    if (!parsed.valid) return false;
    if (is_v4_mapped(parsed.bytes)) {
        return parsed.bytes[12] == 0 && parsed.bytes[13] == 0 && parsed.bytes[14] == 0 && parsed.bytes[15] == 0;
    }
    return std::all_of(parsed.bytes.begin(), parsed.bytes.end(), [](std::uint8_t b) { return b == 0; });
}

bool overlaps(const std::string& a_host, std::uint16_t a_port, const std::string& b_host, std::uint16_t b_port) {
    if (a_port != b_port) return false;
    if (wildcard(a_host) || wildcard(b_host)) return true;
    const auto a = parse_ip(a_host);
    const auto b = parse_ip(b_host);
    if (a.valid && b.valid) return a.bytes == b.bytes;
    return a_host == b_host;
}

unsigned hex_digit(char c) {
    if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
    throw std::invalid_argument("ad_tag must contain exactly 32 hexadecimal characters");
}

std::filesystem::path resolve(const std::filesystem::path& base, const std::string& path) {
    const std::filesystem::path result{path};
    return (result.is_absolute() ? result : base / result).lexically_normal();
}

// First unsigned integer in a small sysfs/procfs file; nullopt for "max",
// missing or malformed content.
std::optional<std::uint64_t> read_number(const std::filesystem::path& path) {
    std::ifstream file(path);
    std::string token;
    if (!(file >> token) || token.empty() ||
        !std::all_of(token.begin(), token.end(), [](unsigned char c) { return std::isdigit(c) != 0; }))
        return std::nullopt;
    try {
        return std::stoull(token);
    } catch (const std::exception&) {
        return std::nullopt;
    }
}

// Smallest `file` limit on the cgroup at `relative` (below `top`) and on
// each of its ancestors up to `top`. systemd's MemoryMax= sits on the unit's
// own cgroup, a container limit on an ancestor.
std::optional<std::uint64_t> cgroup_limit(const std::filesystem::path& top,
                                          const std::string& relative,
                                          const char* file) {
    const auto stop = top.lexically_normal();
    std::filesystem::path current = stop;
    for (const auto& part : std::filesystem::path(relative).lexically_normal()) {
        const auto name = part.string();
        if (name == "/" || name.empty() || name == ".") continue;
        // Inside a cgroup namespace the path can point outside the mounted
        // hierarchy ("/../x"): only the visible root is then trustworthy.
        if (name == "..") {
            current = stop;
            break;
        }
        current /= part;
    }
    std::optional<std::uint64_t> result;
    for (int depth = 0; depth < 64; ++depth) {
        if (const auto value = read_number(current / file); value && *value != 0)
            result = result ? std::min(*result, *value) : *value;
        if (current == stop) break;
        current = current.parent_path();
    }
    return result;
}
} // namespace

std::uint64_t detect_memory_limit_bytes(const std::filesystem::path& root) {
    std::uint64_t total = 0;
    {
        std::ifstream meminfo(root / "proc/meminfo");
        std::string key;
        std::uint64_t kib = 0;
        std::string unit;
        while (meminfo >> key >> kib) {
            std::getline(meminfo, unit);
            if (key == "MemTotal:") {
                total = kib * 1024U;
                break;
            }
        }
    }
    if (total == 0) return 0;
    std::ifstream groups(root / "proc/self/cgroup");
    std::string line;
    while (std::getline(groups, line)) {
        // "hierarchy:controllers:path"; v2 is "0::path".
        const auto first = line.find(':');
        const auto second = first == std::string::npos ? first : line.find(':', first + 1);
        if (second == std::string::npos) continue;
        const std::string controllers = line.substr(first + 1, second - first - 1);
        const std::string path = line.substr(second + 1);
        std::optional<std::uint64_t> limit;
        if (controllers.empty()) {
            limit = cgroup_limit(root / "sys/fs/cgroup", path, "memory.max");
        } else if (("," + controllers + ",").find(",memory,") != std::string::npos) {
            limit = cgroup_limit(root / "sys/fs/cgroup/memory", path, "memory.limit_in_bytes");
        }
        if (limit) total = std::min(total, *limit);
    }
    return total;
}

std::uint64_t default_global_buffer_bytes(std::uint64_t memory_bytes) {
    if (memory_bytes == 0) return 256ULL << 20;
    return std::clamp<std::uint64_t>(memory_bytes / 4, 64ULL << 20, kMaxGlobalBufferBytes);
}

std::uint16_t web_node_id_from(std::string_view identity) {
    // FNV-1a under a label: an application-specific value, never the machine
    // id itself (which systemd asks to keep private).
    std::uint32_t hash = 2166136261U;
    const auto mix = [&hash](std::string_view text) {
        for (const char c : text) {
            hash ^= static_cast<unsigned char>(c);
            hash *= 16777619U;
        }
    };
    mix("mtdd-web-node-id\n");
    mix(identity);
    return static_cast<std::uint16_t>(1U + hash % 65535U);
}

std::uint16_t default_web_node_id(const std::filesystem::path& root) {
    for (const char* name : {"etc/machine-id", "var/lib/dbus/machine-id"}) {
        std::ifstream file(root / name);
        std::string line;
        if (!file || !std::getline(file, line)) continue;
        const auto first = line.find_first_not_of(" \t\r\n");
        if (first == std::string::npos) continue;
        line = line.substr(first, line.find_last_not_of(" \t\r\n") - first + 1);
        // systemd's placeholder before the first boot completes.
        if (line != "uninitialized") return web_node_id_from(line);
    }
    std::array<char, 256> host{};
    if (::gethostname(host.data(), host.size() - 1) == 0 && host[0] != '\0') return web_node_id_from(host.data());
    return web_node_id_from({});
}

namespace {

bool web_base_path(const std::string& path) {
    if (path.empty()) return true;
    if (path.size() > 128) return false;
    bool start = true;
    for (const char c : path) {
        const bool alnum = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        if (c == '/') {
            if (start) return false;
            start = true;
        } else if (start) {
            if (!alnum) return false;
            start = false;
        } else if (!alnum && c != '_' && c != '-') {
            return false;
        }
    }
    return !start;
}

constexpr std::size_t kMaxRtcListen = 4;

// As written: one address as a string, several as an array, none as "".
nlohmann::json rtc_listen_view(const std::vector<WebRtcListen>& listen) {
    if (listen.empty()) return "";
    auto entry = [](const WebRtcListen& item) { return item.host + ":" + std::to_string(item.port); };
    if (listen.size() == 1) return entry(listen.front());
    auto result = nlohmann::json::array();
    for (const auto& item : listen) result.push_back(entry(item));
    return result;
}

std::vector<std::string> string_list(const nlohmann::json& value, const char* key, std::size_t limit) {
    std::vector<std::string> out;
    if (!value.contains(key)) return out;
    const auto& field = value.at(key);
    if (!field.is_array() || field.size() > limit) {
        throw std::invalid_argument(std::string("web.") + key + " must be an array of at most " +
                                    std::to_string(limit) + " strings");
    }
    for (const auto& entry : field) {
        if (!entry.is_string()) {
            throw std::invalid_argument(std::string("web.") + key + " entries must be non-empty strings");
        }
        auto item = entry.get<std::string>();
        if (item.empty() || item.size() > 253 || item.find('\0') != std::string::npos) {
            throw std::invalid_argument(std::string("web.") + key + " entries must be non-empty strings");
        }
        out.push_back(std::move(item));
    }
    return out;
}

// `forced`: whether "modes" turns WEB on (it then decides; a contrary
// web.enabled is an error).
void parse_web(const nlohmann::json& value, Config& config, const std::filesystem::path& base,
               std::optional<bool> forced) {
    if (!value.is_object()) throw std::invalid_argument("web must be an object");
    const std::set<std::string> allowed{
        "enabled", "listen", "trusted_proxies", "hosts", "base_path", "carrier", "carriers", "http2", "users", "decoy",
        "token_key_path", "tls_cert_path", "tls_key_path", "long_poll_seconds", "reconnect_grace_seconds", "idle_grace_seconds",
        "batch_bytes",
        "tls_session_tickets",
        "max_sessions", "queue_high_water_bytes", "max_sessions_per_user", "max_streams_per_session", "rotate_kib_min", "rotate_kib_max",
        "rotate_seconds_min", "rotate_seconds_max", "pad_bucket_max_bytes", "coalesce_ms", "stall_seconds",
        "stall_rotate_seconds_min", "stall_rotate_seconds_max", "stripes", "stripe_kib_min", "stripe_kib_max", "node_id",
        "stripe_resend_ms", "rtc_listen", "rtc_public_ip", "rtc_delay_seconds", "rtc_probe_ms",
        "rtc_standby_seconds", "rtc_retry_seconds", "rtc_return_seconds", "rtc_attempts", "rtc_buffer_kib", "max_rtc_associations",
        "max_rtc_associations_per_user"};
    for (const auto& [key, field] : value.items()) {
        (void)field;
        if (!allowed.contains(key)) throw std::invalid_argument("unknown web option: " + key);
    }
    auto& web = config.web;
    web.enabled = boolean(value, "enabled", forced.value_or(false));
    if (forced && web.enabled != *forced)
        throw std::invalid_argument(*forced ? "modes has \"web\" but web.enabled is false"
                                            : "web.enabled is true but modes has no \"web\"");
    if (value.contains("listen")) {
        if (!split_address(text(value, "listen", ""), web.listen_host, web.listen_port))
            throw std::invalid_argument("web.listen must be IPv4:port or [IPv6]:port");
    }
    if (!loopback(web.listen_host))
        throw std::invalid_argument("web.listen must be a loopback address: only the TLS front may reach it");
    web.trusted_proxies = networks(value, "trusted_proxies", web.trusted_proxies);
    web.hosts = string_list(value, "hosts", 16);
    for (auto& host : web.hosts) {
        std::transform(host.begin(), host.end(), host.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (!valid_domain(host)) throw std::invalid_argument("web.hosts entries must be DNS hostnames");
    }
    if (web.hosts.empty() && !config.tls_domain.empty()) {
        std::string host = config.tls_domain;
        std::transform(host.begin(), host.end(), host.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        web.hosts.push_back(std::move(host));
    }
    web.base_path = value.contains("base_path") ? text(value, "base_path", "") : "";
    if (!web_base_path(web.base_path))
        throw std::invalid_argument("web.base_path must be '/'-separated [A-Za-z0-9][A-Za-z0-9_-]* segments");
    web.carrier = text(value, "carrier", web.carrier);
    if (web.carrier != "websocket" && web.carrier != "https")
        throw std::invalid_argument("web.carrier must be \"websocket\" or \"https\"");
    if (value.contains("carriers") && value.contains("carrier"))
        throw std::invalid_argument("web.carrier and web.carriers are exclusive; keep web.carriers");
    const bool explicit_carriers = value.contains("carriers");
    if (explicit_carriers) {
        web.carriers = string_list(value, "carriers", 3);
        const std::set<std::string> known{"websocket", "https", "webrtc"};
        std::set<std::string> seen;
        for (const auto& name : web.carriers) {
            if (!known.contains(name))
                throw std::invalid_argument("web.carriers entries must be \"websocket\", \"https\" or \"webrtc\"");
            if (!seen.insert(name).second) throw std::invalid_argument("web.carriers must not repeat a carrier");
        }
        const auto tcp = std::find_if(web.carriers.begin(), web.carriers.end(),
                                      [](const std::string& name) { return name != "webrtc"; });
        if (tcp == web.carriers.end())
            throw std::invalid_argument("web.carriers needs \"websocket\" or \"https\": WebRTC starts on one");
        web.carrier = *tcp;
    } else {
        web.carriers = {web.carrier};
        if (web.carrier == "websocket") web.carriers.push_back("https");
    }
    const auto position = [&web](std::string_view name) {
        return static_cast<std::size_t>(std::find(web.carriers.begin(), web.carriers.end(), name) - web.carriers.begin());
    };
    web.https_fallback = web.carrier == "websocket" && position("https") < web.carriers.size();
    web.http2 = boolean(value, "http2", false);
    web.users = string_list(value, "users", 4096);
    if (value.contains("decoy")) {
        if (!split_address(text(value, "decoy", ""), web.decoy_host, web.decoy_port))
            throw std::invalid_argument("web.decoy must be IPv4:port or [IPv6]:port");
    }
    web.token_key_path = value.contains("token_key_path")
                             ? resolve(base, text(value, "token_key_path", ""))
                             : config.users_path.parent_path() / "web-token.key";
    if (value.contains("tls_cert_path")) web.tls_cert_path = resolve(base, text(value, "tls_cert_path", ""));
    if (value.contains("tls_key_path")) web.tls_key_path = resolve(base, text(value, "tls_key_path", ""));
    if (web.tls_cert_path.empty() != web.tls_key_path.empty())
        throw std::invalid_argument("web.tls_cert_path and web.tls_key_path go together");
    // Only the native TLS front issues tickets; elsewhere the key is inert.
    web.tls_session_tickets = boolean(value, "tls_session_tickets", true);
    web.long_poll = std::chrono::seconds(number(value, "long_poll_seconds", 25, 5, 60));
    web.reconnect_grace = std::chrono::seconds(number(value, "reconnect_grace_seconds", 120, 10, 3600));
    web.idle_grace = std::chrono::seconds(number(value, "idle_grace_seconds", 0, 0, 86400));
    if (web.idle_grace.count() != 0 && web.idle_grace <= web.reconnect_grace)
        throw std::invalid_argument("web.idle_grace_seconds must be 0 or more than web.reconnect_grace_seconds");
    web.batch_bytes = number(value, "batch_bytes", 2U << 20, 64U * 1024U, 2U << 20);
    web.max_sessions = number(value, "max_sessions", 0, 0, 1000000);
    web.queue_high_water_bytes = number(value, "queue_high_water_bytes", 0, 0, kMaxGlobalBufferBytes);
    web.max_sessions_per_user = number(value, "max_sessions_per_user", 0, 0, 1000000);
    web.max_streams_per_session = number(value, "max_streams_per_session", 64, 1, 1024);
    web.node_id = value.contains("node_id") ? static_cast<std::uint16_t>(number(value, "node_id", 1, 1, 65535))
                                            : default_web_node_id();
    // A range whose max defaults to its min; 0 is off, otherwise at least `floor`.
    const auto range = [&](const char* min_key, const char* max_key, std::uint64_t floor, std::uint64_t ceiling,
                           std::uint64_t default_min, std::uint64_t default_max,
                           std::uint64_t& min, std::uint64_t& max) {
        const bool has_min = value.contains(min_key);
        const bool has_max = value.contains(max_key);
        if (!has_min && !has_max) {
            min = default_min;
            max = default_max;
            return;
        }
        if (has_min) {
            min = number(value, min_key, 0, 0, ceiling);
            max = has_max ? number(value, max_key, 0, 0, ceiling) : min;
        } else {
            max = number(value, max_key, 0, 0, ceiling);
            min = max == 0 ? 0 : default_min;
        }
        if ((min != 0 && min < floor) || (max != 0 && max < floor) || (max != 0 && min < floor))
            throw std::invalid_argument(std::string("web.") + min_key + " and " + max_key + " must be 0 or at least " +
                                        std::to_string(floor));
        if (min > max) throw std::invalid_argument(std::string("web.") + min_key + " must not exceed " + max_key);
    };
    range("rotate_kib_min", "rotate_kib_max", 64, 16ULL << 20, 0, 0, web.rotate_kib_min, web.rotate_kib_max);
    std::uint64_t seconds_min = 0, seconds_max = 0;
    range("rotate_seconds_min", "rotate_seconds_max", 1, 86400, 0, 0, seconds_min, seconds_max);
    web.rotate_seconds_min = std::chrono::seconds(seconds_min);
    web.rotate_seconds_max = std::chrono::seconds(seconds_max);
    web.stall = std::chrono::seconds(number(value, "stall_seconds", 10, 0, 120));
    if (web.stall.count() != 0 && web.stall.count() < 3)
        throw std::invalid_argument("web.stall_seconds must be 0 or 3..120");
    std::uint64_t stall_min = 30, stall_max = 90;
    range("stall_rotate_seconds_min", "stall_rotate_seconds_max", 1, 86400, 30, 90, stall_min, stall_max);
    web.stall_rotate_seconds_min = std::chrono::seconds(stall_min);
    web.stall_rotate_seconds_max = std::chrono::seconds(stall_max);
    web.pad_bucket_max = number(value, "pad_bucket_max_bytes", 0, 0, 16384);
    if (web.pad_bucket_max != 0 && (web.pad_bucket_max < 128 || (web.pad_bucket_max & (web.pad_bucket_max - 1)) != 0))
        throw std::invalid_argument("web.pad_bucket_max_bytes must be 0 or a power of two from 128 to 16384");
    web.coalesce = std::chrono::milliseconds(number(value, "coalesce_ms", 0, 0, 50));
    web.stripes = number(value, "stripes", 0, 0, 8);
    if (web.stripes == 1) throw std::invalid_argument("web.stripes must be 0 (off) or 2..8");
    if (web.stripes && web.http2)
        throw std::invalid_argument("web.stripes needs separate connections: turn web.http2 off");
    // h2 is offered only by the native TLS front (ALPN); without its PEM the
    // flag would be accepted and silently do nothing.
    if (web.http2 && web.tls_cert_path.empty())
        throw std::invalid_argument("web.http2 needs the native TLS front: set web.tls_cert_path and web.tls_key_path");
    web.stripe_kib_min = number(value, "stripe_kib_min", 8, 4, 4096);
    web.stripe_kib_max = number(value, "stripe_kib_max", std::max<std::uint64_t>(web.stripe_kib_min, 12), 4, 4096);
    if (web.stripe_kib_min > web.stripe_kib_max)
        throw std::invalid_argument("web.stripe_kib_min must not exceed web.stripe_kib_max");
    web.stripe_resend = std::chrono::milliseconds(number(value, "stripe_resend_ms", 2000, 300, 30000));
    // "IPv4:port" or an array of up to four of them (one candidate each).
    std::vector<std::string> rtc_listen;
    if (value.contains("rtc_listen") && value.at("rtc_listen").is_array()) {
        rtc_listen = string_list(value, "rtc_listen", kMaxRtcListen);
        if (rtc_listen.empty()) throw std::invalid_argument("web.rtc_listen must not be an empty array");
    } else if (auto single = text(value, "rtc_listen", ""); !single.empty()) {
        rtc_listen.push_back(std::move(single));
    }
    web.rtc_public_ip = text(value, "rtc_public_ip", "");
    web.rtc_delay = std::chrono::seconds(number(value, "rtc_delay_seconds", 5, 0, 60));
    web.rtc_probe = std::chrono::milliseconds(number(value, "rtc_probe_ms", 3000, 500, 30000));
    web.rtc_standby = std::chrono::seconds(number(value, "rtc_standby_seconds", 30, 0, 120));
    web.rtc_retry = std::chrono::seconds(number(value, "rtc_retry_seconds", 300, 1, 3600));
    web.rtc_return = std::chrono::seconds(number(value, "rtc_return_seconds", 15, 1, 3600));
    web.rtc_attempts = number(value, "rtc_attempts", 3, 1, 10);
    web.rtc_buffer_kib = number(value, "rtc_buffer_kib", 1024, 64, 16384);
    web.max_rtc_associations = number(value, "max_rtc_associations", 256, 1, 65536);
    web.max_rtc_associations_per_user = number(value, "max_rtc_associations_per_user", 8, 1, 65536);
    if (!rtc_listen.empty()) {
#ifndef MTDD_WEBRTC
        throw std::invalid_argument("web.rtc_listen requires a build with MTDD_WEBRTC");
#endif
        in_addr address{};
        for (const auto& entry : rtc_listen) {
            WebRtcListen listen;
            if (!split_address(entry, listen.host, listen.port) ||
                inet_pton(AF_INET, listen.host.c_str(), &address) != 1)
                throw std::invalid_argument("web.rtc_listen entries must be IPv4:port");
            for (const auto& other : web.rtc_listen) {
                if (other.port == listen.port && listen.port != 0)
                    throw std::invalid_argument("web.rtc_listen ports must differ");
            }
            web.rtc_listen.push_back(std::move(listen));
        }
        if (inet_pton(AF_INET, web.rtc_public_ip.c_str(), &address) != 1 || address.s_addr == INADDR_ANY ||
            address.s_addr == INADDR_BROADCAST || IN_MULTICAST(ntohl(address.s_addr)))
            throw std::invalid_argument("web.rtc_public_ip must be a unicast IPv4 address");
        if (!web.enabled || web.stripes || web.carrier != "websocket")
            throw std::invalid_argument("WebRTC requires WEB with the non-striped websocket carrier");
        if (!explicit_carriers) web.carriers.insert(web.carriers.begin(), "webrtc");
        if (position("webrtc") == web.carriers.size())
            throw std::invalid_argument("web.rtc_listen is set but web.carriers has no \"webrtc\"");
        web.rtc_fallback = position("webrtc") > position("websocket");
    } else if (!web.rtc_public_ip.empty()) {
        throw std::invalid_argument("web.rtc_public_ip requires web.rtc_listen");
    }
    if (rtc_listen.empty() && position("webrtc") < web.carriers.size())
        throw std::invalid_argument("web.carriers has \"webrtc\" but web.rtc_listen is not set");
    if (!web.enabled) return;
    if (web.hosts.empty()) throw std::invalid_argument("web.hosts is required when tls_domain is not set");
    if (web.decoy_port == 0) throw std::invalid_argument("web.decoy is required: the site the WEB hosts serve");
    for (const auto& [host, port] : {std::pair{&config.proxy_host, config.proxy_port},
                                     std::pair{&config.control_host, config.control_port},
                                     std::pair{&config.metrics_host, config.metrics_port}}) {
        if (port != 0 && overlaps(web.listen_host, web.listen_port, *host, port))
            throw std::invalid_argument("web.listen must not reuse another listener's port");
    }
    if (overlaps(web.decoy_host, web.decoy_port, web.listen_host, web.listen_port))
        throw std::invalid_argument("web.decoy must not point at web.listen");
}

// own_tls: mtdd's own TLS for tls_domain (needs FakeTLS, see config.hpp).
void parse_own_tls(const nlohmann::json& value, Config& config, const std::filesystem::path& base) {
    if (!value.is_object()) throw std::invalid_argument("own_tls must be an object");
    for (const auto& [key, ignored] : value.items()) {
        (void)ignored;
        if (key != "cert_path" && key != "key_path" && key != "site")
            throw std::invalid_argument("unknown own_tls option: " + key);
    }
    auto& own = config.own_tls;
    const auto cert = text(value, "cert_path", "");
    const auto key = text(value, "key_path", "");
    if (cert.empty() || key.empty()) throw std::invalid_argument("own_tls needs cert_path and key_path");
    own.cert_path = resolve(base, cert);
    own.key_path = resolve(base, key);
    if ((config.modes & kModeEe) == 0)
        throw std::invalid_argument("own_tls serves the FakeTLS domain: modes must have \"ee\"");
    if (!config.masking)
        throw std::invalid_argument("own_tls answers in place of masking: masking must stay on");
    if (!value.contains("site") || !split_address(text(value, "site", ""), own.site_host, own.site_port) ||
        own.site_port == 0)
        throw std::invalid_argument("own_tls.site must be IPv4:port or [IPv6]:port of the HTTP site");
    if (wildcard(own.site_host))
        throw std::invalid_argument("own_tls.site must not be a wildcard address");
    if (overlaps(own.site_host, own.site_port, config.proxy_host, config.proxy_port))
        throw std::invalid_argument("own_tls.site must not point at the proxy listener");
}

} // namespace

Config Config::parse(const nlohmann::json& value, const std::filesystem::path& base) {
    if (!value.is_object()) throw std::invalid_argument("configuration must be a JSON object");
    const std::set<std::string> allowed{
        "proxy_host", "proxy_port", "public_host", "public_port", "control_host", "control_port", "allow_remote_control",
        "me_stall_reserve", "me_media_spare", "me_output_progress",
        "api_token_env", "tls_domain", "ad_tag", "users_path", "revoked_secrets_retention_days", "me_config_path", "me_secret_path",
        "workers", "reactor_backend", "worker_cpus", "accept_steering", "me_wait_limit", "max_connections", "max_handshakes",
        "max_frame_bytes", "connection_queue_bytes",
        "global_buffer_bytes", "handshake_timeout_seconds", "client_clock_skew_seconds", "idle_timeout_seconds", "shutdown_timeout_seconds",
        "server_hello_delay_min_ms", "server_hello_delay_max_ms", "server_hello_delay_auto",
        "s2c_padding_max_bytes", "server_hello_chop_bytes", "server_hello_chop_limit_bytes", "server_hello_split", "hello_masking_timeout_ms", "hello_throttle_scan_interval_ms", "hello_hold_min_ms", "hello_hold_max_ms", "hello_pace_burst", "hello_pace_refill_ms", "hello_pace_wait_max_ms", "relay_max_age_min_seconds",
        "relay_max_age_max_seconds", "relay_max_age_idle_seconds", "metadata_refresh_seconds", "fallback_host", "fallback_port", "fallback_proxy_protocol", "masking", "unique_ip_stats_path", "usage_state_path",
        "direct_fallback_enabled", "direct_fallback_dcs", "me_connections_per_dc",
        "me_clients_per_writer", "client_keepalive_seconds", "client_ack_timeout_seconds",
        "media_user_rate_kbps", "media_total_rate_kbps", "device_window_seconds", "watch_ips",
        "suspects", "fingerprint", "ja4", "cpu_affinity", "suspect_watch_score", "suspect_ban_score", "suspect_ttl_hours",
        "api_read_token_env", "control_allow",
        "metrics_host", "metrics_port", "metrics_token_env", "metrics_allow", "unique_ip_min_bytes",
        "proxy_protocol", "proxy_protocol_allow", "upstreams", "masking_scope", "me_nat_ip",
        "me_connections_per_dc_total", "me_ipv6", "me_config_v6_path", "shaping", "web", "modes", "own_tls"};
    for (const auto& [key, ignored] : value.items()) {
        (void)ignored;
        if (!allowed.contains(key)) throw std::invalid_argument("unknown configuration option: " + key);
    }
    Config config;
    config.proxy_host = text(value, "proxy_host", config.proxy_host);
    config.control_host = text(value, "control_host", config.control_host);
    if (!numeric_ip(config.proxy_host) || !numeric_ip(config.control_host))
        throw std::invalid_argument("listener hosts must be numeric IP addresses");
    config.allow_remote_control = boolean(value, "allow_remote_control", false);
    if (!config.allow_remote_control && !loopback(config.control_host))
        throw std::invalid_argument("non-loopback API requires allow_remote_control=true and a secure network/tunnel");
    config.proxy_port = static_cast<std::uint16_t>(number(value, "proxy_port", config.proxy_port, 1, 65535));
    config.public_host = text(value, "public_host", "");
    if (!config.public_host.empty() && (!numeric_ip(config.public_host) && !valid_domain(config.public_host)))
        throw std::invalid_argument("public_host must be an IP address or DNS hostname");
    if (wildcard(config.public_host))
        throw std::invalid_argument("public_host must not be an unspecified address");
    config.public_port = static_cast<std::uint16_t>(number(value, "public_port", config.proxy_port, 1, 65535));
    config.control_port = static_cast<std::uint16_t>(number(value, "control_port", config.control_port, 1, 65535));
    if (overlaps(config.proxy_host, config.proxy_port, config.control_host, config.control_port))
        throw std::invalid_argument("proxy and control listener endpoints overlap");
    config.fallback_host = text(value, "fallback_host", config.fallback_host);
    if (numeric_ip(config.fallback_host)) {
        if (wildcard(config.fallback_host))
            throw std::invalid_argument("fallback_host must not be a wildcard address");
    } else if (!valid_domain(config.fallback_host)) {
        throw std::invalid_argument("fallback_host must be an IP address or a DNS hostname");
    }
    config.fallback_port = static_cast<std::uint16_t>(number(value, "fallback_port", 0, 0, 65535));
    config.masking = boolean(value, "masking", config.masking);
    config.fallback_proxy_protocol = boolean(value, "fallback_proxy_protocol", false);
    // Only a fixed local target can expect the header; the real site of
    // tls_domain would see garbage before the ClientHello.
    if (config.fallback_proxy_protocol && config.fallback_port == 0)
        throw std::invalid_argument("fallback_proxy_protocol requires fallback_port");
    if (config.fallback_port != 0 &&
        (config.fallback_port == config.proxy_port || config.fallback_port == config.control_port))
        throw std::invalid_argument("fallback port must differ from proxy and control ports");
    config.api_token_env = text(value, "api_token_env", config.api_token_env);
    for (const auto c : config.api_token_env)
        if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '_')
            throw std::invalid_argument("api_token_env must be an environment variable name");
    config.api_read_token_env = value.contains("api_read_token_env") ? text(value, "api_read_token_env", "") : "";
    config.metrics_token_env = value.contains("metrics_token_env") ? text(value, "metrics_token_env", "") : "";
    for (const auto* name : {&config.api_read_token_env, &config.metrics_token_env})
        if (!name->empty() && (!env_name(*name) || *name == config.api_token_env))
            throw std::invalid_argument("token variables must be distinct environment variable names");
    if (!config.api_read_token_env.empty() && config.api_read_token_env == config.metrics_token_env)
        throw std::invalid_argument("token variables must be distinct environment variable names");
    config.control_allow = networks(value, "control_allow", {});
    config.watch_ips = networks(value, "watch_ips", {});
    config.proxy_protocol = boolean(value, "proxy_protocol", false);
    config.proxy_protocol_allow = networks(value, "proxy_protocol_allow", config.proxy_protocol_allow);
    if (config.proxy_protocol && config.proxy_protocol_allow.empty())
        throw std::invalid_argument("proxy_protocol requires a non-empty proxy_protocol_allow");
    config.suspects = boolean(value, "suspects", false);
    config.fingerprint = boolean(value, "fingerprint", false);
    config.ja4 = boolean(value, "ja4", false);
    config.cpu_affinity = boolean(value, "cpu_affinity", true);
    config.suspect_watch_score = static_cast<std::uint32_t>(number(value, "suspect_watch_score", 60, 0, 100));
    config.suspect_ban_score = static_cast<std::uint32_t>(number(value, "suspect_ban_score", 0, 0, 100));
    config.suspect_ttl = std::chrono::hours(number(value, "suspect_ttl_hours", 168, 1, 720));
    config.metrics_host = text(value, "metrics_host", config.metrics_host);
    if (!numeric_ip(config.metrics_host)) throw std::invalid_argument("metrics_host must be a numeric IP address");
    config.metrics_port = static_cast<std::uint16_t>(number(value, "metrics_port", config.metrics_port, 0, 65535));
    config.metrics_allow = networks(value, "metrics_allow", config.metrics_allow);
    if (config.metrics_port != 0) {
        if (config.metrics_token_env.empty() && config.metrics_allow.empty())
            throw std::invalid_argument("metrics listener needs metrics_token_env or a non-empty metrics_allow");
        if (!loopback(config.metrics_host) && config.metrics_token_env.empty() && !value.contains("metrics_allow"))
            throw std::invalid_argument("non-loopback metrics_host requires metrics_token_env or an explicit metrics_allow");
        if (overlaps(config.metrics_host, config.metrics_port, config.proxy_host, config.proxy_port) ||
            overlaps(config.metrics_host, config.metrics_port, config.control_host, config.control_port) ||
            config.metrics_port == config.fallback_port)
            throw std::invalid_argument("metrics listener endpoint overlaps another listener");
    }
    config.upstreams = parse_upstreams(value);
    if (!config.upstreams.empty() &&
        std::none_of(config.upstreams.begin(), config.upstreams.end(),
                     [](const UpstreamConfig& upstream) { return upstream.scopes.empty(); }))
        throw std::invalid_argument("upstreams need at least one enabled entry without scopes");
    config.masking_scope = text(value, "masking_scope", "");
    if (!config.masking_scope.empty()) {
        if (!scope_name(config.masking_scope))
            throw std::invalid_argument("masking_scope must be 1..32 characters [A-Za-z0-9_.-]");
        if (std::none_of(config.upstreams.begin(), config.upstreams.end(), [&](const UpstreamConfig& upstream) {
                return std::find(upstream.scopes.begin(), upstream.scopes.end(), config.masking_scope) !=
                       upstream.scopes.end();
            }))
            throw std::invalid_argument("masking_scope names a scope no enabled upstream has");
    }
    config.me_nat_ip = text(value, "me_nat_ip", "");
    if (!config.me_nat_ip.empty() && (!numeric_ip(config.me_nat_ip) || wildcard(config.me_nat_ip)))
        throw std::invalid_argument("me_nat_ip must be a specific numeric IP address");
    config.tls_domain = text(value, "tls_domain", "");
    // Without "ee" among the modes there is no FakeTLS and no domain to mask.
    bool fake_tls = true;
    if (value.contains("modes") && value.at("modes").is_array()) {
        fake_tls = std::any_of(value.at("modes").begin(), value.at("modes").end(),
                               [](const nlohmann::json& mode) { return mode == "ee"; });
    }
    if ((fake_tls || !config.tls_domain.empty()) && !valid_domain(config.tls_domain))
        throw std::invalid_argument("tls_domain must be a DNS hostname");
    // ad_tag is optional: absent (or an all-zero value) means the proxy runs
    // without a sponsored channel, and RPC_PROXY_REQ omits the tag block. When
    // present it must be 32 hexadecimal characters and not all zero.
    config.ad_tag.fill(0);
    if (value.contains("ad_tag")) {
        const auto tag = text(value, "ad_tag", "");
        if (tag.size() != 32) throw std::invalid_argument("ad_tag must have 32 hexadecimal characters");
        for (std::size_t i{}; i < config.ad_tag.size(); ++i)
            config.ad_tag[i] = static_cast<std::uint8_t>((hex_digit(tag[i * 2]) << 4) | hex_digit(tag[i * 2 + 1]));
        if (std::all_of(config.ad_tag.begin(), config.ad_tag.end(), [](auto byte) { return byte == 0; }))
            throw std::invalid_argument("ad_tag must not be all zero when set");
    }
    config.users_path = resolve(base, text(value, "users_path", "users.json"));
    config.revoked_secrets_retention_days = static_cast<std::uint32_t>(
        number(value, "revoked_secrets_retention_days", 30, 0, 3650));
    if (value.contains("me_config_path")) config.me_config_path = resolve(base, text(value, "me_config_path", ""));
    if (value.contains("me_secret_path")) config.me_secret_path = resolve(base, text(value, "me_secret_path", ""));
    if (config.me_config_path.empty() != config.me_secret_path.empty())
        throw std::invalid_argument("me_config_path and me_secret_path must be provided together");
    const auto me_ipv6 = text(value, "me_ipv6", "auto");
    if (me_ipv6 == "auto") {
        config.me_ipv6 = Config::MeIpv6::automatic;
    } else if (me_ipv6 == "on") {
        config.me_ipv6 = Config::MeIpv6::on;
    } else if (me_ipv6 == "off") {
        config.me_ipv6 = Config::MeIpv6::off;
    } else {
        throw std::invalid_argument("me_ipv6 must be \"auto\", \"on\" or \"off\"");
    }
    if (value.contains("me_config_v6_path")) config.me_config_v6_path = resolve(base, text(value, "me_config_v6_path", ""));
    if (!config.me_config_v6_path.empty() && config.me_ipv6 == Config::MeIpv6::off)
        throw std::invalid_argument("me_config_v6_path requires me_ipv6 \"auto\" or \"on\"");
    config.unique_ip_min_bytes = number(value, "unique_ip_min_bytes", config.unique_ip_min_bytes, 0, 1ULL << 40);
    if (value.contains("unique_ip_stats_path")) {
        config.unique_ip_stats_path = resolve(base, text(value, "unique_ip_stats_path", ""));
        if (config.unique_ip_stats_path == config.users_path ||
            config.unique_ip_stats_path == config.me_config_path ||
            config.unique_ip_stats_path == config.me_secret_path ||
            (!config.me_config_v6_path.empty() && config.unique_ip_stats_path == config.me_config_v6_path))
            throw std::invalid_argument("unique IP statistics must use a separate file");
    }
    if (value.contains("usage_state_path")) {
        config.usage_state_path = resolve(base, text(value, "usage_state_path", ""));
        if (config.usage_state_path == config.users_path ||
            config.usage_state_path == config.me_config_path ||
            config.usage_state_path == config.me_secret_path ||
            (!config.me_config_v6_path.empty() && config.usage_state_path == config.me_config_v6_path) ||
            (!config.usage_state_path.empty() && config.usage_state_path == config.unique_ip_stats_path))
            throw std::invalid_argument("usage state must use a separate file");
    }
    config.workers = static_cast<std::uint32_t>(number(value, "workers", 0, 0, 256));
    const auto backend = text(value, "reactor_backend", "epoll");
    if (backend == "epoll") config.reactor_backend = ReactorBackend::epoll;
    else if (backend == "io_uring") config.reactor_backend = ReactorBackend::io_uring;
    else if (backend == "auto") config.reactor_backend = ReactorBackend::automatic;
    else throw std::invalid_argument("reactor_backend must be \"epoll\", \"io_uring\" or \"auto\"");
    // An explicit empty list selects the same automatic placement as omission.
    if (value.contains("worker_cpus") && value.at("worker_cpus") != "") {
        config.worker_cpus = text(value, "worker_cpus", "");
    }
    (void)config.worker_cpu_ids();
    const auto steering = text(value, "accept_steering", "hash");
    if (steering == "hash") config.accept_steering = AcceptSteering::hash;
    else if (steering == "cpu") config.accept_steering = AcceptSteering::cpu;
    else if (steering == "numa") config.accept_steering = AcceptSteering::numa;
    else throw std::invalid_argument("accept_steering must be \"hash\", \"cpu\" or \"numa\"");
    if (config.accept_steering != AcceptSteering::hash && !config.cpu_affinity)
        throw std::invalid_argument("accept_steering requires cpu_affinity=true");
    config.me_wait_limit = static_cast<std::uint32_t>(
        number(value, "me_wait_limit", config.me_wait_limit, 1, 1000000));
    config.me_stall_reserve = boolean(value, "me_stall_reserve", false);
    config.me_media_spare = boolean(value, "me_media_spare", false);
    config.me_output_progress = boolean(value, "me_output_progress", false);
    config.me_connections_per_dc = static_cast<std::uint32_t>(
        number(value, "me_connections_per_dc", config.me_connections_per_dc, 1, 24));
    // 0 (the default) keeps the per-reactor limit as the only bound.
    config.me_connections_per_dc_total = static_cast<std::uint32_t>(
        number(value, "me_connections_per_dc_total", 0, 0, 1024));
    config.me_clients_per_writer = static_cast<std::uint32_t>(
        number(value, "me_clients_per_writer", config.me_clients_per_writer, 1, 1000000));
    if (value.contains("max_connections")) {
        config.max_connections = static_cast<std::uint32_t>(
            number(value, "max_connections", 0, 1, 1000000));
    }
    if (value.contains("max_handshakes")) {
        config.max_handshakes = static_cast<std::uint32_t>(
            number(value, "max_handshakes", 0, 1, 1000000));
    }
    config.max_frame_bytes = static_cast<std::size_t>(number(value, "max_frame_bytes", config.max_frame_bytes, 4096, 16 * 1024 * 1024));
    config.connection_queue_bytes = static_cast<std::size_t>(number(value, "connection_queue_bytes", config.connection_queue_bytes, 4096, 16 * 1024 * 1024));
    const auto minimum_buffer_budget = 2 * config.max_frame_bytes + 2 * config.connection_queue_bytes + 65536;
    if (value.contains("global_buffer_bytes")) {
        config.global_buffer_bytes = static_cast<std::size_t>(number(
            value, "global_buffer_bytes", 0, config.connection_queue_bytes, kMaxGlobalBufferBytes));
        config.global_buffer_auto = false;
    } else {
        // A quarter of the memory this process may use. An explicit worker
        // count still gets its per-reactor minimum: auto-sizing must never turn
        // a valid config into a startup failure on a small host.
        auto derived = default_global_buffer_bytes(detect_memory_limit_bytes());
        derived = std::max<std::uint64_t>(
            derived, std::uint64_t{std::max(config.workers, 1U)} * minimum_buffer_budget);
        config.global_buffer_bytes = static_cast<std::size_t>(derived);
        config.global_buffer_auto = true;
    }
    if (config.global_buffer_bytes < minimum_buffer_budget)
        throw std::invalid_argument("global_buffer_bytes must cover two maximum frames, two queues and 64 KiB overhead");
    if (config.workers != 0 &&
        config.global_buffer_bytes / config.workers < minimum_buffer_budget)
        throw std::invalid_argument(
            "global_buffer_bytes is too small for the configured workers: each reactor "
            "needs at least 2*max_frame_bytes + 2*connection_queue_bytes + 64 KiB; "
            "reduce workers or raise global_buffer_bytes");
    config.handshake_timeout = std::chrono::seconds(number(value, "handshake_timeout_seconds", 15, 1, 120));
    config.client_clock_skew_seconds =
        static_cast<std::uint32_t>(number(value, "client_clock_skew_seconds", 120, 0, 86400));
    // A minimum alone is a fixed delay (the maximum defaults to it).
    const auto max_delay = static_cast<std::uint64_t>(Config::kMaxServerHelloDelay.count());
    const auto delay_min = number(value, "server_hello_delay_min_ms", 0, 0, max_delay);
    config.server_hello_delay_min = std::chrono::milliseconds(delay_min);
    config.server_hello_delay_max = std::chrono::milliseconds(
        number(value, "server_hello_delay_max_ms", delay_min, 0, max_delay));
    if (config.server_hello_delay_min > config.server_hello_delay_max)
        throw std::invalid_argument("server_hello_delay_min_ms must not exceed server_hello_delay_max_ms");
    config.server_hello_delay_auto = boolean(value, "server_hello_delay_auto", true);
    config.s2c_padding_max_bytes = static_cast<std::uint32_t>(
        number(value, "s2c_padding_max_bytes", config.s2c_padding_max_bytes, 0, 15));
    config.server_hello_chop_bytes = static_cast<std::uint32_t>(
        number(value, "server_hello_chop_bytes", config.server_hello_chop_bytes, 0, 1400));
    if (config.server_hello_chop_bytes != 0 && config.server_hello_chop_bytes < 16)
        throw std::invalid_argument("server_hello_chop_bytes must be 0 or 16..1400");
    config.server_hello_chop_limit_bytes = static_cast<std::uint32_t>(
        number(value, "server_hello_chop_limit_bytes", config.server_hello_chop_limit_bytes, 1, 65536));
    {
        const auto split = text(value, "server_hello_split", "off");
        if (split == "off") config.server_hello_split = Config::ServerHelloSplit::off;
        else if (split == "record") config.server_hello_split = Config::ServerHelloSplit::record;
        else if (split == "after_record") config.server_hello_split = Config::ServerHelloSplit::after_record;
        else throw std::invalid_argument("server_hello_split must be \"off\", \"record\" or \"after_record\"");
        if (config.server_hello_split != Config::ServerHelloSplit::off && config.server_hello_chop_bytes != 0)
            throw std::invalid_argument("server_hello_split and server_hello_chop_bytes are exclusive");
    }
    config.hello_masking_timeout = std::chrono::milliseconds(
        number(value, "hello_masking_timeout_ms", config.hello_masking_timeout.count(), 0, 60000));
    config.hello_throttle_scan_interval = std::chrono::milliseconds(
        number(value, "hello_throttle_scan_interval_ms",
               config.hello_throttle_scan_interval.count(), 0, 3600000));
    const auto max_hold = static_cast<std::uint64_t>(Config::kMaxHelloHold.count());
    const auto hold_min = number(value, "hello_hold_min_ms", 0, 0, max_hold);
    config.hello_hold_min = std::chrono::milliseconds(hold_min);
    config.hello_hold_max =
        std::chrono::milliseconds(number(value, "hello_hold_max_ms", hold_min, 0, max_hold));
    if (config.hello_hold_min > config.hello_hold_max)
        throw std::invalid_argument("hello_hold_min_ms must not exceed hello_hold_max_ms");
    config.hello_pace_burst = static_cast<std::uint32_t>(number(value, "hello_pace_burst", 0, 0, 64));
    config.hello_pace_refill = std::chrono::milliseconds(number(value, "hello_pace_refill_ms", 6000, 100, 600000));
    config.hello_pace_wait_max = std::chrono::milliseconds(number(value, "hello_pace_wait_max_ms", 10000, 0, 60000));
    // Behind a PROXY-protocol front the accepted socket is the front's: its
    // window does not reach the client.
    if (config.proxy_protocol && config.hello_hold_max.count() > 0)
        throw std::invalid_argument("hello_hold_*_ms cannot be used with proxy_protocol");
    const auto age_min = number(value, "relay_max_age_min_seconds", 0, 0, 7 * 86400);
    config.relay_max_age_min = std::chrono::seconds(age_min);
    config.relay_max_age_max = std::chrono::seconds(
        number(value, "relay_max_age_max_seconds", age_min, 0, 7 * 86400));
    if (config.relay_max_age_min > config.relay_max_age_max)
        throw std::invalid_argument("relay_max_age_min_seconds must not exceed relay_max_age_max_seconds");
    config.relay_max_age_idle = std::chrono::seconds(
        number(value, "relay_max_age_idle_seconds", config.relay_max_age_idle.count(), 1, 3600));
    config.idle_timeout = std::chrono::seconds(number(value, "idle_timeout_seconds", 1800, 30, 86400));
    config.shutdown_timeout = std::chrono::seconds(number(value, "shutdown_timeout_seconds", 10, 1, 120));
    config.metadata_refresh = std::chrono::seconds(number(value, "metadata_refresh_seconds", 3600, 60, 86400));
    config.client_keepalive = std::chrono::seconds(number(value, "client_keepalive_seconds", 60, 0, 7200));
    config.client_ack_timeout = std::chrono::seconds(number(value, "client_ack_timeout_seconds", 90, 0, 3600));
    if (value.contains("shaping")) config.shaping = parse_shaping(value.at("shaping"));
    // Legacy keys: the download rule without burst or DC selection.
    if (value.contains("media_user_rate_kbps") || value.contains("media_total_rate_kbps")) {
        if (value.contains("shaping") && value.at("shaping").contains("media_download"))
            throw std::invalid_argument(
                "media_user_rate_kbps/media_total_rate_kbps and shaping.media_download are "
                "mutually exclusive; use shaping.media_download");
        config.shaping.media_download.user_kbps =
            number(value, "media_user_rate_kbps", 0, 0, kMaxShapingRateKbps);
        config.shaping.media_download.total_kbps =
            number(value, "media_total_rate_kbps", 0, 0, kMaxShapingRateKbps);
    }
    config.device_window = std::chrono::seconds(number(value, "device_window_seconds", 900, 60, 86400));
    if (config.client_ack_timeout.count() != 0 && config.client_ack_timeout.count() < 10)
        throw std::invalid_argument("client_ack_timeout_seconds must be 0 or at least 10");
    config.direct_fallback_enabled =
        boolean(value, "direct_fallback_enabled", config.direct_fallback_enabled);
    if (value.contains("direct_fallback_dcs")) {
        const auto& dcs = value.at("direct_fallback_dcs");
        if (!dcs.is_array()) throw std::invalid_argument("direct_fallback_dcs must be an array");
        std::set<std::int16_t> seen;
        for (const auto& field : dcs) {
            if (!field.is_number_integer()) {
                throw std::invalid_argument("direct_fallback_dcs entries must be integers");
            }
            const auto raw = field.get<std::int64_t>();
            if (raw == 0 || raw < -5 || raw > 5) {
                throw std::invalid_argument(
                    "direct_fallback_dcs supports only signed DCs +/-1..5 (no 203/CDN)");
            }
            const auto dc = static_cast<std::int16_t>(raw);
            if (!seen.insert(dc).second) {
                throw std::invalid_argument("direct_fallback_dcs contains a duplicate DC");
            }
            config.direct_fallback_dcs.push_back(dc);
        }
    }
    std::optional<bool> web_forced;
    if (value.contains("modes")) {
        const auto& list = value.at("modes");
        std::vector<std::string> names;
        bool strings = list.is_array();
        if (strings) {
            for (const auto& item : list) {
                if (!item.is_string()) {
                    strings = false;
                    break;
                }
                names.push_back(item.get<std::string>());
            }
        }
        const auto modes = strings ? parse_mode_names(names) : std::nullopt;
        if (!modes) throw std::invalid_argument("modes must be a non-empty list of \"ee\", \"dd\" and \"web\"");
        config.modes = *modes;
        web_forced = (config.modes & kModeWeb) != 0;
        if (*web_forced && !value.contains("web"))
            throw std::invalid_argument("modes has \"web\": add the web section (decoy, hosts)");
    }
    if (value.contains("web")) {
        parse_web(value.at("web"), config, base, web_forced);
    } else {
        config.web.token_key_path = config.users_path.parent_path() / "web-token.key";
    }
    if (!web_forced) {
        config.modes = static_cast<std::uint8_t>(kModeEe | (config.web.enabled ? kModeWeb : 0));
    }
    if (value.contains("own_tls")) parse_own_tls(value.at("own_tls"), config, base);
    return config;
}

Config Config::load(const std::filesystem::path& path) {
    struct Fd {
        int value;
        ~Fd() { if (value >= 0) ::close(value); }
    } file{::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
    if (file.value < 0) throw std::runtime_error("cannot open configuration file");
    struct stat info{};
    if (::fstat(file.value, &info) != 0 || !S_ISREG(info.st_mode))
        throw std::runtime_error("configuration must be a regular, non-symlink file");
    if (info.st_size < 0 || static_cast<std::uint64_t>(info.st_size) > max_config_bytes)
        throw std::invalid_argument("configuration file is too large");
    std::string bytes;
    bytes.reserve(static_cast<std::size_t>(info.st_size));
    std::array<char, 4096> chunk{};
    while (true) {
        const ssize_t got = ::read(file.value, chunk.data(), chunk.size());
        if (got == 0) break;
        if (got < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("cannot read configuration file");
        }
        bytes.append(chunk.data(), static_cast<std::size_t>(got));
        if (bytes.size() > max_config_bytes) throw std::invalid_argument("configuration file is too large");
    }
    try {
        return parse(nlohmann::json::parse(bytes), std::filesystem::absolute(path).parent_path());
    } catch (const nlohmann::json::exception&) {
        throw std::invalid_argument("invalid JSON configuration");
    }
}
ShapingConfig parse_shaping(const nlohmann::json& value, const ShapingConfig& base) {
    if (!value.is_object()) throw std::invalid_argument("shaping must be an object");
    ShapingConfig shaping = base;
    for (const auto& [key, rule] : value.items()) {
        if (key == "media_download") {
            shaping.media_download = parse_shaping_rule(rule, key, base.media_download);
        } else if (key == "media_upload") {
            shaping.media_upload = parse_shaping_rule(rule, key, base.media_upload);
        } else {
            throw std::invalid_argument("unknown configuration option: shaping." + key);
        }
    }
    return shaping;
}

nlohmann::json shaping_view(const ShapingConfig& shaping) {
    return {{"media_download", shaping_rule_view(shaping.media_download)},
            {"media_upload", shaping_rule_view(shaping.media_upload)}};
}

std::vector<int> Config::worker_cpu_ids() const {
    if (worker_cpus.empty()) return {};
    if (!cpu_affinity || workers == 0)
        throw std::invalid_argument("worker_cpus requires cpu_affinity=true and explicit workers");
    const char* cursor = worker_cpus.data();
    const char* end = cursor + worker_cpus.size();
    auto read_id = [&]() {
        int id = 0;
        const auto result = std::from_chars(cursor, end, id);
        if (result.ec != std::errc{} || *cursor == '-' || id >= CPU_SETSIZE)
            throw std::invalid_argument("invalid CPU in worker_cpus");
        cursor = result.ptr;
        return id;
    };
    std::vector<int> ids;
    std::array<bool, CPU_SETSIZE> seen{};
    for (;;) {
        const int first = read_id();
        int last = first;
        if (cursor != end && *cursor == '-') {
            ++cursor;
            last = read_id();
        }
        if (last < first) throw std::invalid_argument("descending worker_cpus range");
        for (int id = first; id <= last; ++id) {
            if (seen[id]) throw std::invalid_argument("duplicate CPU in worker_cpus");
            seen[id] = true;
            ids.push_back(id);
        }
        if (cursor == end) break;
        if (*cursor++ != ',') throw std::invalid_argument("invalid worker_cpus separator");
    }
    if (ids.size() != workers)
        throw std::invalid_argument("worker_cpus must contain one CPU per worker");
    return ids;
}

nlohmann::json Config::public_view() const {
    nlohmann::json dcs = nlohmann::json::array();
    for (const auto dc : direct_fallback_dcs) dcs.push_back(dc);
    nlohmann::json upstream_views = nlohmann::json::array();
    for (const auto& upstream : upstreams) {
        nlohmann::json view{{"name", upstream.name},
                            {"type", upstream.type == UpstreamConfig::Type::socks5 ? "socks5" : "direct"},
                            {"interface", upstream.interface},
                            {"bind_address", upstream.bind_address},
                            {"weight", upstream.weight},
                            {"scopes", upstream.scopes}};
        if (upstream.type == UpstreamConfig::Type::socks5) {
            view["address"] = upstream.host.find(':') == std::string::npos
                                  ? upstream.host + ":" + std::to_string(upstream.port)
                                  : "[" + upstream.host + "]:" + std::to_string(upstream.port);
            view["auth"] = !upstream.username.empty();  // credentials are never shown
        }
        upstream_views.push_back(std::move(view));
    }
    return {
        {"proxy_host", proxy_host},
        {"proxy_port", proxy_port},
        {"public_host", public_host},
        {"public_port", public_port},
        {"control_host", control_host},
        {"control_port", control_port},
        {"allow_remote_control", allow_remote_control},
        {"control_allow", control_allow},
        {"proxy_protocol", proxy_protocol},
        {"proxy_protocol_allow", proxy_protocol_allow},
        {"metrics_host", metrics_host},
        {"metrics_port", metrics_port},
        {"metrics_allow", metrics_allow},
        {"api_token_env", api_token_env},
        {"api_read_token_env", api_read_token_env},
        {"metrics_token_env", metrics_token_env},
        {"fallback_host", fallback_host},
        {"fallback_port", fallback_port},
        {"fallback_proxy_protocol", fallback_proxy_protocol},
        {"masking", masking},
        {"modes", mode_names(modes)},
        {"tls_domain", tls_domain},
        {"ad_tag_set", std::any_of(ad_tag.begin(), ad_tag.end(), [](auto b) { return b != 0; })},
        {"users_path", users_path.string()},
        {"revoked_secrets_retention_days", revoked_secrets_retention_days},
        {"unique_ip_stats_path", unique_ip_stats_path.string()},
        {"usage_state_path", usage_state_path.string()},
        {"unique_ip_min_bytes", unique_ip_min_bytes},
        {"me_config_path", me_config_path.string()},
        {"me_secret_path", me_secret_path.string()},
        {"me_ipv6", me_ipv6 == MeIpv6::off ? "off" : me_ipv6 == MeIpv6::on ? "on" : "auto"},
        {"me_config_v6_path", me_config_v6_path.string()},
        {"workers", workers},
        {"reactor_backend", reactor_backend == ReactorBackend::epoll      ? "epoll"
                            : reactor_backend == ReactorBackend::io_uring ? "io_uring"
                                                                          : "auto"},
        {"cpu_affinity", cpu_affinity},
        {"worker_cpus", worker_cpus},
        {"accept_steering", accept_steering == AcceptSteering::hash  ? "hash"
                            : accept_steering == AcceptSteering::cpu ? "cpu"
                                                                     : "numa"},
        {"me_wait_limit", me_wait_limit},
        {"me_stall_reserve", me_stall_reserve},
        {"me_media_spare", me_media_spare},
        {"me_output_progress", me_output_progress},
        {"max_connections", max_connections},
        {"me_connections_per_dc", me_connections_per_dc},
        {"me_connections_per_dc_total", me_connections_per_dc_total},
        {"me_clients_per_writer", me_clients_per_writer},
        {"max_handshakes", max_handshakes},
        {"max_frame_bytes", max_frame_bytes},
        {"connection_queue_bytes", connection_queue_bytes},
        {"global_buffer_bytes", global_buffer_bytes},
        {"handshake_timeout_seconds", handshake_timeout.count()},
        {"client_clock_skew_seconds", client_clock_skew_seconds},
        {"server_hello_delay_min_ms", server_hello_delay_min.count()},
        {"server_hello_delay_max_ms", server_hello_delay_max.count()},
        {"server_hello_delay_auto", server_hello_delay_auto},
        {"s2c_padding_max_bytes", s2c_padding_max_bytes},
        {"server_hello_chop_bytes", server_hello_chop_bytes},
        {"server_hello_chop_limit_bytes", server_hello_chop_limit_bytes},
        {"server_hello_split", server_hello_split == ServerHelloSplit::record         ? "record"
                               : server_hello_split == ServerHelloSplit::after_record ? "after_record"
                                                                                      : "off"},
        {"hello_masking_timeout_ms", hello_masking_timeout.count()},
        {"hello_throttle_scan_interval_ms", hello_throttle_scan_interval.count()},
        {"hello_hold_min_ms", hello_hold_min.count()},
        {"hello_hold_max_ms", hello_hold_max.count()},
        {"hello_pace_burst", hello_pace_burst},
        {"hello_pace_refill_ms", hello_pace_refill.count()},
        {"hello_pace_wait_max_ms", hello_pace_wait_max.count()},
        {"relay_max_age_min_seconds", relay_max_age_min.count()},
        {"relay_max_age_max_seconds", relay_max_age_max.count()},
        {"relay_max_age_idle_seconds", relay_max_age_idle.count()},
        {"idle_timeout_seconds", idle_timeout.count()},
        {"shutdown_timeout_seconds", shutdown_timeout.count()},
        {"metadata_refresh_seconds", metadata_refresh.count()},
        {"direct_fallback_enabled", direct_fallback_enabled},
        {"direct_fallback_dcs", std::move(dcs)},
        {"upstreams", std::move(upstream_views)},
        {"masking_scope", masking_scope},
        {"me_nat_ip", me_nat_ip},
        {"shaping", shaping_view(shaping)},
        {"own_tls",
         own_tls.enabled()
             ? nlohmann::json{{"cert_path", own_tls.cert_path.string()},
                              {"key_path", own_tls.key_path.string()},
                              {"site", (own_tls.site_host.find(':') != std::string::npos
                                            ? "[" + own_tls.site_host + "]"
                                            : own_tls.site_host) +
                                           ":" + std::to_string(own_tls.site_port)}}
             : nlohmann::json(nullptr)},
        {"web",
         {{"enabled", web.enabled},
          {"listen", (web.listen_host.find(':') != std::string::npos ? "[" + web.listen_host + "]"
                                                                     : web.listen_host) +
                         ":" + std::to_string(web.listen_port)},
          {"trusted_proxies", web.trusted_proxies},
          {"hosts", web.hosts},
          {"base_path", web.base_path},
          {"carrier", web.carrier},
          {"carriers", web.carriers},
          {"http2", web.http2},
          {"users", web.users},
          {"decoy", (web.decoy_host.find(':') != std::string::npos ? "[" + web.decoy_host + "]"
                                                                   : web.decoy_host) +
                        ":" + std::to_string(web.decoy_port)},
          {"token_key_path", web.token_key_path.string()},
          {"tls_cert_path", web.tls_cert_path.string()},
          {"tls_key_path", web.tls_key_path.string()},
          {"tls_session_tickets", web.tls_session_tickets},
          {"long_poll_seconds", web.long_poll.count()},
          {"reconnect_grace_seconds", web.reconnect_grace.count()},
          {"idle_grace_seconds", web.idle_grace.count()},
          {"batch_bytes", web.batch_bytes},
          {"max_sessions", web.max_sessions},
          {"queue_high_water_bytes", web.queue_high_water_bytes},
          {"max_sessions_per_user", web.max_sessions_per_user},
          {"max_streams_per_session", web.max_streams_per_session},
          {"node_id", web.node_id},
          {"rotate_kib_min", web.rotate_kib_min},
          {"rotate_kib_max", web.rotate_kib_max},
          {"rotate_seconds_min", web.rotate_seconds_min.count()},
          {"rotate_seconds_max", web.rotate_seconds_max.count()},
          {"pad_bucket_max_bytes", web.pad_bucket_max},
          {"coalesce_ms", web.coalesce.count()},
          {"stall_seconds", web.stall.count()},
          {"stall_rotate_seconds_min", web.stall_rotate_seconds_min.count()},
          {"stall_rotate_seconds_max", web.stall_rotate_seconds_max.count()},
          {"stripes", web.stripes},
          {"stripe_kib_min", web.stripe_kib_min},
          {"stripe_kib_max", web.stripe_kib_max},
           {"stripe_resend_ms", web.stripe_resend.count()},
           {"rtc_listen", rtc_listen_view(web.rtc_listen)},
           {"rtc_return_seconds", web.rtc_return.count()},
           {"rtc_public_ip", web.rtc_public_ip},
           {"rtc_delay_seconds", web.rtc_delay.count()},
           {"rtc_probe_ms", web.rtc_probe.count()},
           {"rtc_standby_seconds", web.rtc_standby.count()},
           {"rtc_retry_seconds", web.rtc_retry.count()},
           {"rtc_attempts", web.rtc_attempts},
           {"rtc_buffer_kib", web.rtc_buffer_kib},
           {"max_rtc_associations", web.max_rtc_associations},
           {"max_rtc_associations_per_user", web.max_rtc_associations_per_user}}},
        {"ja4", ja4},
        {"device_window_seconds", device_window.count()}};
}

nlohmann::json Config::security_posture() const {
    const bool metrics_on = metrics_port != 0;
    return {
        {"api", {{"host", control_host},
                 {"loopback_only", loopback(control_host)},
                 {"read_token", !api_read_token_env.empty()},
                 {"allowlist_entries", control_allow.size()}}},
        {"metrics", {{"enabled", metrics_on},
                     {"host", metrics_on ? nlohmann::json(metrics_host) : nlohmann::json(nullptr)},
                     {"loopback_only", metrics_on && loopback(metrics_host)},
                     {"token", metrics_on && !metrics_token_env.empty()},
                     {"allowlist_entries", metrics_allow.size()}}},
        {"masking", masking},
        {"proxy_protocol", {{"enabled", proxy_protocol},
                            {"allowlist_entries", proxy_protocol ? proxy_protocol_allow.size() : 0}}},
        {"tls_domain_set", !tls_domain.empty()},
        {"global_connection_cap", max_connections != 0},
        {"handshake_cap", max_handshakes != 0}};
}

} // namespace mtdd
