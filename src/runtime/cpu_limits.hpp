#pragma once

#include <algorithm>
#include <charconv>
#include <cstdint>
#include <string>
#include <string_view>

namespace mtdd::detail {

inline std::uint64_t quota_cpus(std::string_view line) {
    const auto split = line.find(' ');
    if (split == line.npos) return 0;
    const auto positive = [](std::string_view token) {
        std::uint64_t value = 0;
        const auto end = token.data() + token.size();
        const auto result = std::from_chars(token.data(), end, value);
        return result.ec == std::errc{} && result.ptr == end ? value : 0;
    };
    const auto quota = positive(line.substr(0, split));
    const auto period = positive(line.substr(split + 1));
    // Keep a worker for a fractional CPU without overflowing on large quotas.
    return quota && period ? 1 + (quota - 1) / period : 0;
}

inline std::size_t auto_workers(std::size_t hardware, std::size_t affinity,
                                std::string group, auto read_max) {
    std::size_t count = affinity ? affinity : std::max<std::size_t>(hardware, 1);
    if (group.empty() || group.front() != '/') return count;
    // A namespace-relative path outside the visible hierarchy can only
    // reliably tell us about the mounted root.
    if (group == "/.." || group.starts_with("/../")) group = "/";
    while (true) {
        const auto limit = quota_cpus(read_max(group));
        if (limit && limit < count) count = static_cast<std::size_t>(limit);
        if (group == "/" || count == 1) return count;
        group.resize(std::max<std::size_t>(1, group.rfind('/')));
    }
}

}  // namespace mtdd::detail
