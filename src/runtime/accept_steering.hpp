#pragma once

#include <linux/filter.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

// Config::accept_steering: a classic BPF program on the SO_REUSEPORT group of
// the proxy listeners picks the reactor by the CPU that handles the SYN. Packets
// of one flow keep arriving on that CPU (RSS/RPS hash the same 4-tuple), so the
// connection is then processed and read near one cache instead of two.
namespace mtdd::detail {

// "0-3,8" as sysfs prints it. Malformed input gives an empty list.
inline std::vector<int> parse_cpu_list(std::string_view text) {
    constexpr int kMaxCpu = 8191;
    while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) text.remove_suffix(1);
    std::vector<int> cpus;
    const char* cursor = text.data();
    const char* const end = cursor + text.size();
    while (cursor != end) {
        int first = 0;
        auto parsed = std::from_chars(cursor, end, first);
        if (parsed.ec != std::errc{} || first < 0 || first > kMaxCpu) return {};
        cursor = parsed.ptr;
        int last = first;
        if (cursor != end && *cursor == '-') {
            parsed = std::from_chars(cursor + 1, end, last);
            if (parsed.ec != std::errc{} || last < first || last > kMaxCpu) return {};
            cursor = parsed.ptr;
        }
        for (int cpu = first; cpu <= last; ++cpu) cpus.push_back(cpu);
        if (cursor == end) break;
        if (*cursor != ',' || ++cursor == end) return {};
    }
    return cpus;
}

struct CpuTargets {
    int cpu{0};
    std::vector<std::uint32_t> reactors;  // empty: leave it to the kernel's hash
};

// Reactors pinned inside the first of `levels` (nearest CPUs first) that has any.
inline std::vector<std::uint32_t> nearest_reactors(const std::vector<int>& reactor_cpus,
                                                   const std::vector<std::vector<int>>& levels) {
    std::vector<std::uint32_t> found;
    for (const auto& level : levels) {
        for (std::size_t index = 0; index < reactor_cpus.size(); ++index) {
            if (std::find(level.begin(), level.end(), reactor_cpus[index]) != level.end())
                found.push_back(static_cast<std::uint32_t>(index));
        }
        if (!found.empty()) break;
    }
    return found;
}

// Returns the listener index for the current CPU, a random one when several
// reactors are equally near, or an out-of-range index, which the kernel answers
// with its own hash. (Not the packet hash: drivers may leave it zero.) Empty
// when every CPU would use the hash anyway or the program would be too long.
inline std::vector<sock_filter> accept_program(const std::vector<CpuTargets>& targets,
                                               std::size_t reactors) {
    const auto stmt = [](unsigned code, std::uint32_t k) {
        return sock_filter{static_cast<std::uint16_t>(code), 0, 0, k};
    };
    // Falls through when A == k, else skips one instruction.
    const auto unless_skip = [](std::uint32_t k) {
        return sock_filter{BPF_JMP | BPF_JEQ | BPF_K, 0, 1, k};
    };
    const auto ancillary = [&](int offset) {
        return stmt(BPF_LD | BPF_W | BPF_ABS, static_cast<std::uint32_t>(SKF_AD_OFF + offset));
    };
    std::vector<sock_filter> program{ancillary(SKF_AD_CPU)};
    std::map<std::vector<std::uint32_t>, std::vector<std::size_t>> groups;  // -> jumps to patch
    for (const auto& target : targets) {
        if (target.reactors.empty() || target.reactors.size() >= reactors) continue;
        program.push_back(unless_skip(static_cast<std::uint32_t>(target.cpu)));
        if (target.reactors.size() == 1) {
            program.push_back(stmt(BPF_RET | BPF_K, target.reactors.front()));
        } else {
            groups[target.reactors].push_back(program.size());
            program.push_back(stmt(BPF_JMP | BPF_JA, 0));
        }
    }
    if (program.size() == 1) return {};
    program.push_back(stmt(BPF_RET | BPF_K, 0xffffffffU));
    for (const auto& [members, jumps] : groups) {
        for (const std::size_t jump : jumps)
            program[jump].k = static_cast<std::uint32_t>(program.size() - jump - 1);
        program.push_back(ancillary(SKF_AD_RANDOM));
        program.push_back(stmt(BPF_ALU | BPF_MOD | BPF_K, static_cast<std::uint32_t>(members.size())));
        for (std::size_t index = 0; index + 1 < members.size(); ++index) {
            program.push_back(unless_skip(static_cast<std::uint32_t>(index)));
            program.push_back(stmt(BPF_RET | BPF_K, members[index]));
        }
        program.push_back(stmt(BPF_RET | BPF_K, members.back()));
    }
    if (program.size() > BPF_MAXINSNS) return {};
    return program;
}

// The reactor that took most of the new connections of one window, when that is
// lopsided enough to say the packets arrive on too few CPUs.
inline std::optional<std::size_t> overloaded_reactor(std::span<const std::uint64_t> accepted) {
    constexpr std::uint64_t kMinimum = 1000;
    std::uint64_t total = 0;
    for (const auto count : accepted) total += count;
    if (accepted.size() < 2 || total < kMinimum) return std::nullopt;
    const auto top = std::max_element(accepted.begin(), accepted.end());
    const std::uint64_t percent = accepted.size() > 2 ? 50 : 90;
    if (*top * 100 <= total * percent) return std::nullopt;
    return static_cast<std::size_t>(top - accepted.begin());
}

}  // namespace mtdd::detail
