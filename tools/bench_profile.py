#!/usr/bin/env python3
"""Symbolize a stack-sample file written by mtdd_bench_connections --profile.

    python3 tools/bench_profile.py PROFILE [--top N] [--inclusive]

Prints the share of samples per function: self (leaf frame) and inclusive
(anywhere on the stack). Frames in the benchmark's own executable are named
with addr2line (it carries debug info); shared libraries by their nearest
dynamic symbol, which for stripped libraries such as libcrypto only names
the library region. Return addresses are moved back one byte so a call is
attributed to its caller's line.
"""

import argparse
import bisect
import collections
import subprocess


def parse(path):
    maps, samples = [], []
    with open(path) as handle:
        for line in handle:
            if line.startswith("map "):
                fields = line[4:].split()
                if len(fields) < 6 or "x" not in fields[1]:
                    continue
                low, high = (int(x, 16) for x in fields[0].split("-"))
                maps.append((low, high, int(fields[2], 16), fields[5]))
            elif line.startswith("s"):
                fields = line[1:].split()
                weight = int(fields[0]) if fields else 1
                samples.append((weight, [int(x, 16) for x in fields[1:]]))
    maps.sort()
    return maps, samples


def module_bases(path):
    bases = {}
    with open(path) as handle:
        for line in handle:
            if not line.startswith("map "):
                continue
            fields = line[4:].split()
            if len(fields) < 6:
                continue
            low = int(fields[0].split("-")[0], 16)
            offset = int(fields[2], 16)
            name = fields[5]
            if name not in bases or offset == 0:
                bases.setdefault(name, low - offset)
                if offset == 0:
                    bases[name] = low
    return bases


def dynamic_symbols(module):
    try:
        out = subprocess.run(["nm", "-D", "--defined-only", module], capture_output=True,
                             text=True, check=False).stdout
    except OSError:
        return [], []
    entries = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] in "TtWi":
            entries.append((int(parts[0], 16), parts[2]))
    entries.sort()
    return [e[0] for e in entries], [e[1] for e in entries]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("profile")
    parser.add_argument("--top", type=int, default=40)
    args = parser.parse_args()
    maps, samples = parse(args.profile)
    bases = module_bases(args.profile)
    starts = [m[0] for m in maps]

    def locate(address):
        index = bisect.bisect_right(starts, address) - 1
        if index < 0 or address >= maps[index][1]:
            return None, address
        module = maps[index][3]
        return module, address - bases.get(module, maps[index][0])

    wanted = collections.defaultdict(set)
    for _, stack in samples:
        for depth, address in enumerate(stack):
            module, offset = locate(address if depth == 0 else address - 1)
            if module:
                wanted[module].add(offset)
    names = {}
    for module, offsets in wanted.items():
        ordered = sorted(offsets)
        if module.endswith(".so") or ".so." in module:
            addresses, symbols = dynamic_symbols(module)
            short = module.rsplit("/", 1)[-1]
            for offset in ordered:
                index = bisect.bisect_right(addresses, offset) - 1
                names[(module, offset)] = f"{short}:{symbols[index] if index >= 0 else '?'}"
            continue
        out = subprocess.run(["addr2line", "-f", "-C", "-e", module] + [hex(o) for o in ordered],
                             capture_output=True, text=True, check=False).stdout.splitlines()
        for i, offset in enumerate(ordered):
            function = out[2 * i] if 2 * i < len(out) else "?"
            # Drop the parameter list; keep lambdas whole (their name has one).
            names[(module, offset)] = function if "lambda" in function else function.split("(")[0]

    own = collections.Counter()
    for weight, stack in samples:
        leaf_module = None
        for depth, address in enumerate(stack):
            module, offset = locate(address if depth == 0 else address - 1)
            if depth == 0:
                leaf_module = (module or "?").rsplit("/", 1)[-1]
            if module and not (module.endswith(".so") or ".so." in module):
                own[f"{names.get((module, offset), '?')}  [{leaf_module}]"] += weight
                break
    self_counts = collections.Counter()
    inclusive = collections.Counter()
    for weight, stack in samples:
        seen = set()
        for depth, address in enumerate(stack):
            module, offset = locate(address if depth == 0 else address - 1)
            name = names.get((module, offset), f"?{address:x}")
            if depth == 0:
                self_counts[name] += weight
            if name not in seen:
                inclusive[name] += weight
                seen.add(name)
    total = sum(weight for weight, _ in samples) or 1
    print(f"samples: {len(samples)} (weight {total})")
    print("\n== self ==")
    for name, count in self_counts.most_common(args.top):
        print(f"{100.0 * count / total:6.2f}%  {name[:150]}")
    print("\n== self, by first frame in the executable [leaf module] ==")
    for name, count in own.most_common(args.top):
        print(f"{100.0 * count / total:6.2f}%  {name[:150]}")
    print("\n== inclusive ==")
    for name, count in inclusive.most_common(args.top):
        print(f"{100.0 * count / total:6.2f}%  {name[:150]}")


if __name__ == "__main__":
    main()
