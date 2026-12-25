#!/usr/bin/env python3
"""Host audit and opt-in network tuning for an mtdd server.

Read-only by default: it reads procfs/sysfs, predicts what mtdd will choose
for this host (workers, CPU pinning, relay buffer budget, listen backlog) with
the same rules as the binary, and lists safe recommendations. ``--apply``
writes only the per-NIC knobs the installer does not manage (RPS/RFS for
single-queue NICs, XPS for unmapped multi-queue NICs, IRQ spreading when
irqbalance is absent, a conntrack table ceiling when the module is loaded).
Every write is recorded in a journal; ``--revert`` restores the values still
equal to what this tool wrote. Nothing here touches CPU governors, C-states
or mitigations, and sysctls already handled by install.sh (backlogs, TCP
memory, BBR + fq) are only reported, never duplicated.

Snapshots: ``--json > before.json`` and later ``--since before.json`` print
per-CPU NIC interrupt, TCP listen drop and cpuidle deltas for that window.

Python 3.8+, standard library only; ``root`` lets tests use a synthetic tree.
"""

import argparse
import json
import math
import os
import re
import subprocess
import sys
import time
from pathlib import Path

KIB = 1024
MIB = 1024 * KIB
CPU_SETSIZE = 1024  # the binary reads its mask with sched_getaffinity(cpu_set_t)
MAX_WORKERS = 256
MAX_GLOBAL_BUFFER = 64 << 30
DEFAULT_MAX_FRAME = 2 * MIB
DEFAULT_QUEUE = 256 * KIB
# Process descriptors that are not client sockets (listeners, epoll, eventfds,
# ME pool, API, logs). Each relayed client holds two sockets.
FD_RESERVE = 64
# mtdd-nettune measured RPS on a single-queue 2 vCPU virtio node: more softirq,
# no gain. Spreading only pays off when there are CPUs left to spread to.
RPS_MIN_CPUS = 4
RFS_SOCK_FLOW_ENTRIES = 32768
CONNTRACK_FLOOR = 65536
JOURNAL = "run/mtdd-host-tuning/restore"
IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,15}$")


class Host:
    def __init__(self, root, pid="self"):
        self.root = Path(root)
        self.pid = pid

    def path(self, name):
        return self.root / name

    def text(self, name):
        try:
            return self.path(name).read_text().strip()
        except (OSError, UnicodeDecodeError):
            return None

    def number(self, name):
        value = self.text(name)
        try:
            return int(value.split()[0]) if value else None
        except ValueError:
            return None

    def proc(self, name):
        return "proc/%s/%s" % (self.pid, name)


# --- CPU lists and masks ----------------------------------------------------

def parse_cpu_list(text):
    """Kernel cpulist ("2-3,6"): ascending ranges, ids below CPU_SETSIZE."""
    cpus = []
    for part in (text or "").replace("\n", "").split(","):
        part = part.strip()
        if not part:
            continue
        first, _, last = part.partition("-")
        if not first.isdigit() or (last and not last.isdigit()):
            raise ValueError("invalid CPU list: %r" % text)
        low, high = int(first), int(last or first)
        if high < low:
            raise ValueError("descending CPU range: %s" % part)
        if high >= CPU_SETSIZE:
            raise ValueError("CPU %d is beyond %d" % (high, CPU_SETSIZE - 1))
        cpus.extend(range(low, high + 1))
    return cpus


def format_cpu_list(cpus):
    parts, cpus = [], sorted(set(cpus))
    start = prev = None
    for cpu in cpus + [None]:
        if start is not None and cpu == prev + 1:
            prev = cpu
            continue
        if start is not None:
            parts.append(str(start) if start == prev else "%d-%d" % (start, prev))
        start = prev = cpu
    return ",".join(parts)


def mask_cpus(mask):
    if not mask:
        return None
    text = mask.strip().replace(",", "")
    if not text or not re.fullmatch(r"[0-9a-fA-F]+", text):
        return None
    value = int(text, 16)
    return [cpu for cpu in range(value.bit_length()) if value >> cpu & 1]


def format_mask(cpus, like):
    groups = max(len((like or "0").split(",")), (max(cpus) // 32 + 1) if cpus else 1)
    value = sum(1 << cpu for cpu in cpus)
    return ",".join("%08x" % (value >> (32 * i) & 0xFFFFFFFF) for i in reversed(range(groups)))


def core_first(allowed, siblings):
    """Same order as mtdd::detail::core_first: one CPU per core, then SMT."""
    seen, first, rest = set(), [], []
    for cpu in allowed:
        group = siblings(cpu)
        if not group:
            return list(allowed)
        (rest if group in seen else first).append(cpu)
        seen.add(group)
    return first + rest


# --- CPU, memory, limits ------------------------------------------------------

def cgroup_entries(host):
    entries = []
    for line in (host.text(host.proc("cgroup")) or "").splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3:
            entries.append((parts[1], parts[2]))
    return entries


def cgroup_dirs(top, relative):
    """Directories from the process cgroup up to the mounted root (as the binary)."""
    current = []
    for part in Path(relative).parts:
        if part in ("/", "", "."):
            continue
        if part == "..":  # outside the visible hierarchy: only the root is trustworthy
            current = []
            break
        current.append(part)
    dirs = []
    while True:
        dirs.append(top.joinpath(*current))
        if not current:
            return dirs
        current.pop()


def cpu_quota(host):
    best = None
    best_ceil = None
    for controllers, path in cgroup_entries(host):
        if controllers:
            continue
        for directory in cgroup_dirs(host.path("sys/fs/cgroup"), path):
            fields = (read_file(directory / "cpu.max") or "").split()
            if len(fields) == 2 and fields[0].isdigit() and fields[1].isdigit() and int(fields[1]):
                quota, period = int(fields[0]), int(fields[1])
                if quota == 0:
                    continue
                ratio = quota / period
                ceil_val = 1 + (quota - 1) // period
                best = ratio if best is None else min(best, ratio)
                best_ceil = ceil_val if best_ceil is None else min(best_ceil, ceil_val)
    return best, best_ceil


def memory_limit(host):
    """Mirror of detect_memory_limit_bytes: MemTotal, capped by cgroup limits."""
    total = 0
    for line in (host.text("proc/meminfo") or "").splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] == "MemTotal:" and fields[1].isdigit():
            total = int(fields[1]) * KIB
            break
    if not total:
        return 0, 0
    limit = total
    for controllers, path in cgroup_entries(host):
        if not controllers:
            top, name = host.path("sys/fs/cgroup"), "memory.max"
        elif "memory" in controllers.split(","):
            top, name = host.path("sys/fs/cgroup/memory"), "memory.limit_in_bytes"
        else:
            continue
        for directory in cgroup_dirs(top, path):
            value = read_file(directory / name)
            if value and value.isdigit() and int(value):
                limit = min(limit, int(value))
    return total, limit


def read_file(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeDecodeError):
        return None


def parse_limits(host):
    limits = {
        "nofile_soft": None, "nofile_hard": None,
        "memlock_soft": None, "memlock_hard": None,
        "nproc_soft": None, "nproc_hard": None,
    }
    patterns = (
        (r"^Max open files\s+(\S+)\s+(\S+)", "nofile"),
        (r"^Max locked memory\s+(\S+)\s+(\S+)", "memlock"),
        (r"^Max processes\s+(\S+)\s+(\S+)", "nproc"),
    )
    for line in (host.text(host.proc("limits")) or "").splitlines():
        for pattern, prefix in patterns:
            match = re.match(pattern, line)
            if match:
                soft, hard = [int(v) if v.isdigit() else None for v in match.groups()]
                limits[prefix + "_soft"] = soft
                limits[prefix + "_hard"] = hard
    return limits


def parse_kernel_version(release):
    if not release:
        return None
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?", release.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def io_uring_info(host):
    release = host.text("proc/sys/kernel/osrelease")
    if release is None:
        version_line = host.text("proc/version") or ""
        parts = version_line.split()
        if len(parts) >= 3 and parts[0] == "Linux" and parts[1] == "version":
            release = parts[2]
    version = parse_kernel_version(release)
    disabled_text = host.text("proc/sys/kernel/io_uring_disabled")
    disabled = int(disabled_text) if disabled_text is not None and disabled_text.isdigit() else None
    if version is None:
        available = False if disabled == 2 else None
    elif version < (5, 1, 0) or disabled == 2:
        available = False
    else:
        available = True
    return {
        "kernel_release": release,
        "kernel_version": list(version) if version is not None else None,
        "disabled": disabled,
        "available": available,
        "send_zc_kernel": (version >= (6, 0, 0)) if version is not None else None,
        "memlock_exempt": (version >= (5, 12, 0)) if version is not None else None,
    }


def cpu_topology(host, cpus):
    topology = {}
    for cpu in cpus:
        base = "sys/devices/system/cpu/cpu%d/" % cpu
        topology[str(cpu)] = {
            "siblings": host.text(base + "topology/thread_siblings_list") or "",
            # Reported only: governors and C-states are the operator's choice.
            "governor": host.text(base + "cpufreq/scaling_governor"),
            "driver": host.text(base + "cpufreq/scaling_driver"),
        }
    return topology


def numa_nodes(host):
    nodes = {}
    base = host.path("sys/devices/system/node")
    try:
        names = sorted(p.name for p in base.iterdir() if re.match(r"^node\d+$", p.name))
    except OSError:
        return nodes
    for name in names:
        try:
            nodes[int(name[4:])] = parse_cpu_list(read_file(base / name / "cpulist"))
        except ValueError:
            continue
    return nodes


def irqbalance_running(host):
    try:
        entries = list(host.path("proc").iterdir())
    except OSError:
        return False
    return any(p.name.isdigit() and read_file(p / "comm") == "irqbalance" for p in entries)


# --- network ----------------------------------------------------------------

def default_route_ifaces(host):
    names = set()
    for line in (host.text("proc/net/route") or "").splitlines()[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "00000000" and fields[7] == "00000000" and fields[0] != "lo":
            names.add(fields[0])
    for line in (host.text("proc/net/ipv6_route") or "").splitlines():
        fields = line.split()
        if len(fields) >= 10 and set(fields[0]) == {"0"} and fields[1] == "00" and fields[9] != "lo":
            names.add(fields[9])
    return sorted(names)


def physical_ifaces(host):
    try:
        return sorted(p.name for p in host.path("sys/class/net").iterdir() if (p / "device").exists())
    except OSError:
        return []


def parse_interrupts(host):
    lines = (host.text("proc/interrupts") or "").splitlines()
    if not lines:
        return {}
    cpus = [h[3:] for h in lines[0].split() if h.startswith("CPU")]
    table = {}
    for line in lines[1:]:
        head, _, rest = line.partition(":")
        irq = head.strip()
        if not irq.isdigit():
            continue
        fields = rest.split()
        counts = {}
        for cpu, value in zip(cpus, fields):
            if not value.isdigit():
                break
            counts[cpu] = int(value)
        table[irq] = {"counts": counts, "name": " ".join(fields[len(counts):])}
    return table


def parse_softirqs(host):
    lines = (host.text("proc/softirqs") or "").splitlines()
    if not lines:
        return {}
    cpus = [h[3:] for h in lines[0].split() if h.startswith("CPU")]
    table = {}
    for line in lines[1:]:
        head, _, rest = line.partition(":")
        name = head.strip()
        if name not in ("NET_RX", "NET_TX"):
            continue
        fields = rest.split()
        counts = {}
        for cpu, value in zip(cpus, fields):
            if not value.isdigit():
                break
            counts[cpu] = int(value)
        table[name] = counts
    return table


def nic_irqs(host, net, name, interrupts):
    irqs = set()
    device = net / "device"
    driver = None
    driver_link = device / "driver"
    if driver_link.is_symlink():
        try:
            driver = driver_link.resolve().name
        except (OSError, RuntimeError):
            driver = None
    try:
        resolved = device.resolve()
        device_name = resolved.name
    except (OSError, RuntimeError):
        resolved, device_name = None, ""
    is_virtio = (driver or "").startswith("virtio") or device_name.startswith("virtio")
    candidates = [device / "msi_irqs"]
    if is_virtio and resolved is not None:
        # virtio-net MSI vectors live on the PCI parent, never on regular PCI bridges.
        candidates.append(resolved.parent / "msi_irqs")
    found_msi = False
    for directory in candidates:
        try:
            entries = [p.name for p in directory.iterdir() if p.name.isdigit()]
            if entries:
                irqs.update(entries)
                found_msi = True
        except OSError:
            pass
    if not found_msi:
        legacy = read_file(device / "irq")
        if legacy and legacy.isdigit() and legacy != "0":
            irqs.add(legacy)
    for irq, row in interrupts.items():
        tokens = re.split(r"[\s@]+", row["name"])
        if any(t == name or t.startswith(name + "-") for t in tokens):
            irqs.add(irq)
        elif device_name.startswith("virtio") and any(t.startswith(device_name + "-") for t in tokens):
            irqs.add(irq)
    return sorted(irqs, key=int), driver, device_name


def queue_state(net, prefix, keys):
    queues = {}
    try:
        names = sorted(p.name for p in (net / "queues").iterdir() if p.name.startswith(prefix))
    except OSError:
        return queues
    for queue in names:
        queues[queue] = {key: read_file(net / "queues" / queue / key) for key in keys}
    return queues


def parse_qdiscs(text):
    """Root qdisc of `tc qdisc show dev X` and, for mq, its per-queue leaves in queue order."""
    rows = re.findall(r"^qdisc\s+(\S+)\s+([0-9a-f]*:)\s+(?:dev\s+\S+\s+)?"
                      r"(?:(root)\b|parent\s+([0-9a-f]*):([0-9a-f]+)\b)", text, re.MULTILINE)
    root = next((row for row in rows if row[2]), None)
    if root is None:
        return None
    major = int(root[1][:-1] or "0", 16)
    leaves = []
    if root[0] == "mq":
        # Class ids are hexadecimal; an auto-created mq (0:) prints them as ":a".
        leaves = sorted((int(minor, 16), kind) for kind, _, is_root, parent, minor in rows
                        if not is_root and int(parent or "0", 16) == major)
    return {"root": root[0], "handle": root[1], "leaves": [kind for _, kind in leaves]}


def active_qdisc(host, name):
    if host.root != Path("/"):
        return None
    try:
        out = subprocess.check_output(
            ["tc", "qdisc", "show", "dev", name],
            stderr=subprocess.DEVNULL, text=True, timeout=3,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_qdiscs(out)


def interface_state(host, name, interrupts):
    net = host.path("sys/class/net") / name
    if not net.is_dir():
        return None
    irqs, driver, device_name = nic_irqs(host, net, name, interrupts)
    numa = read_file(net / "device" / "numa_node")
    qdisc = active_qdisc(host, name) or {"root": None, "handle": None, "leaves": []}
    state = {
        "physical": (net / "device").exists(),
        "driver": driver,
        "virtio": (driver or "").startswith("virtio") or device_name.startswith("virtio"),
        "numa_node": int(numa) if numa and numa.lstrip("-").isdigit() and int(numa) >= 0 else None,
        "qdisc": qdisc["root"],
        "qdisc_handle": qdisc["handle"],
        "qdisc_leaves": qdisc["leaves"],
        "rx": queue_state(net, "rx-", ("rps_cpus", "rps_flow_cnt")),
        "tx": queue_state(net, "tx-", ("xps_cpus",)),
        "napi_defer_hard_irqs": host.number("sys/class/net/%s/napi_defer_hard_irqs" % name),
        "gro_flush_timeout": host.number("sys/class/net/%s/gro_flush_timeout" % name),
        "irq": {},
    }
    for irq in irqs:
        effective = host.text("proc/irq/%s/effective_affinity_list" % irq)
        if effective is None:
            effective = host.text("proc/irq/%s/smp_affinity_list" % irq)
        row = interrupts.get(irq, {})
        state["irq"][irq] = {"effective": effective, "name": row.get("name"),
                             "counts": row.get("counts", {})}
    return state


def netstat(host):
    counters, lines = {}, (host.text("proc/net/netstat") or "").splitlines()
    for header, values in zip(lines[::2], lines[1::2]):
        keys, numbers = header.split(), values.split()
        if keys and keys[0] == "TcpExt:":
            for key, value in zip(keys[1:], numbers[1:]):
                if value.isdigit():
                    counters[key] = int(value)
    return counters


def sysctls(host):
    keys = (
        "net.core.somaxconn", "net.ipv4.tcp_max_syn_backlog", "net.core.netdev_max_backlog",
        "net.core.rmem_max", "net.core.wmem_max",
        "net.ipv4.tcp_rmem", "net.ipv4.tcp_wmem",
        "net.ipv4.tcp_congestion_control", "net.core.default_qdisc",
        "net.ipv4.tcp_slow_start_after_idle", "net.ipv4.tcp_notsent_lowat",
        "net.core.rps_sock_flow_entries", "net.netfilter.nf_conntrack_max",
        "net.netfilter.nf_conntrack_count",
    )
    values = {}
    for key in keys:
        value = host.text("proc/sys/" + key.replace(".", "/"))
        if value is not None:
            values[key] = int(value) if value.isdigit() else value
    return values


def idle_states(host, cpus):
    states = {}
    for cpu in cpus:
        base = host.path("sys/devices/system/cpu/cpu%d/cpuidle" % cpu)
        try:
            names = sorted(p.name for p in base.iterdir() if p.name.startswith("state"))
        except OSError:
            continue
        for state in names:
            usage, spent = read_file(base / state / "usage"), read_file(base / state / "time")
            latency = read_file(base / state / "latency")
            states["cpu%d/%s" % (cpu, state)] = {
                "name": read_file(base / state / "name"),
                "exit_latency_us": int(latency) if latency and latency.isdigit() else None,
                "usage": int(usage) if usage and usage.isdigit() else None,
                "time_us": int(spent) if spent and spent.isdigit() else None,
            }
    return states


# --- mtdd prediction ---------------------------------------------------------

def predict(host, args, allowed, quota_ceil, memory, topology):
    minimum = 2 * args.max_frame_bytes + 2 * args.connection_queue_bytes + 64 * KIB
    workers = args.workers
    auto_workers = workers == 0
    if auto_workers:
        workers = len(allowed) or os.cpu_count() or 1
        if quota_ceil is not None and quota_ceil > 0:
            workers = min(workers, max(1, quota_ceil))
    workers = max(1, min(workers, MAX_WORKERS))
    budget = args.global_buffer_bytes
    if budget is None:
        budget = 256 * MIB if not memory else min(max(memory // 4, 64 * MIB), MAX_GLOBAL_BUFFER)
        budget = max(budget, max(args.workers, 1) * minimum)
    if auto_workers:
        while workers > 1 and budget // workers < minimum:
            workers -= 1
    if args.worker_cpus:
        pinned = list(args.worker_cpus)
    elif args.cpu_affinity and workers > 1 and len(allowed) >= workers:
        pinned = allowed
        if len(allowed) > workers:
            pinned = core_first(allowed, lambda cpu: topology.get(str(cpu), {}).get("siblings", ""))
        pinned = pinned[:workers]
    else:
        pinned = []
    backlog = min(args.max_connections, 4096) if args.max_connections else 4096
    return {
        "workers": workers,
        "pinned_cpus": pinned,
        "global_buffer_bytes": budget,
        "per_worker_buffer_bytes": budget // workers,
        "minimum_per_worker_bytes": minimum,
        "listen_backlog": backlog,
    }


# --- plan ------------------------------------------------------------------------

def plan_changes(host, report, args, online, nodes):
    plan, advice = [], report["advice"]
    balanced = report["irqbalance"]
    for name, nic in report["interfaces"].items():
        node_cpus = nodes.get(nic["numa_node"]) if nic["numa_node"] is not None and len(nodes) > 1 else None
        spread = [c for c in (node_cpus or online) if c in online] or online
        base = "sys/class/net/%s/queues/" % name
        rx, tx = nic["rx"], nic["tx"]
        if len(rx) == 1 and len(spread) >= RPS_MIN_CPUS:
            queue, state = next(iter(rx.items()))
            if state["rps_cpus"] is not None and mask_cpus(state["rps_cpus"]) == []:
                plan.append(change(base + queue + "/rps_cpus", state["rps_cpus"],
                                   format_mask(spread, state["rps_cpus"]),
                                   "%s: одна RX-очередь — RPS разносит приём по CPU %s"
                                   % (name, format_cpu_list(spread))))
                if report["sysctl"].get("net.core.rps_sock_flow_entries") == 0:
                    plan.append(change("proc/sys/net/core/rps_sock_flow_entries", "0",
                                       str(RFS_SOCK_FLOW_ENTRIES), "RFS: таблица потоков сокетов"))
                if state["rps_flow_cnt"] == "0":
                    plan.append(change(base + queue + "/rps_flow_cnt", "0", str(RFS_SOCK_FLOW_ENTRIES),
                                       "%s: RFS — обработка на CPU читающего потока" % name))
        elif len(rx) == 1 and len(online) < RPS_MIN_CPUS:
            advice.append("%s: одна RX-очередь, но CPU меньше %d — RPS не включаю (на 2 vCPU он "
                          "только добавлял softirq)" % (name, RPS_MIN_CPUS))
        if len(tx) > 1 and all(s["xps_cpus"] is not None and mask_cpus(s["xps_cpus"]) == [] for s in tx.values()):
            for index, (queue, state) in enumerate(tx.items()):
                cpus = ([c for i, c in enumerate(spread) if i % len(tx) == index]
                        if len(tx) <= len(spread) else [spread[index % len(spread)]])
                plan.append(change(base + queue + "/xps_cpus", state["xps_cpus"],
                                   format_mask(cpus, state["xps_cpus"]),
                                   "%s: XPS не задан — очередь %s для CPU %s"
                                   % (name, queue, format_cpu_list(cpus))))
        irqs = nic["irq"]
        targets = {i["effective"] for i in irqs.values()}
        if len(irqs) > 1 and len(rx) > 1 and len(targets) == 1 and len(spread) > 1:
            if balanced:
                advice.append("%s: все прерывания на CPU %s, но работает irqbalance — "
                              "affinity не трогаю" % (name, next(iter(targets))))
            else:
                for index, irq in enumerate(irqs):
                    current = host.text("proc/irq/%s/smp_affinity_list" % irq)
                    value = str(spread[index % len(spread)])
                    if current is None or current == value:
                        continue
                    plan.append(change("proc/irq/%s/smp_affinity_list" % irq, current, value,
                                       "%s: irqbalance не запущен, все %d IRQ на одном CPU"
                                       % (name, len(irqs))))
    conntrack_max = report["sysctl"].get("net.netfilter.nf_conntrack_max")
    if isinstance(conntrack_max, int):
        target = conntrack_target(report)
        count = report["sysctl"].get("net.netfilter.nf_conntrack_count")
        if isinstance(count, int) and count * 5 > conntrack_max * 4:
            advice.append("conntrack заполнен на %d%% (%d из %d): новые соединения будут "
                          "отбрасываться" % (count * 100 // conntrack_max, count, conntrack_max))
        if target and conntrack_max < target:
            plan.append(change("proc/sys/net/netfilter/nf_conntrack_max", str(conntrack_max),
                               str(target), "conntrack загружен: таблица под ожидаемое число соединений"))
    return plan


def conntrack_target(report):
    ram = report["memory"]["total_bytes"]
    if not ram:
        return None
    clients = report["mtdd"]["suggested_max_connections"] or 0
    # Each client is two tracked TCP flows plus TIME_WAIT leftovers; an entry
    # costs ~320 bytes, so RAM/16 KiB keeps the table under 2% of memory.
    return max(CONNTRACK_FLOOR, min(clients * 4, ram // (16 * KIB)))


def change(path, current, value, reason):
    return {"path": path, "current": current, "value": value, "reason": reason}


def write_journal(host, entries):
    journal = host.path(JOURNAL)
    journal.parent.mkdir(parents=True, exist_ok=True)
    with journal.open("a") as file:
        for entry in entries:
            file.write("%s\t%s\t%s\n" % (entry["path"], entry["current"], entry["value"]))


def apply_plan(host, plan):
    results, written = [], []
    for item in plan:
        target = host.path(item["path"])
        # Re-check right before writing: idempotent and never over an operator edit.
        if read_file(target) != item["current"]:
            results.append(dict(item, result="skipped: value changed"))
            continue
        try:
            target.write_text(item["value"] + "\n")
        except OSError as error:
            results.append(dict(item, result="failed: %s" % (error.strerror or error)))
            continue
        written.append(item)
        results.append(dict(item, result="applied"))
    if written:
        write_journal(host, written)
    return results


def revert(host):
    journal = host.path(JOURNAL)
    try:
        lines = journal.read_text().splitlines()
    except FileNotFoundError:
        return []
    results = []
    failed_lines = []
    for line in reversed(lines):
        fields = line.split("\t")
        if len(fields) != 3 or ".." in Path(fields[0]).parts or fields[0].startswith("/"):
            continue
        path, old, new = fields
        target = host.path(path)
        current = read_file(target)
        is_mask = path.endswith(("/rps_cpus", "/xps_cpus"))
        same = current == new or (is_mask and mask_cpus(new) is not None and mask_cpus(current) == mask_cpus(new))
        if not same:
            results.append({"path": path, "result": "kept: changed since apply"})
            continue
        try:
            target.write_text(old + "\n")
            results.append({"path": path, "result": "restored %s" % old})
        except OSError as error:
            failed_lines.append(line)
            results.append({"path": path, "result": "failed: %s" % (error.strerror or error)})
    if failed_lines:
        journal.write_text("\n".join(reversed(failed_lines)) + "\n")
    else:
        journal.unlink()
    return results


# --- deltas -------------------------------------------------------------------

def compute_delta(before, now):
    elapsed_us = (now["snapshot"]["monotonic_ns"] - before["snapshot"]["monotonic_ns"]) // 1000
    delta = {"seconds": round(elapsed_us / 1e6, 3), "irq": {}, "softirq": {}, "tcp": {}, "idle": {}}
    for name, nic in now["interfaces"].items():
        old = before.get("interfaces", {}).get(name, {}).get("irq", {})
        rows = {}
        for irq, state in nic["irq"].items():
            previous = old.get(irq, {}).get("counts", {})
            if previous:
                rows[irq] = {cpu: count - previous.get(cpu, 0)
                             if count >= previous.get(cpu, 0) else None
                             for cpu, count in state["counts"].items()}
        delta["irq"][name] = rows
    for name, counts in now.get("softirqs", {}).items():
        previous = before.get("softirqs", {}).get(name, {})
        if previous:
            delta["softirq"][name] = {
                cpu: count - previous.get(cpu, 0)
                if count >= previous.get(cpu, 0) else None
                for cpu, count in counts.items()
            }
    for key, metric in (("ListenDrops", "host_tcp_listen_drops_total"),
                        ("ListenOverflows", "host_tcp_listen_overflows_total")):
        old, new = before["snapshot"].get("netstat", {}).get(key), now["snapshot"]["netstat"].get(key)
        if isinstance(old, int) and isinstance(new, int):
            delta["tcp"][metric] = new - old if new >= old else None
    for key, state in now["idle"].items():
        old = before.get("idle", {}).get(key)
        if not old:
            continue
        row = {"name": state["name"], "exit_latency_us": state["exit_latency_us"]}
        for field in ("usage", "time_us"):
            a, b = old.get(field), state[field]
            row[field] = b - a if isinstance(a, int) and isinstance(b, int) and b >= a else None
        row["residency_pct"] = (round(row["time_us"] * 100 / elapsed_us, 1)
                                if row["time_us"] is not None and row["usage"] is not None
                                and elapsed_us > 0 else None)
        delta["idle"][key] = row
    return delta


# --- CLI --------------------------------------------------------------------------

def parser():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--config", type=Path, help="mtdd config.json for workers/worker_cpus/budgets")
    p.add_argument("--pid", default="self", help="read affinity, cgroup and limits of this PID (mtdd)")
    p.add_argument("--workers", type=int)
    p.add_argument("--worker-cpus")
    p.add_argument("--no-cpu-affinity", action="store_true")
    p.add_argument("--global-buffer-bytes", type=int)
    p.add_argument("--max-connections", type=int)
    p.add_argument("--max-frame-bytes", type=int)
    p.add_argument("--connection-queue-bytes", type=int)
    p.add_argument("--interface", action="append", default=[], help="NIC to inspect (default: default routes)")
    p.add_argument("--cpus", help="CPUs for cpuidle rows (default: the pinned or allowed CPUs)")
    p.add_argument("--since", type=Path, help="earlier --json snapshot: print deltas")
    p.add_argument("--json", action="store_true")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true", help="write the plan (root), with a revert journal")
    mode.add_argument("--revert", action="store_true", help="restore values written by --apply")
    return p


def load_config(p, args):
    config = {}
    if args.config:
        try:
            config = json.loads(args.config.read_text())
        except (OSError, ValueError) as error:
            p.error("cannot read --config: %s" % error)
        if not isinstance(config, dict):
            p.error("--config is not a JSON object")
    defaults = {"workers": 0, "worker_cpus": "", "global_buffer_bytes": None,
                "max_connections": None, "max_frame_bytes": DEFAULT_MAX_FRAME,
                "connection_queue_bytes": DEFAULT_QUEUE}
    for key, default in defaults.items():
        if getattr(args, key) is None:
            value = config.get(key, default)
            if value is None:
                value = default
            setattr(args, key, value)
    args.cpu_affinity = not args.no_cpu_affinity and config.get("cpu_affinity", True) is not False


def validate(p, args, allowed):
    def bounded(name, value, low, high):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high):
            p.error("%s must be within %d..%d" % (name, low, high))
    bounded("workers", args.workers, 0, MAX_WORKERS)
    bounded("max_connections", args.max_connections, 1, 1000000)
    bounded("max_frame_bytes", args.max_frame_bytes, 4096, 16 * MIB)
    bounded("connection_queue_bytes", args.connection_queue_bytes, 4096, 16 * MIB)
    bounded("global_buffer_bytes", args.global_buffer_bytes, 1, MAX_GLOBAL_BUFFER)
    if not isinstance(args.worker_cpus, str):
        p.error("worker_cpus must be a string")
    minimum = 2 * args.max_frame_bytes + 2 * args.connection_queue_bytes + 64 * KIB
    if args.global_buffer_bytes is not None:
        if args.global_buffer_bytes < minimum or (
                args.workers and args.global_buffer_bytes // args.workers < minimum):
            p.error("global_buffer_bytes must cover %d bytes per worker" % minimum)
    if args.pid != "self" and not args.pid.isdigit():
        p.error("invalid --pid")
    for name in args.interface:
        if not IFACE_RE.match(name) or name in (".", ".."):
            p.error("invalid interface name: %r" % name)
    try:
        cpus = parse_cpu_list(args.cpus) if args.cpus is not None else None
        worker_cpus = parse_cpu_list(args.worker_cpus) if args.worker_cpus else []
    except ValueError as error:
        p.error(str(error))
    if args.cpus is not None and not cpus:
        p.error("--cpus is empty")
    for cpu in (cpus or []) + worker_cpus:
        if allowed and cpu not in allowed:
            p.error("CPU %d is outside the process affinity %s" % (cpu, format_cpu_list(allowed)))
    if worker_cpus:
        if not args.cpu_affinity or not args.workers:
            p.error("worker_cpus requires cpu_affinity and explicit workers")
        if len(set(worker_cpus)) != len(worker_cpus):
            p.error("duplicate CPU in worker_cpus")
        if len(worker_cpus) != args.workers:
            p.error("worker_cpus must contain one CPU per worker")
    args.worker_cpus = worker_cpus
    args.cpus = cpus


def build_report(host, args, allowed):
    quota, quota_ceil = cpu_quota(host)
    total, limit = memory_limit(host)
    topology = cpu_topology(host, allowed)
    limits = parse_limits(host)
    soft = limits["nofile_soft"]
    report = {
        "cpu": {"allowed": allowed, "quota_cpus": round(quota, 3) if quota is not None else None,
                "topology": topology},
        "memory": {"total_bytes": total, "limit_bytes": limit},
        "limits": limits,
        "io_uring": io_uring_info(host),
        "irqbalance": irqbalance_running(host),
        "sysctl": sysctls(host),
        "advice": [],
        "plan": [],
    }
    try:
        online = parse_cpu_list(host.text("sys/devices/system/cpu/online")) or allowed
    except ValueError:
        online = allowed
    nodes = numa_nodes(host)
    report["numa"] = {str(k): format_cpu_list(v) for k, v in nodes.items()}
    mtdd = predict(host, args, allowed, quota_ceil, limit, topology)
    mtdd["suggested_max_connections"] = max(0, (soft - FD_RESERVE) // 2) if soft else None
    somaxconn = report["sysctl"].get("net.core.somaxconn")
    mtdd["effective_backlog"] = (min(mtdd["listen_backlog"], somaxconn)
                                 if isinstance(somaxconn, int) else None)
    report["mtdd"] = mtdd

    interrupts = parse_interrupts(host)
    names = args.interface or default_route_ifaces(host) or physical_ifaces(host)
    if args.since_report:
        names = sorted(set(names) | set(args.since_report.get("interfaces", {})))
    report["interfaces"] = {}
    for name in names:
        state = interface_state(host, name, interrupts)
        if state is not None and (state["physical"] or name in args.interface):
            report["interfaces"][name] = state
    report["softirqs"] = parse_softirqs(host)
    idle_cpus = args.cpus or mtdd["pinned_cpus"] or allowed
    report["idle"] = idle_states(host, idle_cpus)
    report["snapshot"] = {"btime": boot_time(host), "monotonic_ns": time.monotonic_ns(),
                          "netstat": netstat(host)}
    advise(report, args, allowed, nodes, quota_ceil)
    report["plan"] = plan_changes(host, report, args, online, nodes)
    return report


def boot_time(host):
    for line in (host.text("proc/stat") or "").splitlines():
        fields = line.split()
        if len(fields) == 2 and fields[0] == "btime" and fields[1].isdigit():
            return int(fields[1])
    return None


def fq_leaves_command(name, nic):
    """Shell command giving every TX queue its own fq, below the live mq when it is addressable."""
    handle, create = nic["qdisc_handle"], ""
    if nic["qdisc"] != "mq" or handle in ("0:", ":"):
        # The kernel refuses to change the qdisc kind under the same handle.
        handle = "2:" if handle == "1:" else "1:"
        create = "tc qdisc replace dev %s root handle %s mq && " % (name, handle)
    return ("%sfor i in $(seq 1 %d); do tc qdisc replace dev %s parent %s$(printf %%x $i) fq; done"
            % (create, len(nic["tx"]) or len(nic["qdisc_leaves"]), name, handle))


def qdisc_advice(name, nic, bbr, default_qdisc):
    live, leaves, queues = nic["qdisc"], nic["qdisc_leaves"], len(nic["tx"])
    if live == "fq":
        if queues > 1:
            return ("%s: корневой fq один на все TX-очереди (%d), и все CPU ждут одну его блокировку: "
                    "верните mq с fq на каждой очереди: %s"
                    % (name, queues, fq_leaves_command(name, nic)))
        return None
    # mqprio/taprio have per-queue leaves of their own; noqueue has nothing to pace.
    if not bbr or live in (None, "noqueue", "noop", "mqprio", "taprio"):
        return None
    if live == "mq":
        other = sorted(set(leaves) - {"fq"})
        if not other or not set(other) <= {"pfifo_fast", "fq_codel"}:
            return None  # paced already, or shaped per queue on purpose
        return ("%s: под mq работают очереди %s при TCP bbr (default_qdisc=%s применяется только к новым "
                "qdisc): замените их на fq, а mq в корне оставьте: %s"
                % (name, ", ".join(other), default_qdisc or "?", fq_leaves_command(name, nic)))
    if queues > 1:
        return ("%s: корневой qdisc=%s один на все TX-очереди (%d) с общей блокировкой; похоже на "
                "намеренную настройку, менять ли её — решать оператору" % (name, live, queues))
    if live in ("pfifo_fast", "fq_codel"):
        return ("%s: активный qdisc=%s при TCP bbr (default_qdisc=%s применяется только к новым "
                "интерфейсам): выполните tc qdisc replace dev %s root fq"
                % (name, live, default_qdisc or "?", name))
    return None


def advise(report, args, allowed, nodes, quota_ceil=None):
    advice, mtdd, net = report["advice"], report["mtdd"], report["sysctl"]
    effective = mtdd["effective_backlog"]
    if effective is not None and effective < mtdd["listen_backlog"]:
        advice.append("net.core.somaxconn=%d урезает backlog mtdd (%d) до %d: запустите install.sh "
                      "(tune_kernel поднимает somaxconn до 16384)"
                      % (net["net.core.somaxconn"], mtdd["listen_backlog"], effective))
    syn = net.get("net.ipv4.tcp_max_syn_backlog")
    if isinstance(syn, int) and syn < mtdd["listen_backlog"]:
        advice.append("net.ipv4.tcp_max_syn_backlog=%d меньше backlog %d (install.sh поднимает его)"
                      % (syn, mtdd["listen_backlog"]))
    cc = net.get("net.ipv4.tcp_congestion_control")
    qdisc = net.get("net.core.default_qdisc")
    if cc in ("cubic", "reno"):
        advice.append("TCP %s: BBR и fq включает install.sh (tune_kernel), если модуль tcp_bbr есть"
                      % cc)
    elif cc == "bbr":
        if qdisc is not None and qdisc != "fq":
            advice.append("TCP bbr при default_qdisc=%s: для pacing BBR обычно нужен fq (install.sh ставит fq)"
                          % qdisc)
    for name, nic in report["interfaces"].items():
        message = qdisc_advice(name, nic, cc == "bbr", qdisc)
        if message:
            advice.append(message)
    ram = report["memory"]["total_bytes"]
    if ram:
        buf_target = 4 * MIB if ram >= 1024 * MIB else 2 * MIB
        for key in ("net.core.rmem_max", "net.core.wmem_max"):
            value = net.get(key)
            if isinstance(value, int) and value < buf_target:
                advice.append("%s=%d меньше %d МиБ (install.sh поднимает потолок SO_RCVBUF/SO_SNDBUF)"
                              % (key, value, buf_target // MIB))
    soft = report["limits"]["nofile_soft"]
    if soft is not None and args.max_connections and 2 * args.max_connections + FD_RESERVE > soft:
        advice.append("LimitNOFILE=%d мало для max_connections=%d (нужно ≥ %d): у службы "
                      "install.sh ставит LimitNOFILE=1048576"
                      % (soft, args.max_connections, 2 * args.max_connections + FD_RESERVE))
    nproc = report["limits"].get("nproc_soft")
    if isinstance(nproc, int) and nproc < mtdd["workers"] + FD_RESERVE:
        advice.append("Max processes=%d мало для workers=%d (install.sh ставит TasksMax=4096)"
                      % (nproc, mtdd["workers"]))
    uring = report.get("io_uring", {})
    if uring.get("disabled") == 2:
        advice.append("io_uring отключён системно (kernel.io_uring_disabled=2)")
    elif uring.get("disabled") == 1:
        advice.append("io_uring отключён для непривилегированных процессов (kernel.io_uring_disabled=1)")
    elif uring.get("available") is False and uring.get("kernel_release"):
        advice.append("io_uring недоступен на ядре %s (нужно Linux ≥ 5.1)" % uring["kernel_release"])
    memlock = report["limits"].get("memlock_soft")
    if uring.get("memlock_exempt") is False and isinstance(memlock, int) and memlock < 64 * MIB:
        advice.append("Max locked memory=%d на ядре %s (< 5.12) может ограничивать кольца io_uring"
                      % (memlock, uring.get("kernel_release") or "?"))
    if args.max_connections and mtdd["global_buffer_bytes"] // args.max_connections < 64 * KIB:
        advice.append("global_buffer_bytes=%d даёт меньше 64 КиБ на соединение при max_connections=%d: "
                      "прокси будет отказывать в приёме раньше лимита"
                      % (mtdd["global_buffer_bytes"], args.max_connections))
    quota = report["cpu"]["quota_cpus"]
    effective_quota = quota_ceil if quota_ceil is not None else (math.ceil(quota) if quota is not None else None)
    if effective_quota is not None and mtdd["workers"] > max(1, effective_quota):
        advice.append("workers=%d больше квоты cgroup (%.2f CPU): лишние reactors будут "
                      "троттлиться" % (mtdd["workers"], quota))
    # Reactors off the CPUs that take NIC hard interrupts, when there is room.
    irq_cpus = set()
    for nic in report["interfaces"].values():
        for state in nic["irq"].values():
            if state["counts"] and not any(state["counts"].values()):
                continue  # an idle vector (config/link) does not load its CPU
            try:
                irq_cpus.update(parse_cpu_list(state["effective"]))
            except ValueError:
                pass
    busy = irq_cpus & set(allowed)
    pinned = mtdd["pinned_cpus"]
    if args.cpu_affinity and busy and len(allowed) >= RPS_MIN_CPUS and len(busy) * 4 <= len(allowed):
        free = [c for c in allowed if c not in busy]
        topology = report["cpu"]["topology"]
        free = core_first(free, lambda cpu: topology[str(cpu)]["siblings"])
        count = min(len(free), mtdd["workers"])
        if count and (not pinned or set(pinned) & busy):
            mtdd["worker_cpus_suggestion"] = {"workers": count,
                                              "worker_cpus": format_cpu_list(free[:count])}
            advice.append("NIC IRQ на CPU %s: reactors без них — \"workers\": %d, \"worker_cpus\": \"%s\""
                          % (format_cpu_list(busy), count, format_cpu_list(free[:count])))
    if len(nodes) > 1 and pinned:
        for name, nic in report["interfaces"].items():
            node = nodes.get(nic["numa_node"]) if nic["numa_node"] is not None else None
            if node and not set(pinned) <= set(node):
                advice.append("%s на NUMA-узле %d (CPU %s), а reactors на CPU %s: задайте worker_cpus "
                              "на этом узле" % (name, nic["numa_node"], format_cpu_list(node),
                                                format_cpu_list(pinned)))


def load_since(p, path):
    try:
        before = json.loads(path.read_text())
    except (OSError, ValueError) as error:
        p.error("cannot read --since: %s" % error)
    snapshot = before.get("snapshot") if isinstance(before, dict) else None
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("btime"), int) \
            or not isinstance(snapshot.get("monotonic_ns"), int):
        p.error("--since is not a host_tuning --json snapshot")
    return before


def print_text(report, out):
    cpu, mtdd = report["cpu"], report["mtdd"]
    w = out.write
    w("CPU: доступны %s, квота cgroup %s\n" % (format_cpu_list(cpu["allowed"]) or "?",
                                              cpu["quota_cpus"] if cpu["quota_cpus"] is not None else "нет"))
    for number, row in cpu["topology"].items():
        driver = (", driver %s" % row["driver"]) if row.get("driver") else ""
        w("  cpu%s: SMT %s, governor %s%s\n" % (number, row["siblings"] or "?", row["governor"] or "?", driver))
    if report["numa"]:
        w("NUMA: %s\n" % ", ".join("node%s=%s" % kv for kv in report["numa"].items()))
    memory = report["memory"]
    limits = report["limits"]
    w("Память: %d МиБ, доступно процессу %d МиБ; nofile %s/%s, memlock %s/%s, nproc %s/%s\n"
      % (memory["total_bytes"] // MIB, memory["limit_bytes"] // MIB,
         limits["nofile_soft"], limits["nofile_hard"],
         limits.get("memlock_soft"), limits.get("memlock_hard"),
         limits.get("nproc_soft"), limits.get("nproc_hard")))
    uring = report.get("io_uring", {})
    if uring:
        state_map = {True: "доступен", False: "недоступен", None: "неизвестно"}
        disabled = uring.get("disabled")
        extra = (" (io_uring_disabled=%d)" % disabled) if disabled is not None else ""
        w("io_uring: %s, ядро %s%s\n" % (state_map.get(uring.get("available"), "?"),
                                          uring.get("kernel_release") or "?", extra))
    net = report["sysctl"]
    if net:
        w("TCP: cc=%s, qdisc=%s, rmem_max=%s, wmem_max=%s, tcp_rmem=%s, tcp_wmem=%s\n"
          % (net.get("net.ipv4.tcp_congestion_control", "?"),
             net.get("net.core.default_qdisc", "?"),
             net.get("net.core.rmem_max", "?"),
             net.get("net.core.wmem_max", "?"),
             " ".join(str(net["net.ipv4.tcp_rmem"]).split()) if "net.ipv4.tcp_rmem" in net else "?",
             " ".join(str(net["net.ipv4.tcp_wmem"]).split()) if "net.ipv4.tcp_wmem" in net else "?"))
    w("mtdd: workers %d, CPU %s, global_buffer_bytes %d (%d на reactor), backlog %d"
      % (mtdd["workers"], format_cpu_list(mtdd["pinned_cpus"]) or "без привязки",
         mtdd["global_buffer_bytes"], mtdd["per_worker_buffer_bytes"], mtdd["listen_backlog"]))
    if mtdd["effective_backlog"] is not None:
        w(" (ядро: %d)" % mtdd["effective_backlog"])
    w("\n")
    for name, nic in report["interfaces"].items():
        napi = ""
        if nic.get("napi_defer_hard_irqs") is not None or nic.get("gro_flush_timeout") is not None:
            napi = ", NAPI defer=%s gro_flush=%s" % (nic.get("napi_defer_hard_irqs"),
                                                     nic.get("gro_flush_timeout"))
        qdisc_text = (", qdisc=%s" % nic["qdisc"]) if nic.get("qdisc") else ""
        if nic.get("qdisc") == "mq":
            leaves = nic["qdisc_leaves"]
            qdisc_text += " (%s)" % (", ".join("%s×%d" % (kind, leaves.count(kind))
                                               for kind in sorted(set(leaves))) or "очереди неизвестны")
        w("%s: драйвер %s%s, RX %d, TX %d, NUMA %s%s%s, IRQ %s\n"
          % (name, nic["driver"] or "?", " (virtio)" if nic["virtio"] else "", len(nic["rx"]),
             len(nic["tx"]), nic["numa_node"] if nic["numa_node"] is not None else "-",
             qdisc_text, napi,
             ", ".join("%s→%s" % (i, s["effective"] or "?") for i, s in nic["irq"].items()) or "-"))
    w("irqbalance: %s\n" % ("работает" if report["irqbalance"] else "не найден"))
    w("cpuidle (только чтение):\n")
    groups = {}
    for key, row in report["idle"].items():
        cpu, state = key.split("/")
        groups.setdefault((state, row["name"], row["exit_latency_us"]), []).append(int(cpu[3:]))
    for (state, name, latency), cpus in sorted(
        groups.items(),
        key=lambda kv: (kv[0][0] or "", kv[0][1] or "", -1 if kv[0][2] is None else kv[0][2]),
    ):
        w("  %s %s: выход %s мкс, CPU %s\n" % (state, name or "?", latency if latency is not None else "?", format_cpu_list(cpus)))
    w("Рекомендации:\n")
    for line in report["advice"] or ["нет"]:
        w("  - %s\n" % line)
    w("План (--apply):\n")
    for item in report["plan"] or [{"path": "нечего менять", "current": "", "value": "", "reason": ""}]:
        w("  %s %s → %s  %s\n" % (item["path"], item["current"], item["value"], item["reason"]))
    if "delta" in report:
        delta = report["delta"]
        w("За %.1f с:\n" % delta["seconds"])
        for name, rows in delta["irq"].items():
            for irq, counts in rows.items():
                busy = {cpu: n for cpu, n in counts.items() if n != 0}
                w("  %s IRQ %s: %s\n" % (name, irq, " ".join("cpu%s=%s" % kv for kv in busy.items()) or "0"))
        for name, counts in delta.get("softirq", {}).items():
            busy = {cpu: n for cpu, n in counts.items() if n != 0}
            w("  softirq %s: %s\n" % (name, " ".join("cpu%s=%s" % kv for kv in busy.items()) or "0"))
        for key, value in delta["tcp"].items():
            w("  %s %s\n" % (key, value))
        for key, row in delta["idle"].items():
            w("  %s %s: %s входов, %s%% времени\n" % (key, row["name"], row["usage"], row["residency_pct"]))


def main(argv=None, root=Path("/")):
    p = parser()
    args = p.parse_args(argv)
    host = Host(root, args.pid if args.pid.isdigit() else "self")
    if args.revert:
        results = revert(host)
        print(json.dumps(results, indent=2, ensure_ascii=False) if args.json else
              "\n".join("%s: %s" % (r["path"], r["result"]) for r in results) or "журнал пуст")
        return 0
    load_config(p, args)
    try:
        allowed = parse_cpu_list(next((line.split(":", 1)[1] for line in
                                       (host.text(host.proc("status")) or "").splitlines()
                                       if line.startswith("Cpus_allowed_list:")), ""))
    except ValueError:
        allowed = []
    validate(p, args, allowed)
    args.since_report = load_since(p, args.since) if args.since else None
    report = build_report(host, args, allowed)
    if args.since_report:
        if args.since_report["snapshot"]["btime"] != report["snapshot"]["btime"]:
            p.error("--since snapshot is from another boot")
        report["delta"] = compute_delta(args.since_report, report)
    status = 0
    if args.apply:
        report["applied"] = apply_plan(host, report["plan"])
        status = 1 if any(r["result"].startswith("failed") for r in report["applied"]) else 0
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_text(report, sys.stdout)
        for row in report.get("applied", []):
            print("%s: %s" % (row["path"], row["result"]))
    return status


if __name__ == "__main__":
    sys.exit(main())
