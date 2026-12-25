#!/usr/bin/env python3
"""Summarize complete A/B rounds; never silently drop failed samples."""
import json
import statistics
import sys
from pathlib import Path


def metrics(run, directory):
    load = run.get("mtload") or {}
    idle = run.get("rss_at_ready") or {}
    rss = idle.get("rss") or run.get("rss_kb") or run.get("rss_end_kb")
    if run.get("error") or not rss or "VmRSS" not in rss or (run["mtload_args"] and not load):
        raise ValueError(f"invalid run: {run['label']}")
    me_errors = 0
    for i in range(run["me_count"]):
        me = json.loads((directory / f"me{i}-report.json").read_text())
        me_errors += sum(me["errors"][k] for k in ("integrity", "protocol", "flag_errors", "queue_overflows"))
        me_errors += me["connections"]["handshake_fail"] + me["peer_ips"]["session_peer_mismatches"]
        if me["exit_code"] and not me_errors:
            raise ValueError(f"ME failed: {directory}/me{i}")
    errors = sum(load.get(k, 0) for k in ("timeouts", "integrity", "closed_early", "connect_fail", "dropped"))
    out = {
        "hs/s": load.get("hs_per_s", 0),
        "us/hs": run.get("proxy_cpu_us_per_hs", 0),
        "rx Gb/s": load.get("rx_gbps", 0),
        "tx Gb/s": load.get("tx_gbps", 0),
        "CPU-s/GiB": run.get("proxy_cpu_s_per_gib", 0),
        "RPC/s": load.get("resp_per_s", 0),
        "p50": load.get("p50_us", 0),
        "p95": load.get("p95_us", 0),
        "p99": load.get("p99_us", 0),
        "RSS MiB": rss["VmRSS"] / 1024,
        "HWM MiB": rss["VmHWM"] / 1024,
        "ready": idle.get("sessions", load.get("sessions_ready", 0)),
        "reconnects": load.get("reconnects", 0),
        "verified DL": load.get("full_verified", 0),
        "proxy": run.get("proxy_cores", 0),
        "ME max": max(run.get("me_cores", [0])),
        "generator": load.get("gen_cpu_s", 0) / (load.get("seconds") or 1),
        "client errors": errors,
        "hs failures": load.get("hs_fail", 0),
        "ME errors": me_errors,
    }
    mtdd_ci = ((run.get("cpuidle") or {}).get("mtdd") or {}).get("states") or {}
    for state, vals in mtdd_ci.items():
        out[f"ci {state} %"] = vals.get("pct", 0.0)
        out[f"ci {state} n"] = vals.get("usage", 0)
    return out


def report(root):
    for path in sorted(root.glob("*/ab.json")):
        variants = json.loads(path.read_text())
        if len(variants) != 2:
            raise ValueError(f"expected two variants: {path}")
        left, right = variants
        rows = {name: [metrics(run, path.parent / f"{name}-r{i}") for i, run in enumerate(runs)]
                for name, runs in variants.items()}
        n = len(rows[left])
        if not n or any(len(group) != n for group in rows.values()):
            raise ValueError(f"unpaired results: {path}")
        print(f"\n{path.parent.name} ({n} rounds): {left} -> {right}")
        for key in rows[left][0]:
            agg = sum if key in ("client errors", "hs failures", "ME errors") else statistics.median
            a, b = (agg(row[key] for row in group) for group in rows.values())
            if a or b or agg is sum:
                print(f"{key:>12}: {a:10.3f} -> {b:10.3f}" + (f"  {b / a - 1:+.1%}" if a else ""))


if __name__ == "__main__":
    report(Path(sys.argv[1]))
