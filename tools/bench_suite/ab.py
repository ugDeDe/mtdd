#!/usr/bin/env python3
"""A/B driver: run a named scenario for several mtdd binaries, interleaved
(ABAB...), each run under the shared build lock. Write raw results as JSON.

  ab.py --lock LOCK --runs RUNS_DIR --rounds 3 --scenario hs1 \
        v103=.local-build/bench/v103/mtdd new=.local-build/bench/new/mtdd

CPU layout (Ryzen 7 6800H, SMT pairs (0,1)..(14,15)): proxy workers get one
logical CPU per physical core and their SMT siblings stay idle where possible;
generators and fake MEs use the remaining cores (see SCENARIOS).
"""
import argparse
import fcntl
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (workers, mtdd_cpus, me_cpus, me_count, gen_cpus, mtload args, extra bench.py args)
SCENARIOS = {
    # 1. handshake peak (closed loop, saturating concurrency)
    "hs1": (1, "2", "14", 1, "6,8,10,12", "--mode hs --threads 4 --conns 32 --duration 10 --warmup 3", []),
    "hs2": (2, "2,4", "14,15", 2, "6,8,10,12,7,9", "--mode hs --threads 6 --conns 32 --duration 10 --warmup 3", []),
    "hs4": (4, "2,4,6,8", "14,15", 2, "10,11,12,13,0,1", "--mode hs --threads 6 --conns 48 --duration 10 --warmup 3", []),
    "hs8": (8, "0,2,4,6,8,10,12,14", "13,15", 2, "1,3,5,7,9,11", "--mode hs --threads 6 --conns 64 --duration 10 --warmup 3", []),
    "hs_fixed": (1, "2", "14", 1, "6,8,10,12", "--mode hs --threads 4 --rate 7000 --duration 10 --warmup 3", []),
    # 3. relay of one stream
    "relay_dl": (1, "2", "14", 1, "8", "--mode download --threads 1 --conns 1 --inflight 4 --size 262144 --duration 15 --warmup 2", []),
    "relay_ul": (1, "2", "14", 1, "8", "--mode upload --threads 1 --conns 1 --inflight 4 --size 262144 --duration 15 --warmup 2", []),
    # 4. throughput, many sessions. me_clients_per_writer=8 spreads the ME
    # writers over the fake MEs (the real ME is not a bottleneck; one fake ME
    # process costs ~3x the proxy's CPU per byte). Same setting for both sides.
    "tp100_1": (1, "2", "8,10,12,14", 4, "4,6,1", "--mode download --threads 3 --conns 100 --inflight 2 --size 65536 --duration 10 --warmup 3", ["--config-extra", '{"me_clients_per_writer": 8}']),
    "tp1000_1": (1, "2", "8,10,12,14", 4, "4,6,1", "--mode download --threads 3 --conns 1000 --inflight 2 --size 65536 --duration 10 --warmup 4 --ramp 1", ["--config-extra", '{"me_clients_per_writer": 8}']),
    "tp1000_2": (2, "2,4", "8,10,12,14,13,15", 6, "6,0,1", "--mode download --threads 3 --conns 1000 --inflight 2 --size 65536 --duration 10 --warmup 4 --ramp 1", ["--config-extra", '{"me_clients_per_writer": 8}']),
    "tpu100_1": (1, "2", "8,10,12,14", 4, "4,6,1", "--mode upload --threads 3 --conns 100 --inflight 2 --size 65536 --duration 10 --warmup 3", ["--config-extra", '{"me_clients_per_writer": 8}']),
    "tpu1000_1": (1, "2", "8,10,12,14", 4, "4,6,1", "--mode upload --threads 3 --conns 1000 --inflight 2 --size 65536 --duration 10 --warmup 4 --ramp 1", ["--config-extra", '{"me_clients_per_writer": 8}']),
    # 5. small packets
    "echo100k": (2, "2,4", "12,14", 2, "6,8,10", "--mode echo --threads 3 --conns 1000 --rate 100000 --size 64 --duration 10 --warmup 4 --ramp 1", []),
    # 6. memory
    "base1": (1, "2", "14", 1, "8", "", ["--no-load", "--settle", "5"]),
    "base8": (8, "0,2,4,6,8,10,12,14", "15", 1, "13", "", ["--no-load", "--settle", "5"]),
    "idle100k": (2, "2,4", "14", 1, "6,8,10,12", "--mode idle --threads 4 --conns 100000 --ramp 25 --duration 60 --warmup 1 --src-count 8192", ["--rss-at-ready", "100000"]),
    "mixed": (2, "2,4", "12,14", 2, "6,8,10", "--mode mixed --threads 3 --conns 500 --ramp 2 --warmup 5 --duration 1800 --reconnect-rate 10", ["--sample-every", "5"]),
}


def busy_cores(seconds=1.0):
    def read():
        with open("/proc/stat") as f:
            v = [int(x) for x in f.readline().split()[1:]]
        idle = v[3] + v[4]
        return sum(v), idle
    t0, i0 = read()
    time.sleep(seconds)
    t1, i1 = read()
    total = t1 - t0
    return 16 * (1 - (i1 - i0) / total) if total else 0


def wait_quiet(limit=1.5, max_wait=300):
    start = time.monotonic()
    while True:
        b = busy_cores()
        if b <= limit:
            return b
        if time.monotonic() - start > max_wait:
            raise RuntimeError("machine still busy")
        time.sleep(5)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lock", required=True)
    ap.add_argument("--runs", required=True)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--scenario", required=True, choices=SCENARIOS)
    ap.add_argument("--tag", default="")
    ap.add_argument("--override", default="", help="replace mtload args")
    ap.add_argument("--extra-mtload", default="")
    ap.add_argument("--config-extra", default="")
    ap.add_argument("variants", nargs="+")
    a = ap.parse_args()
    workers, mcpus, mecpus, mecount, gcpus, margs, extra = SCENARIOS[a.scenario]
    if a.override:
        margs = a.override
    if a.extra_mtload:
        margs += " " + a.extra_mtload
    variants = [v.split("=", 1) for v in a.variants]
    results = {name: [] for name, _ in variants}
    name_tag = a.scenario + (("-" + a.tag) if a.tag else "")
    for rnd in range(a.rounds):
        for name, binary in variants:
            out = Path(a.runs) / name_tag / f"{name}-r{rnd}"
            memory = "6G" if a.scenario == "idle100k" else "4G"
            cmd = ["systemd-run", "--user", "--scope", "--quiet",
                   "-p", "MemoryMax=" + memory, "-p", "MemorySwapMax=0",
                   sys.executable, str(HERE / "bench.py"), "--mtdd", binary,
                   "--label", f"{name_tag}-{name}-r{rnd}", "--workers", str(workers),
                   "--mtdd-cpus", mcpus, "--me-cpus", mecpus, "--me-count", str(mecount),
                   "--gen-cpus", gcpus, "--out", str(out)] + extra
            if a.config_extra:
                cmd += ["--config-extra", a.config_extra]
            if margs:
                cmd += ["--"] + margs.split()
            with open(a.lock, "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                busy = wait_quiet()
                p = subprocess.run(cmd, stdout=subprocess.PIPE, text=True, check=True)
            r = json.loads(p.stdout.strip().splitlines()[-1])
            r["busy_cores_before"] = round(busy, 2)
            results[name].append(r)
            m = r.get("mtload") or {}
            print(json.dumps({"scenario": name_tag, "variant": name, "round": rnd,
                              "busy_before": round(busy, 2),
                              "hs_per_s": m.get("hs_per_s"), "hs_fail": m.get("hs_fail"),
                              "rx_gbps": m.get("rx_gbps"), "tx_gbps": m.get("tx_gbps"),
                              "resp_per_s": m.get("resp_per_s"),
                              "p50": m.get("p50_us"), "p95": m.get("p95_us"), "p99": m.get("p99_us"),
                              "proxy_cores": r.get("proxy_cores"),
                              "cpuidle_mtdd": ((r.get("cpuidle") or {}).get("mtdd") or {}).get("states"),
                              "us_per_hs": r.get("proxy_cpu_us_per_hs"),
                              "s_per_gib": r.get("proxy_cpu_s_per_gib"),
                              "me_cores": r.get("me_cores"), "gen_cpu_s": m.get("gen_cpu_s"),
                              "errors": {k: m.get(k) for k in ("integrity", "timeouts", "closed_early", "connect_fail", "dropped")},
                              "rss": r.get("rss_kb") or r.get("rss_end_kb"),
                              "rss_at_ready": r.get("rss_at_ready"),
                              "error": r.get("error")}), flush=True)
    (Path(a.runs) / name_tag / "ab.json").write_text(json.dumps(results, indent=1))


if __name__ == "__main__":
    main()
