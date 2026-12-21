#!/usr/bin/env python3
"""One benchmark run: fake ME x K -> mtdd (pinned) <- mtload (pinned).

Starts K loadgen_fake_me processes, writes a synthetic mtdd config (ME mode,
fresh secrets, loopback only), starts mtdd under taskset, waits for /v1/ready,
runs mtload and samples the proxy's CPU (sum of /proc/PID/task/*/schedstat,
user+system ns) and RSS over mtload's measure window. Prints one JSON result.

Example:
  bench.py --mtdd .local-build/bench/new/mtdd --label new --workers 1 \
      --mtdd-cpus 2 --me-cpus 10,12 --gen-cpus 1,3,5,7 --me-count 2 \
      --out RUNDIR -- --mode hs --threads 4 --conns 64 --duration 10 --warmup 3
Everything after "--" goes to mtload (its --port/--secret-file/--domain are
added here). --no-load measures an idle proxy (base RSS) instead.
"""
import argparse
import json
import os
import resource
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
TOOLS = REPO / ".local-build/bench/tools"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def proc_cpu_ns(pid):
    total = 0
    base = f"/proc/{pid}/task"
    try:
        for tid in os.listdir(base):
            try:
                with open(f"{base}/{tid}/schedstat") as f:
                    total += int(f.read().split()[0])
            except (OSError, ValueError):
                pass
    except OSError:
        return None
    return total


def proc_status(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                key, _, value = line.partition(":")
                if key in ("VmRSS", "VmHWM", "Threads", "RssAnon", "RssFile"):
                    out[key] = int(value.split()[0]) if key != "Threads" else int(value)
    except OSError:
        pass
    return out


def parse_cpu_list(spec):
    cpus = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            cpus.extend(range(int(lo), int(hi) + 1))
        else:
            cpus.append(int(part))
    return cpus


def read_cpuidle(cpus):
    out = {}
    for cpu in cpus:
        base = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpuidle")
        if not base.is_dir():
            continue
        states = {}
        try:
            for st in sorted(base.iterdir()):
                if not st.name.startswith("state"):
                    continue
                name = (st / "name").read_text().strip()
                usage = int((st / "usage").read_text().strip())
                time_us = int((st / "time").read_text().strip())
                states[name] = {"usage": usage, "time_us": time_us}
        except OSError:
            continue
        if states:
            out[cpu] = states
    return out


def cpuidle_delta(before, after, window_s):
    if not before or not after or window_s <= 0:
        return {}
    states = {}
    cpus = 0
    for cpu, b_states in before.items():
        a_states = after.get(cpu)
        if not a_states:
            continue
        cpus += 1
        for name, b_val in b_states.items():
            a_val = a_states.get(name)
            if not a_val:
                continue
            d_usage = a_val["usage"] - b_val["usage"]
            d_time = a_val["time_us"] - b_val["time_us"]
            cur = states.setdefault(name, {"usage": 0, "time_us": 0})
            cur["usage"] += d_usage
            cur["time_us"] += d_time
    if not cpus:
        return {}
    denom = cpus * window_s * 1e6
    for cur in states.values():
        cur["pct"] = round(100.0 * cur["time_us"] / denom, 3) if denom > 0 else 0.0
    return {"cpus": cpus, "states": states}


def wait_http(url, token, deadline):
    end = time.monotonic() + deadline
    last = ""
    while time.monotonic() < end:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception as e:  # noqa: BLE001
            last = str(e)
        time.sleep(0.05)
    print(f"timeout waiting for {url}: {last}", file=sys.stderr)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mtdd", required=True)
    ap.add_argument("--label", required=True)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--mtdd-cpus", required=True)
    ap.add_argument("--me-cpus", required=True)
    ap.add_argument("--gen-cpus", required=True)
    ap.add_argument("--me-count", type=int, default=1)
    ap.add_argument("--out", required=True)
    ap.add_argument("--config-extra", default="{}", help="JSON merged into mtdd config")
    ap.add_argument("--no-load", action="store_true")
    ap.add_argument("--settle", type=float, default=5.0)
    ap.add_argument("--rss-at-ready", type=int, default=0,
                    help="idle mode: sample RSS once sessions_ready >= N and stable")
    ap.add_argument("--preload", default="", help="LD_PRELOAD for mtdd (e.g. libmimalloc)")
    ap.add_argument("--sample-every", type=float, default=0, help="RSS/CPU timeline period (s)")
    ap.add_argument("mtload", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    mtload_args = a.mtload[1:] if a.mtload and a.mtload[0] == "--" else a.mtload

    run = Path(a.out).resolve()
    run.mkdir(mode=0o700, parents=True, exist_ok=False)
    available = int(Path("/proc/meminfo").read_text().split("MemAvailable:")[1].split()[0])
    if available < (7 if a.rss_at_ready else 3) * 1024**2:
        raise SystemExit("not enough available RAM for this run")
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    proxy_secret = secrets.token_hex(16)
    (run / "proxy-secret.hex").write_text(proxy_secret + "\n")
    (run / "me-secret.bin").write_bytes(secrets.token_bytes(128))
    ad_tag = secrets.token_hex(16)
    token = secrets.token_hex(32)
    users = {"version": 1, "revision": 1,
             "users": [{"name": "bench", "secret": proxy_secret, "enabled": True, "generation": 1}]}
    (run / "users.json").write_text(json.dumps(users))
    proxy_port, control_port = free_port(), free_port()
    while control_port == proxy_port:
        control_port = free_port()
    config = {
        "proxy_host": "127.0.0.1", "proxy_port": proxy_port,
        "control_host": "127.0.0.1", "control_port": control_port,
        "metrics_port": 0,
        "api_token_env": "MTDD_BENCH_API_TOKEN",
        "tls_domain": "loadgen.invalid", "ad_tag": ad_tag,
        "users_path": str(run / "users.json"),
        "me_config_path": str(run / "me.txt"),
        "me_secret_path": str(run / "me-secret.bin"),
        "workers": a.workers,
        "max_connections": 110000 if a.rss_at_ready else 16384,
        "max_handshakes": 8192,
        "global_buffer_bytes": 512 << 20,
        "handshake_timeout_seconds": 10,
        "idle_timeout_seconds": 600,
        "shutdown_timeout_seconds": 2,
        "metadata_refresh_seconds": 3600,
        "masking": False,
    }
    extra = json.loads(a.config_extra)
    if extra.keys() - {"me_clients_per_writer", "me_connections_per_dc", "reactor_backend"}:
        raise ValueError("only ME writer settings or reactor_backend can be overridden")
    config.update(extra)
    (run / "config.json").write_text(json.dumps(config, indent=2))
    for name in ("proxy-secret.hex", "me-secret.bin", "users.json", "config.json"):
        os.chmod(run / name, 0o600)
    env = dict(os.environ, MTDD_BENCH_API_TOKEN=token)

    procs = []
    result = {"label": a.label, "mtdd": a.mtdd, "workers": a.workers, "mtdd_cpus": a.mtdd_cpus,
              "me_cpus": a.me_cpus, "gen_cpus": a.gen_cpus, "me_count": a.me_count,
              "mtload_args": mtload_args, "config_extra": json.loads(a.config_extra),
              "loadavg_before": open("/proc/loadavg").read().split()[:3]}
    try:
        me_pids = []
        me_ports = []
        me_cpus = a.me_cpus.split(",")
        for i in range(a.me_count):
            ready = run / f"me{i}-ready.json"
            cpu = me_cpus[i % len(me_cpus)]
            p = subprocess.Popen(
                ["taskset", "-c", cpu, str(TOOLS / "loadgen/loadgen_fake_me"),
                 "--host", "127.0.0.1", "--port", "0",
                 "--me-secret-file", str(run / "me-secret.bin"), "--ad-tag", ad_tag,
                 "--ready-file", str(ready), "--report", str(run / f"me{i}-report.json"),
                 "--run-id", f"{a.label}-me{i}", "--run-seconds", "3500",
                  "--max-connections", "256", "--max-response-bytes", "4194304",
                  "--queue-cap-bytes", str(32 << 20), "--input-cap-bytes", str(8 << 20)],
                stdout=open(run / f"me{i}.log", "w"), stderr=subprocess.STDOUT)
            procs.append(p)
            me_pids.append(p.pid)
            for _ in range(400):
                if ready.exists() and ready.stat().st_size > 0:
                    break
                time.sleep(0.02)
            me_ports.append(json.loads(ready.read_text())["port"])
        # A separate DC for each fake ME: clients already assigned to a
        # writer do not move when the proxy grows the pool after the ramp.
        (run / "me.txt").write_text("".join(
            f"proxy_for {i} 127.0.0.1:{p};\n" for i, p in enumerate(me_ports, 1)))

        menv = dict(env)
        if a.preload:
            menv["LD_PRELOAD"] = a.preload
        mt = subprocess.Popen(["taskset", "-c", a.mtdd_cpus, a.mtdd, "--config", str(run / "config.json")],
                              stdout=open(run / "mtdd.log", "w"), stderr=subprocess.STDOUT, env=menv)
        procs.append(mt)
        base = f"http://127.0.0.1:{control_port}"
        if not wait_http(base + "/v1/health", token, 15) or not wait_http(base + "/v1/ready", token, 30):
            result["error"] = "mtdd not ready"
            raise SystemExit(1)
        time.sleep(0.5)
        result["mtdd_pid"] = mt.pid

        if a.no_load:
            time.sleep(a.settle)
            result["rss_kb"] = proc_status(mt.pid)
            result["proxy_cpu_idle_s"] = proc_cpu_ns(mt.pid) / 1e9
            return result

        args = [str(TOOLS / "mtload"), "--port", str(proxy_port), "--dc", "1", "--dc-count", str(a.me_count),
                "--secret-file", str(run / "proxy-secret.hex"), "--domain", "loadgen.invalid"] + mtload_args
        # --extra-mtload can override a scenario's duration or warmup.
        options = dict(zip(mtload_args[::2], mtload_args[1::2], strict=True))
        warmup = float(options.get("--warmup", 2))
        duration = float(options.get("--duration", 10))
        gen = subprocess.Popen(["taskset", "-c", a.gen_cpus] + args, stdout=subprocess.PIPE,
                               stderr=open(run / "mtload.err", "w"), text=True)
        procs.append(gen)
        lines = []
        state = {"ready": 0, "stable_since": None, "rss_at_ready": None}

        def reader():
            for line in gen.stdout:
                lines.append(line)
                try:
                    j = json.loads(line)
                except ValueError:
                    continue
                if j.get("type") == "tick":
                    r = j.get("sessions_ready", 0)
                    if r < a.rss_at_ready:
                        state["stable_since"] = None
                    if a.rss_at_ready and r >= a.rss_at_ready and state["rss_at_ready"] is None:
                        if state["stable_since"] is None:
                            state["stable_since"] = time.monotonic()
                        elif time.monotonic() - state["stable_since"] >= 3:
                            state["rss_at_ready"] = {"sessions": r, "rss": proc_status(mt.pid),
                                                     "me_rss": [proc_status(p) for p in me_pids]}
                            gen.send_signal(signal.SIGTERM)
        th = threading.Thread(target=reader, daemon=True)
        th.start()
        t0 = time.monotonic()
        timeline = []

        mtdd_cpu_list = parse_cpu_list(a.mtdd_cpus)
        me_cpu_list = parse_cpu_list(a.me_cpus)
        gen_cpu_list = parse_cpu_list(a.gen_cpus)
        all_cpu_list = sorted(set(mtdd_cpu_list + me_cpu_list + gen_cpu_list))

        def snap():
            return {"t": time.monotonic() - t0, "proxy_ns": proc_cpu_ns(mt.pid),
                    "me_ns": [proc_cpu_ns(p) for p in me_pids], "gen_ns": proc_cpu_ns(gen.pid),
                    "rss": proc_status(mt.pid)}
        # Window aligned with mtload's own warm-up/measure split.
        while time.monotonic() - t0 < warmup and gen.poll() is None:
            time.sleep(0.01)
        s0 = snap()
        ci0 = read_cpuidle(all_cpu_list)
        next_sample = time.monotonic() + (a.sample_every or 1e9)
        end_at = t0 + warmup + duration
        rss_max = 0
        while time.monotonic() < end_at and gen.poll() is None:
            time.sleep(0.05)
            if a.sample_every and time.monotonic() >= next_sample:
                next_sample += a.sample_every
                sn = snap()
                timeline.append(sn)
                rss_max = max(rss_max, sn["rss"].get("VmRSS", 0))
        ci1 = read_cpuidle(all_cpu_list)
        s1 = snap()
        gen.wait(timeout=30)
        th.join(timeout=5)
        (run / "mtload.jsonl").write_text("".join(lines))
        summary = None
        for line in lines:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if j.get("type") == "summary":
                summary = j
        window = s1["t"] - s0["t"]
        result["window_s"] = window
        def group_ci(cpus):
            return cpuidle_delta({c: ci0[c] for c in cpus if c in ci0},
                                 {c: ci1[c] for c in cpus if c in ci1}, window)
        if ci0 and ci1:
            result["cpuidle"] = {
                "mtdd": group_ci(mtdd_cpu_list),
                "me": group_ci(me_cpu_list),
                "gen": group_ci(gen_cpu_list),
                "mtdd_per_cpu": {
                    str(c): cpuidle_delta({c: ci0[c]}, {c: ci1[c]}, window)
                    for c in mtdd_cpu_list if c in ci0 and c in ci1
                },
            }
        if s0["proxy_ns"] is not None and s1["proxy_ns"] is not None:
            result["proxy_cpu_s"] = (s1["proxy_ns"] - s0["proxy_ns"]) / 1e9
            result["proxy_cores"] = result["proxy_cpu_s"] / window if window > 0 else None
        result["me_cores"] = [((b - c) / 1e9 / window) if b is not None and c is not None else None
                              for b, c in zip(s1["me_ns"], s0["me_ns"])]
        result["rss_end_kb"] = s1["rss"]
        if timeline:
            result["rss_max_sampled_kb"] = rss_max
            (run / "timeline.json").write_text(json.dumps(timeline))
        result["mtload"] = summary
        result["rss_at_ready"] = state["rss_at_ready"]
        if gen.returncode or not summary or mt.poll() is not None or any(p.poll() is not None for p in procs[:-2]):
            raise RuntimeError(f"benchmark process failed; inspect {run}")
        if a.rss_at_ready and not state["rss_at_ready"]:
            raise RuntimeError("idle target not reached")
        if not a.rss_at_ready and summary["seconds"] < duration - 0.2:
            raise RuntimeError(f"measurement stopped early; inspect {run}")
        if summary:
            if summary.get("hs_ok") and result.get("proxy_cpu_s"):
                result["proxy_cpu_us_per_hs"] = result["proxy_cpu_s"] / summary["hs_ok"] * 1e6
            gib = (summary.get("rx_bytes", 0) + summary.get("tx_bytes", 0)) / 2**30
            if gib > 0 and result.get("proxy_cpu_s"):
                result["proxy_cpu_s_per_gib"] = result["proxy_cpu_s"] / gib
        return result
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        for p in reversed(procs):
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        (run / "result.json").write_text(json.dumps(result, indent=1))
        for name in ("proxy-secret.hex", "me-secret.bin", "users.json"):
            (run / name).unlink(missing_ok=True)


if __name__ == "__main__":
    r = main()
    if r is not None:
        print(json.dumps(r))
