#!/usr/bin/env python3
"""Loopback-only mtdd matrix. See tools/bench_suite/README.md for building the two native helpers."""

import argparse
import contextlib
import hashlib
import http.client
import json
import math
import os
from pathlib import Path
import re
import resource
import secrets
import signal
import socket
from statistics import median
import subprocess
import sys
import tempfile
import time


TOOLS = Path(__file__).resolve().parents[1] / ".local-build/bench/tools"
HOST = "127.0.0.1"
DOMAIN = "loadgen.invalid"
TOKEN_ENV = "MTDD_MATRIX_TOKEN"
MIB = 1 << 20
SCENARIOS = ("smoke", "idle", "reconnect", "slow-client", "slow-me", "mixed",
             "handshake", "echo", "download", "upload")


def plan(name, idle_conns, duration, allow_large):
    p = dict(name=name, mode=name, conns=64, threads=2, duration=15, warmup=3, ramp=0,
             waves=1, rate=0, size=65536, inflight=2, reconnect_rate=0, probe=False)
    if name == "idle":
        if not 1 <= idle_conns <= 500000:
            raise ValueError("--idle-conns must be 1..500000")
        if idle_conns > 4096 and not allow_large:
            raise ValueError("idle above 4096 requires --allow-large; check --dry-run first")
        ramp = math.ceil(idle_conns / 4000)
        p.update(conns=idle_conns, threads=min(4, idle_conns), duration=30,
                 ramp=ramp, warmup=ramp + 3)
    elif name == "reconnect":
        p.update(mode="hs", rate=4000, waves=3, duration=5, warmup=1)
    elif name == "handshake":
        p.update(mode="hs")
    elif name == "echo":
        p.update(rate=10000, size=64)
    elif name in ("smoke", "mixed"):
        smoke = name == "smoke"
        p.update(mode="mixed", conns=20 if smoke else 500, duration=3 if smoke else 1800,
                 warmup=1 if smoke else 5, ramp=0 if smoke else 2,
                 reconnect_rate=0 if smoke else 10, probe=True)
    elif name in ("slow-client", "slow-me"):
        p.update(mode="download" if name == "slow-client" else "upload",
                 conns=2, size=262144, inflight=16, probe=True)
    if duration is not None:
        if not 3 <= duration <= 1800:
            raise ValueError("--duration must be 3..1800 seconds")
        p.update(duration=duration)
    # Open-loop hs has an explicit per-thread cap; closed-loop hs uses conns/thread.
    peak = p["conns"]
    if p["mode"] == "hs":
        peak = p["threads"] * (1024 if p["rate"] else p["conns"])
    p.update(fds=peak + 1024, ram_bytes=(512 if name == "smoke" else 1024) * MIB
             + peak * 65536)
    return p


def probe_plan(p):
    # Same source rotation as the main process: mtload assigns session IDs by
    # thread and sequence, and fake ME checks each ID stays on one IP.
    return dict(p, mode="echo", conns=8, rate=100, size=128, threads=1,
                reconnect_rate=0, ramp=0, probe=False)


def load_args(p, port):
    options = {k.replace("_", "-"): p[k] for k in (
        "mode", "threads", "conns", "duration", "warmup", "ramp", "rate", "size",
        "inflight", "reconnect_rate")}
    options.update({"host": HOST, "port": port, "dc": 1, "domain": DOMAIN,
                    "secret-file": "user.hex", "src-count": 8192,
                    "max-inflight-conns": 1024, "verify-every": 1})
    return [arg for key, value in options.items() for arg in ("--" + key, str(value))]


def cgroups():
    root = Path("/sys/fs/cgroup")
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::"):
            leaf = root / line[3:].lstrip("/")
            if ".." in leaf.parts or not leaf.is_dir():
                return [root]  # namespaced mount
            return [leaf, *(d for d in leaf.parents if d.is_relative_to(root))]
    return []


def headroom(available, groups):
    for group in groups:
        limit = group / "memory.max"
        if limit.exists() and (value := limit.read_text().strip()) != "max":
            available = min(available, int(value) - int((group / "memory.current").read_text()))
    return available


def available_ram():
    info = Path("/proc/meminfo").read_text()
    return headroom(int(info.split("MemAvailable:")[1].split()[0]) * 1024, cgroups())


def require_capacity(p, process_fds, system_fds, ram_bytes):
    if process_fds < p["fds"] or system_fds < 2 * p["fds"]:
        raise RuntimeError(f"need NOFILE >= {p['fds']} and {2*p['fds']} free system FDs; "
                           f"have {process_fds} and {system_fds}")
    if ram_bytes < p["ram_bytes"]:
        raise RuntimeError(f"need {math.ceil(p['ram_bytes']/MIB)} MiB available RAM; "
                           f"have {ram_bytes//MIB} MiB including cgroup constraints")


def preflight(p):
    used, _, maximum = map(int, Path("/proc/sys/fs/file-nr").read_text().split())
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    ram = available_ram()
    require_capacity(p, sys.maxsize if hard == resource.RLIM_INFINITY else hard,
                     maximum - used, ram)
    if soft != resource.RLIM_INFINITY and soft < p["fds"]:
        resource.setrlimit(resource.RLIMIT_NOFILE, (p["fds"], hard))
    return {"ram_bytes": ram, "free_system_fds": maximum - used, "hard_nofile": hard}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + "\n")


def write_config(root, p, workers, proxy_port, control_port, me_port, tag):
    secret = secrets.token_hex(16)
    user = dict(name="bench", secret=secret, enabled=True, generation=1)
    for name, data in {
        "user.hex": (secret + "\n").encode(),
        "users.json": json.dumps(dict(version=1, revision=1, users=[user])).encode(),
    }.items():
        with (root / name).open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
    (root / "me.txt").write_text(f"proxy_for 1 {HOST}:{me_port};\n")
    config = dict(proxy_host=HOST, proxy_port=proxy_port, control_host=HOST,
                  control_port=control_port, metrics_port=0, api_token_env=TOKEN_ENV,
                  tls_domain=DOMAIN, ad_tag=tag, users_path="users.json",
                  me_config_path="me.txt", me_secret_path="me.bin", masking=False,
                  direct_fallback_enabled=False, workers=workers,
                  max_connections=max(16384, p["fds"]), max_handshakes=8192,
                  me_connections_per_dc=16, me_clients_per_writer=400,
                  global_buffer_bytes=512 * MIB, idle_timeout_seconds=3600,
                  handshake_timeout_seconds=10, shutdown_timeout_seconds=2)
    if p["name"].startswith("slow-"):
        config.update(connection_queue_bytes=8 * MIB)
    write_json(root / "config.json", config)


def load_errors(p, rows):
    if not rows or rows[-1]["type"] != "summary" or any(
            row["type"] != "tick" for row in rows[:-1]):
        return ["incomplete mtload output"]
    end = rows[-1]
    errors = [k for k in ("integrity", "timeouts", "closed_early", "hs_fail", "connect_fail")
              if any(row[k] for row in rows)]
    # Offered echo slots before any session has completed its handshake can
    # legitimately be dropped. Only penalize drops inside the measure window.
    if end["dropped"] or end["last_error"] or (
            p["mode"] != "echo" and any(row["dropped"] for row in rows)):
        errors.append("dropped offers or client error")
    if abs(end["seconds"] - p["duration"]) > 0.25:
        errors.append("wrong measurement duration")
    if p["mode"] in ("echo", "hs") and not end["lat_samples"]:
        errors.append("missing latency samples")
    if p["mode"] == "hs" and not end["hs_ok"]:
        errors.append("no successful handshakes")
    if p["mode"] != "hs":
        target = p["conns"] * (0.9 if p["mode"] == "mixed" else 1)
        if end["sessions_ready"] < target:
            errors.append("session shortfall")
    if p["mode"] == "idle":
        plateau = [r for r in rows[:-1] if r["t"] >= p["warmup"]]
        if len(plateau) < max(1, int(p["duration"] * 0.8)) or any(
                row["sessions_ready"] != p["conns"] for row in plateau):
            errors.append("idle target not held")
    elif not end["responses"] or end["responses"] < p["rate"] * p["duration"] * 0.9:
        errors.append("response shortfall")
    if p["mode"] in ("download", "mixed") and not end["full_verified"]:
        errors.append("no verified downloads")
    if p["reconnect_rate"] and not end["reconnects"]:
        errors.append("no session replacements")
    return errors


def me_errors(mode, report):
    errors = [k for k in ("integrity", "protocol", "queue_overflows", "flag_errors")
              if report["errors"][k]]
    errors += [k for k in ("rejected", "handshake_fail") if report["connections"][k]]
    if report["exit_code"] or not report["traffic"]["responses"]:
        errors.append("ME failed or no replies")
    for direction in ("download", "upload"):
        if mode in (direction, "mixed") and not report["requests"][direction]:
            errors.append(f"no ME {direction} requests")
    return errors


def latency(end):
    if not end["lat_samples"]:
        return {}
    return {f"p{q}_us": end[f"p{q}_us"] for q in (50, 95, 99)}


def cpu_seconds(pid):
    # Fields 14 and 15 after skipping PID and the possibly space-filled comm.
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


def fd_count(pid):
    return len(os.listdir(f"/proc/{pid}/fd"))


def sample(t, proxy, me):
    status = Path(f"/proc/{proxy.pid}/status").read_text()
    ram = available_ram()
    if ram < 256 * MIB:
        raise RuntimeError("available memory fell below the 256 MiB stop threshold")
    return dict(t=t, proxy_s=cpu_seconds(proxy.pid), me_s=cpu_seconds(me.pid),
                rss_kib=int(status.split("VmRSS:")[1].split()[0]),
                hwm_kib=int(status.split("VmHWM:")[1].split()[0]),
                fd_count=fd_count(proxy.pid), available_bytes=ram)


def window_stats(samples, start, end):
    window = [s for s in samples if start <= s["t"] <= end]
    if len(window) < 2:
        raise RuntimeError("too few samples in measurement window")
    first, last = window[0], window[-1]
    elapsed = last["t"] - first["t"]
    if elapsed <= 0:
        raise RuntimeError("measurement window elapsed time must be positive")
    stats = dict(proxy_cores=(last["proxy_s"] - first["proxy_s"]) / elapsed,
                 me_cores=(last["me_s"] - first["me_s"]) / elapsed,
                 rss_delta_kib=last["rss_kib"] - first["rss_kib"],
                 rss_peak_kib=max(s["rss_kib"] for s in window), rss_end_kib=last["rss_kib"])
    if "fd_count" in first and "fd_count" in last:
        stats.update(fd_delta=last["fd_count"] - first["fd_count"],
                     fd_peak=max(s["fd_count"] for s in window), fd_end=last["fd_count"])
    return stats


def stop(child):
    if child.poll() is None:
        for sig in (signal.SIGCONT, signal.SIGTERM):
            try:
                child.send_signal(sig)
            except ProcessLookupError:
                break
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                child.kill()
            except ProcessLookupError:
                pass
            child.wait()
    return child.returncode


def start(stack, root, command, log, cpus, token=None, output=None):
    env = {"PATH": os.defpath}
    if token:
        env[TOKEN_ENV] = token
    if cpus:
        command = ["taskset", "-c", cpus, *command]
    with log.open("xb") as stderr, (
            output.open("xb") if output else contextlib.nullcontext(stderr)) as stdout:
        child = subprocess.Popen(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                                 stdout=stdout, stderr=stderr)
    stack.callback(stop, child)
    return child


def wait_ready(child, check, name):
    deadline = time.monotonic() + 30
    while child.poll() is None and time.monotonic() < deadline:
        if check():
            return
        time.sleep(0.05)
    raise RuntimeError(f"{name} exited or failed readiness; see {name}.log")


def ready(port, token):
    conn = http.client.HTTPConnection(HOST, port, timeout=1)
    try:
        conn.request("GET", "/v1/ready", headers={"Authorization": "Bearer " + token})
        return conn.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        conn.close()


def servers(stack, root, out, p, args, binary):
    tag = secrets.token_hex(16)
    token = secrets.token_hex(32)
    with socket.socket() as proxy_socket, socket.socket() as control_socket:
        proxy_socket.bind((HOST, 0))
        control_socket.bind((HOST, 0))
        port = proxy_socket.getsockname()[1]
        control = control_socket.getsockname()[1]
        # Reserve both ports while the ME selects its own ephemeral port.
        with (root / "me.bin").open("xb") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(secrets.token_bytes(128))
        command = [args.me, "--host", HOST, "--port", "0", "--me-secret-file", "me.bin",
                   "--ad-tag", tag, "--ready-file", "ready.json", "--report", out / "me.json",
                   "--max-connections", "256", "--queue-cap-bytes", str(32 * MIB),
                   "--input-cap-bytes", str(8 * MIB)]
        me = start(stack, root, command, out / "me.log", args.me_cpus)
        info = root / "ready.json"
        wait_ready(me, info.is_file, "me")
        endpoint = json.loads(info.read_text())
        if (endpoint["host"] != HOST or endpoint["pid"] != me.pid or
                not 1 <= int(endpoint["port"]) <= 65535):
            raise RuntimeError("invalid fake ME listener")
        write_config(root, p, args.workers, port, control, int(endpoint["port"]), tag)
    proxy = start(stack, root, [binary, "--config", "config.json"], out / "proxy.log",
                  args.proxy_cpus, token=token)
    wait_ready(proxy, lambda: ready(control, token), "proxy")
    return port, proxy, me


def pause(child):
    try:
        child.send_signal(signal.SIGSTOP)
        time.sleep(0.3)
    except ProcessLookupError:
        pass
    finally:
        try:
            child.send_signal(signal.SIGCONT)
        except ProcessLookupError:
            pass


def monitor(p, main, proxy, me):
    victim = {"slow-client": main, "slow-me": me}.get(p["name"])
    t0 = time.monotonic()
    end = p["warmup"] + p["duration"]
    next_pause = p["warmup"] + 0.25
    next_sample = 0
    samples, pauses = [], []
    while main.poll() is None:
        t = time.monotonic() - t0
        if t > end + 20 or proxy.poll() is not None or me.poll() is not None:
            raise RuntimeError("load timed out or server exited")
        if t >= next_sample:
            samples.append(sample(t, proxy, me))
            next_sample += 0.5
        if victim and next_pause <= t < end - 0.5:
            pause(victim)
            pauses.append([t, time.monotonic() - t0])
            next_pause += 1
        time.sleep(0.025)
    if victim and not pauses:
        raise RuntimeError("slow-peer injection did not run")
    return samples, pauses


def wave(root, out, p, args, port, proxy, me):
    loads = {"main": p}
    if p["probe"]:
        loads["probe"] = probe_plan(p)
    out.mkdir()
    with contextlib.ExitStack() as stack:
        children = {name: start(stack, root, [args.load, *load_args(profile, port)],
                                out / f"{name}.log", args.load_cpus,
                                output=out / f"{name}.jsonl") for name, profile in loads.items()}
        samples, pauses = monitor(p, children["main"], proxy, me)
        codes = {"main": children["main"].wait(timeout=10)}
        for name, child in children.items():
            if name == "main":
                continue
            codes[name] = stop(child) if codes["main"] else child.wait(timeout=10)
    write_json(out / "timeline.json", {"samples": samples, "pauses": pauses})
    errors = [f"{k} exit {code}" for k, code in codes.items() if code]
    summaries = {}
    for name, profile in loads.items():
        path = out / f"{name}.jsonl"
        try:
            rows = [json.loads(line) for line in path.read_text().splitlines()]
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid JSON in {path.name}: {exc}") from exc
        errors.extend(f"{name}: {msg}" for msg in load_errors(profile, rows))
        if not rows or rows[-1]["type"] != "summary":
            raise RuntimeError(f"missing {name} summary")
        summaries[name] = rows[-1]
    main = summaries["main"]
    stats = window_stats(samples, p["warmup"], p["warmup"] + p["duration"])
    stats.update(latency(summaries.get("probe", main)))
    stats.update({k: main[k] for k in ("hs_per_s", "rx_gbps", "tx_gbps", "resp_per_s",
                                      "sessions_ready", "reconnects")})
    stats["gen_cores"] = main["gen_cpu_s"] / max(0.001, main["seconds"])
    if main["hs_per_s"]:
        stats["proxy_us_per_hs"] = 1e6 * stats["proxy_cores"] / main["hs_per_s"]
    if p["mode"] in ("download", "upload"):
        gib = (main["rx_bytes"] + main["tx_bytes"]) / 2**30
        if gib > 0:
            stats["proxy_s_per_gib"] = stats["proxy_cores"] * main["seconds"] / gib
    return dict(errors=errors, summaries=summaries, metrics=stats)


def run(out, p, args, binary):
    out.mkdir(mode=0o700, parents=True)
    result = {"errors": [], "waves": []}
    try:
        result["capacity"] = preflight(p)
        with tempfile.TemporaryDirectory(dir=out) as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            port, proxy, me = servers(stack, root, out, p, args, binary)
            result["baseline"] = sample(0, proxy, me)
            for i in range(p["waves"]):
                row = wave(root, out / f"wave-{i+1}", p, args, port, proxy, me)
                result["waves"].append(row)
                result["errors"].extend(row["errors"])
                time.sleep(1)
                row["after_disconnect"] = sample(1, proxy, me)
                if row["errors"]:
                    break
            if result["waves"]:
                first_after = result["waves"][0].get("after_disconnect")
                last_after = result["waves"][-1].get("after_disconnect")
                if first_after and last_after:
                    result["leak_check"] = dict(
                        fd_baseline=result["baseline"].get("fd_count"),
                        fd_after_wave1=first_after.get("fd_count"),
                        fd_after_last_wave=last_after.get("fd_count"),
                        fd_growth_after_wave1=(
                            last_after["fd_count"] - first_after["fd_count"]
                            if "fd_count" in first_after and "fd_count" in last_after else None),
                        rss_baseline_kib=result["baseline"]["rss_kib"],
                        rss_after_wave1_kib=first_after["rss_kib"],
                        rss_after_last_wave_kib=last_after["rss_kib"],
                        rss_growth_after_wave1_kib=last_after["rss_kib"] - first_after["rss_kib"],
                    )
            if me.poll() is not None or proxy.poll() is not None:
                raise RuntimeError("server exited before teardown")
            result["exit"] = {"me": stop(me), "proxy": stop(proxy)}
            report = json.loads((out / "me.json").read_text())
            result["errors"].extend(me_errors(p["mode"], report))
            if any(result["exit"].values()):
                result["errors"].append("nonzero server exit")
        if result["errors"]:
            raise RuntimeError(", ".join(result["errors"]))
        waves = [row["metrics"] for row in result["waves"]]
        result["metrics"] = {key: median(w[key] for w in waves) for key in waves[0]}
        if p["mode"] == "idle":
            delta = waves[0]["rss_end_kib"] - result["baseline"]["rss_kib"]
            result["metrics"]["incremental_bytes_per_session"] = delta * 1024 / p["conns"]
        return result["metrics"]
    except BaseException as exc:
        result["failure"] = str(exc) or type(exc).__name__
        raise
    finally:
        write_json(out / "result.json", result)


def order(labels, index):
    shift = index % len(labels)
    return labels[shift:] + labels[:shift]


def compare(labels, runs):
    baseline = labels[0]
    report = {name: {} for name in labels}
    for key in runs[0][baseline]:
        for name in labels:
            values = [run[name][key] for run in runs]
            ratios = [run[name][key] / run[baseline][key] if run[baseline][key] > 0 else None
                      for run in runs]
            report[name][key] = dict(values=values, median=median(values), ratios=ratios,
                                     median_ratio=None if None in ratios else median(ratios))
    return report


def digest(path):
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ValueError(f"missing executable {path}; see tools/bench_suite/README.md")
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(MIB), b""):
            h.update(block)
    return h.hexdigest()


def execute(args, variants, plans):
    labels = list(variants)
    schedule = [order(labels, i) for i in range(args.rounds)]
    cpus = dict(proxy=args.proxy_cpus, load=args.load_cpus, me=args.me_cpus)
    manifest = dict(plans=plans, order=schedule, workers=args.workers, cpus=cpus,
                    affinity=sorted(os.sched_getaffinity(0)), kernel=os.uname().release)
    if args.dry_run:
        sys.stdout.write(json.dumps(manifest, indent=2) + "\n")
        return
    args.load = args.tools.resolve() / "mtload"
    args.me = args.tools.resolve() / "loadgen/loadgen_fake_me"
    files = [args.load, args.me, *variants.values()]
    manifest["sha256"] = {str(path): digest(path) for path in files}
    manifest["variants"] = {k: str(v) for k, v in variants.items()}
    out = args.out.resolve()
    out.mkdir(mode=0o700, parents=True)
    write_json(out / "manifest.json", manifest)
    for p in plans:
        name = f"idle-{p['conns']}" if p["name"] == "idle" else p["name"]
        rounds = []
        for index, sequence in enumerate(schedule, 1):
            group = {}
            for label in sequence:
                directory = out / name / f"r{index}-{label}"
                sys.stderr.write(f"running {directory}\n")
                for path in (args.load, args.me, variants[label]):
                    if digest(path) != manifest["sha256"][str(path)]:
                        raise RuntimeError(f"binary changed: {path}")
                group[label] = run(directory, p, args, variants[label])
            rounds.append(group)
        report = compare(labels, rounds)
        write_json(out / name / "comparison.json", report)
        sys.stdout.write(json.dumps({name: report}) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("binaries", metavar="LABEL=PATH", nargs="+", help="baseline first")
    ap.add_argument("--tools", type=Path, default=TOOLS)
    ap.add_argument("--out", type=Path, help="new directory, required unless --dry-run")
    ap.add_argument("--scenario", action="append", choices=SCENARIOS, help="repeatable; default smoke")
    ap.add_argument("--idle-conns", action="append", type=int, help="repeatable; default 100000")
    ap.add_argument("--allow-large", action="store_true", help="permit >4096 idle sessions")
    ap.add_argument("--duration", type=int, help="measured seconds per wave; 3..1800")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--workers", type=int, default=2)
    for role in ("proxy", "load", "me"):
        ap.add_argument(f"--{role}-cpus", help="optional taskset CPU list")
    ap.add_argument("--dry-run", action="store_true", help="print plan only; needs no binaries")
    args = ap.parse_args()
    if not 1 <= args.rounds <= 30 or not 1 <= args.workers <= 8:
        ap.error("expected 1..30 rounds and 1..8 workers")
    if not args.dry_run and not args.out:
        ap.error("--out is required")
    if args.idle_conns and "idle" not in (args.scenario or []):
        ap.error("--idle-conns requires --scenario idle")
    variants = {}
    for spec in args.binaries:
        name, _, path = spec.partition("=")
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}", name) or not path or name in variants:
            ap.error("expected unique LABEL=PATH entries")
        variants[name] = Path(path).resolve()
    try:
        plans = [plan(name, count, args.duration, args.allow_large or args.dry_run)
                 for name in dict.fromkeys(args.scenario or ["smoke"])
                 for count in (dict.fromkeys(args.idle_conns or [100000]) if name == "idle" else [0])]
        execute(args, variants, plans)
    except (ValueError, KeyError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        ap.exit(1, f"stress_matrix: {exc}\n")


def terminate(_signum, _frame):
    raise SystemExit(143)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, terminate)
    main()
