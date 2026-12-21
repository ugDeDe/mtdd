"""Offline tests: synthetic mtload/ME output only; no binaries or sockets."""

import importlib.util
import contextlib
import io
import json
import signal
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch


SPEC = importlib.util.spec_from_file_location(
    "stress_matrix", Path(__file__).resolve().parents[2] / "tools" / "stress_matrix.py")
matrix = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(matrix)


def summary(**changes):
    return {
        "type": "summary", "seconds": 5, "sessions_ready": 8, "responses": 500,
        "last_error": "", "lat_samples": 500, "p50_us": 17, "p95_us": 60,
        "p99_us": 80, "integrity": 0, "timeouts": 0, "dropped": 0, "hs_fail": 0,
        "closed_early": 0, "connect_fail": 0, "full_verified": 0, "hs_ok": 0,
        **changes,
    }


def me_report():
    return {
        "exit_code": 0, "connections": {"handshake_fail": 0, "rejected": 0},
        "traffic": {"responses": 8}, "requests": {"echo": 8, "download": 2, "upload": 1},
        "errors": {"protocol": 0, "integrity": 0, "flag_errors": 0, "queue_overflows": 0},
    }


class PlanTest(unittest.TestCase):
    def test_idle_limits_include_socket_headroom_and_explicit_consent(self):
        with self.assertRaises(ValueError):
            matrix.plan("idle", 500000, 10, False)
        with self.assertRaises(ValueError):
            matrix.plan("idle", 500001, 10, True)
        p = matrix.plan("idle", 500000, 10, True)
        self.assertGreater(p["fds"], 500000)
        self.assertGreater(p["ram_bytes"], 25 * 1024**3)
        self.assertGreater(p["warmup"], p["ramp"])
        self.assertFalse(p["probe"])
        for field in ("process_fds", "system_fds", "ram_bytes"):
            capacity = dict(process_fds=p["fds"], system_fds=2 * p["fds"],
                            ram_bytes=p["ram_bytes"])
            matrix.require_capacity(p, **capacity)
            capacity[field] -= 1
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                matrix.require_capacity(p, **capacity)

    def test_cgroup_parent_and_host_can_each_be_limiting(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            leaf = root / "child"
            leaf.mkdir()
            (root / "memory.max").write_text("1000")
            (root / "memory.current").write_text("750")
            (leaf / "memory.max").write_text("max")
            self.assertEqual(matrix.headroom(700, [leaf, root]), 250)
            self.assertEqual(matrix.headroom(100, [leaf, root]), 100)

    def test_all_plans_fix_loopback_and_full_verification(self):
        for name in matrix.SCENARIOS:
            with self.subTest(name=name):
                p = matrix.plan(name, 100000, None, True)
                args = matrix.load_args(p, 1234)
                self.assertEqual(args[args.index("--host") + 1], "127.0.0.1")
                self.assertEqual(args[args.index("--verify-every") + 1], "1")
                self.assertEqual(args[args.index("--port") + 1], "1234")
        self.assertGreater(matrix.plan("reconnect", 100, None, False)["waves"], 1)

    def test_proxy_is_offline_and_uses_private_synthetic_inputs(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            args = SimpleNamespace(workers=2, me="me", me_cpus=None, proxy_cpus=None)
            (root / "ready.json").write_text('{"pid":1,"host":"127.0.0.1","port":3456}')
            with patch.object(matrix.socket, "socket") as sock, \
                    patch.object(matrix, "start", return_value=Mock(pid=1)), \
                    patch.object(matrix, "wait_ready"):
                sock.return_value.__enter__.return_value.getsockname.side_effect = [
                    ("127.0.0.1", 1234), ("127.0.0.1", 2345)]
                matrix.servers(stack, root, root, matrix.plan("idle", 100000, None, True),
                               args, "proxy")
            cfg = json.loads((root / "config.json").read_text())
            self.assertEqual(cfg["proxy_host"], "127.0.0.1")
            self.assertEqual(cfg["control_host"], "127.0.0.1")
            self.assertFalse(cfg["masking"])
            self.assertFalse(cfg["direct_fallback_enabled"])
            self.assertGreater(cfg["max_connections"], 100000)
            self.assertEqual((root / cfg["me_config_path"]).read_text(),
                             "proxy_for 1 127.0.0.1:3456;\n")
            for key in ("me_secret_path", "users_path"):
                self.assertEqual((root / cfg[key]).stat().st_mode & 0o077, 0)

    def test_dry_run_without_binaries_or_processes(self):
        argv = ["stress_matrix.py", "--dry-run", "--scenario", "idle",
                "--idle-conns", "100000", "--idle-conns", "500000", "--rounds", "2",
                "old=/missing/old", "new=/missing/new"]
        with patch.object(matrix.sys, "argv", argv), \
                patch.object(matrix.subprocess, "Popen", side_effect=AssertionError), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            matrix.main()
        report = json.loads(out.getvalue())
        self.assertEqual(report["order"], [["old", "new"], ["new", "old"]])
        self.assertEqual([p["conns"] for p in report["plans"]], [100000, 500000])


class VerdictTest(unittest.TestCase):
    def test_idle_requires_continuous_plateau_and_no_latency_claim(self):
        p = matrix.plan("idle", 8, 5, False)
        end = summary(lat_samples=0, responses=0)
        ticks = [summary(type="tick", t=p["warmup"] + i, seconds=1) for i in range(5)]
        self.assertFalse(matrix.load_errors(p, [*ticks, end]))
        for rows in ([end], [*ticks, dict(end, sessions_ready=7)],
                     [dict(ticks[0], sessions_ready=6), *ticks[1:], end]):
            self.assertTrue(matrix.load_errors(p, rows))
        self.assertEqual(matrix.latency(end), {})

    def test_rejects_bad_warmup_shortfall_and_missing_latency(self):
        p = matrix.plan("echo", 8, 5, False)
        good = summary(sessions_ready=p["conns"], responses=p["rate"] * 5)
        self.assertFalse(matrix.load_errors(p, [good]))
        for change in (dict(seconds=2), dict(timeouts=1), dict(responses=0),
                       dict(lat_samples=0), dict(integrity=1), dict(dropped=1),
                       dict(last_error="early close")):
            self.assertTrue(matrix.load_errors(p, [dict(good, **change)]))
        bad_tick = summary(type="tick", integrity=1, t=1)
        self.assertTrue(matrix.load_errors(p, [bad_tick, good]))
        self.assertEqual(matrix.latency(good), {"p50_us": 17, "p95_us": 60, "p99_us": 80})

    def test_me_error_or_missing_direction_invalidates_mixed(self):
        self.assertFalse(matrix.me_errors("mixed", me_report()))
        for section, key, value in (("errors", "protocol", 1), ("errors", "flag_errors", 1),
                                    ("connections", "rejected", 2), ("requests", "upload", 0)):
            report = me_report()
            report[section][key] = value
            self.assertTrue(matrix.me_errors("mixed", report))

    def test_stopped_child_is_resumed_even_on_interrupt(self):
        child = Mock()
        with patch.object(matrix.time, "sleep", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                matrix.pause(child)
        self.assertEqual([call.args[0] for call in child.send_signal.call_args_list],
                         [signal.SIGSTOP, signal.SIGCONT])

    def test_probe_latency_is_separate_from_primary_rates_and_verdict(self):
        def fake_start(*args, output):
            row = summary(gen_cpu_s=1, reconnects=0, rx_gbps=1, tx_gbps=0, hs_per_s=0,
                          resp_per_s=100)
            if output.name == "main.jsonl":
                row.update(sessions_ready=20, resp_per_s=200, full_verified=4, lat_samples=0)
            else:
                row.update(integrity=1)
            output.write_text(json.dumps(row))
            return Mock(wait=Mock(return_value=0))

        p = matrix.plan("smoke", 0, 5, False)
        samples = [{"t": t, "rss_kib": 100, "proxy_s": 1, "me_s": 1} for t in (2, 3)]
        args = SimpleNamespace(load="mtload", load_cpus=None)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(matrix, "start", side_effect=fake_start), \
                patch.object(matrix, "monitor", return_value=(samples, [])):
            root = Path(directory)
            result = matrix.wave(root, root / "wave", p, args, 1234, Mock(), Mock())
        self.assertEqual(result["metrics"]["p99_us"], 80)
        self.assertEqual(result["metrics"]["resp_per_s"], 200)
        self.assertEqual(result["errors"], ["probe: integrity"])

    def test_memory_trend_excludes_ramp_and_teardown(self):
        samples = [{"t": t, "rss_kib": rss, "proxy_s": t / 2, "me_s": t / 4}
                   for t, rss in [(0, 100), (2, 200), (3, 300), (4, 260), (6, 800)]]
        stats = matrix.window_stats(samples, 2, 4)
        self.assertEqual(stats["rss_delta_kib"], 60)
        self.assertEqual(stats["rss_peak_kib"], 300)
        self.assertEqual(stats["rss_end_kib"], 260)
        self.assertEqual(stats["proxy_cores"], 0.5)
        self.assertEqual(stats["me_cores"], 0.25)

    def test_window_stats_reports_fd_trend_and_rejects_zero_elapsed(self):
        samples = [
            {"t": 2, "rss_kib": 100, "proxy_s": 1, "me_s": 1, "fd_count": 10},
            {"t": 3, "rss_kib": 120, "proxy_s": 2, "me_s": 1.5, "fd_count": 25},
            {"t": 4, "rss_kib": 110, "proxy_s": 3, "me_s": 2, "fd_count": 12},
        ]
        stats = matrix.window_stats(samples, 2, 4)
        self.assertEqual(stats["fd_delta"], 2)
        self.assertEqual(stats["fd_peak"], 25)
        self.assertEqual(stats["fd_end"], 12)
        with self.assertRaises(RuntimeError):
            matrix.window_stats([samples[0], dict(samples[0])], 2, 4)

    def test_stop_and_pause_ignore_exited_process_race(self):
        child = Mock(poll=Mock(return_value=None), returncode=-15)
        child.send_signal.side_effect = ProcessLookupError
        self.assertEqual(matrix.stop(child), -15)
        child.wait.assert_called_once_with(timeout=10)
        matrix.pause(child)

    def test_wave_stops_probe_when_main_fails_and_handles_bad_json(self):
        probe = Mock(poll=Mock(return_value=None), wait=Mock(side_effect=AssertionError))
        main_child = Mock(wait=Mock(return_value=2))

        def fake_start(*args, output):
            output.write_text("{bad json\n" if output.name == "main.jsonl" else "")
            return main_child if output.name == "main.jsonl" else probe

        p = matrix.plan("mixed", 0, 10, False)
        args = SimpleNamespace(load="mtload", load_cpus=None)
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(matrix, "start", side_effect=fake_start), \
                patch.object(matrix, "monitor", return_value=([], [])), \
                patch.object(matrix, "stop", return_value=-15) as mock_stop:
            root = Path(directory)
            with self.assertRaisesRegex(RuntimeError, "invalid JSON in main.jsonl"):
                matrix.wave(root, root / "wave", p, args, 1234, Mock(), Mock())
        mock_stop.assert_any_call(probe)

    def test_rotating_order_and_paired_not_pooled_ratios(self):
        labels = ["old", "new", "fork"]
        self.assertEqual([matrix.order(labels, i)[0] for i in range(3)], labels)
        runs = [
            {"old": {"rps": 10}, "new": {"rps": 20}},
            {"new": {"rps": 90}, "old": {"rps": 100}},
        ]
        result = matrix.compare(["old", "new"], runs)
        self.assertAlmostEqual(result["new"]["rps"]["median_ratio"], 1.45)
        self.assertEqual(result["new"]["rps"]["median"], 55)
        self.assertEqual(result["new"]["rps"]["ratios"], [2, 0.9])
        self.assertIsNone(matrix.compare(["old", "new"], [
            {"old": {"rps": 0}, "new": {"rps": 5}}])["new"]["rps"]["median_ratio"])


if __name__ == "__main__":
    unittest.main()
