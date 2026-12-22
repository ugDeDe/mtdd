"""Offline tests: synthetic procfs/sysfs, no network or CPU changes."""

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).resolve().parents[2] / "tools" / "host_tuning.py"
SPEC = importlib.util.spec_from_file_location("host_tuning", MODULE_PATH)
tuning = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tuning)


class HostTuningTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.write("proc/self/status", "Cpus_allowed_list:\t2-3,6,8\n")
        self.write("proc/stat", "btime 1700000000\n")
        self.write("proc/self/limits", "Max open files   2048    4096    files\n")
        self.write("proc/meminfo", "MemTotal: 8388608 kB\nMemAvailable: 6000000 kB")
        self.write("proc/self/cgroup", "0::/slice/service")
        self.write("sys/fs/cgroup/slice/cpu.max", "120000 100000")
        self.write("sys/fs/cgroup/slice/service/cpu.max", "max 100000")
        self.write("sys/fs/cgroup/slice/memory.max", str(2 << 30))
        self.write("sys/fs/cgroup/slice/service/memory.max", str(3 << 30))
        for cpu, group in [(2, "2-3"), (3, "2-3"), (6, "4,6"), (8, "8")]:
            base = f"sys/devices/system/cpu/cpu{cpu}"
            self.write(base + "/topology/thread_siblings_list", group)
            self.write(base + "/cpufreq/scaling_governor", "powersave")

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + "\n")
        return path

    def run_tool(self, *args, text=False):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            tuning.main(list(args) + ([] if text else ["--json"]), root=self.root)
        return stdout.getvalue() if text else json.loads(stdout.getvalue())

    def test_auto_workers_respect_parent_quota_and_skip_smt_sibling(self):
        result = self.run_tool()
        self.assertEqual(result["cpu"]["allowed"], [2, 3, 6, 8])
        self.assertEqual(result["cpu"]["quota_cpus"], 1.2)
        self.assertEqual(result["cpu"]["topology"]["2"]["governor"], "powersave")
        self.assertEqual(result["mtdd"]["workers"], 2)
        self.assertEqual(result["mtdd"]["pinned_cpus"], [2, 6])
        self.assertEqual(result["mtdd"]["global_buffer_bytes"], 512 << 20)
        self.assertEqual(result["limits"]["nofile_soft"], 2048)
        self.assertEqual(result["limits"]["nofile_hard"], 4096)
        self.assertLess(result["mtdd"]["suggested_max_connections"], 1024)

    def test_explicit_config_binds_in_order_and_reports_pressure(self):
        self.write("proc/sys/net/core/somaxconn", "128")
        report = self.run_tool("--workers", "2", "--worker-cpus", "6,2",
                               "--global-buffer-bytes", str(64 << 20),
                               "--max-connections", "3000")
        self.assertEqual(report["mtdd"]["pinned_cpus"], [6, 2])
        self.assertEqual(report["mtdd"]["listen_backlog"], 3000)
        self.assertEqual(report["mtdd"]["effective_backlog"], 128)
        advice = " ".join(report["advice"])
        for term in ("somaxconn", "LimitNOFILE", "64 КиБ"):
            self.assertIn(term, advice)

    def test_minimum_per_worker_and_memory_fallback(self):
        self.write("proc/self/cgroup", "5:memory:/sandbox")
        self.write("sys/fs/cgroup/memory/sandbox/memory.limit_in_bytes", str(128 << 20))
        args = ["--max-frame-bytes", str(16 << 20)]
        auto = self.run_tool(*args)["mtdd"]
        self.assertEqual(auto["workers"], 1)
        self.assertEqual(auto["pinned_cpus"], [])
        self.assertEqual(auto["global_buffer_bytes"], 64 << 20)
        explicit = self.run_tool(*args, "--workers", "3")["mtdd"]
        self.assertEqual(explicit["global_buffer_bytes"], 3 * ((32 << 20) + (576 << 10)))
        self.write("proc/meminfo", "")
        self.assertEqual(self.run_tool()["mtdd"]["global_buffer_bytes"], 256 << 20)

    def test_invalid_or_unavailable_cpu_lists_and_config_are_rejected(self):
        for args in (["--cpus", "0"], ["--cpus", "6-2"], ["--cpus", "1-999999999"],
                     ["--worker-cpus", "2"], ["--workers", "2", "--worker-cpus", "2,2"],
                     ["--workers", "1", "--worker-cpus", "4"], ["--max-connections", "0"],
                     ["--workers", "2", "--global-buffer-bytes", "5242880"],
                     ["--interface", "../etc"]):
            with self.subTest(args=args), self.assertRaises(SystemExit) as error:
                with contextlib.redirect_stderr(io.StringIO()):
                    self.run_tool(*args)
            self.assertEqual(error.exception.code, 2)

    def test_queues_irq_masks_and_counter_deltas(self):
        net = "sys/class/net/eth0"
        self.write(net + "/queues/rx-0/rps_cpus", "00000004")
        self.write(net + "/queues/rx-0/rps_flow_cnt", "256")
        self.write(net + "/queues/tx-0/xps_cpus", "00000040")
        self.write(net + "/device/msi_irqs/42", "msix")
        self.write("proc/irq/42/effective_affinity_list", "2")
        self.write("proc/interrupts", "  CPU2 CPU6\n42: 2 4 PCI-MSI virtio0-input.0\n")
        self.write("proc/net/netstat", "TcpExt: ListenDrops Other\nTcpExt: 7 11")
        before = self.run_tool("--interface", "eth0")
        nic = before["interfaces"]["eth0"]
        self.assertEqual(nic["rx"]["rx-0"]["rps_cpus"], "00000004")
        self.assertEqual(nic["tx"]["tx-0"]["xps_cpus"], "00000040")
        self.assertEqual(nic["irq"]["42"]["effective"], "2")
        self.write("proc/interrupts", "  CPU2 CPU6\n42: 5 4 PCI-MSI virtio0-input.0\n")
        self.write("proc/net/netstat", "TcpExt: ListenDrops Other\nTcpExt: 9 12")
        delta = self.run_tool("--since", str(self.write("before", json.dumps(before))))["delta"]
        self.assertEqual(delta["irq"]["eth0"]["42"], {"2": 3, "6": 0})
        self.assertEqual(delta["tcp"]["host_tcp_listen_drops_total"], 2)

    def test_echo_window_idle_latency_residency_and_counter_reset(self):
        state = "sys/devices/system/cpu/cpu2/cpuidle/state3/"
        self.write(state + "name", "C6")
        self.write(state + "latency", "120")
        self.write(state + "usage", "10")
        self.write(state + "time", "100")
        with patch.object(tuning.time, "monotonic_ns", side_effect=[10**9, 3 * 10**9]):
            before = self.run_tool("--cpus", "2,6")
            self.write(state + "usage", "18")
            self.write(state + "time", "500100")
            path = self.write("before", json.dumps(before))
            result = self.run_tool("--cpus", "2,6", "--since", str(path))
        row = result["delta"]["idle"]["cpu2/state3"]
        self.assertEqual(row["exit_latency_us"], 120)
        self.assertEqual(row["usage"], 8)
        self.assertEqual(row["time_us"], 500000)
        self.assertEqual(row["residency_pct"], 25)
        self.write(state + "usage", "1")
        reset = self.run_tool("--cpus", "2,6", "--since", str(path))
        self.assertIsNone(reset["delta"]["idle"]["cpu2/state3"]["usage"])

    def test_bad_snapshot_or_different_boot_is_not_compared(self):
        before = self.run_tool()
        self.write("proc/stat", "btime 1700001234")
        for data in ("[]", "{", json.dumps(before)):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                self.run_tool("--since", str(self.write("before", data)))

    def test_missing_optional_kernel_interfaces_and_text_mode(self):
        self.write("proc/self/cgroup", "0::/../../outside")
        self.write("sys/fs/cgroup/cpu.max", "50000 100000")
        self.write("proc/self/limits", "")
        self.write("sys/devices/system/cpu/cpu6/topology/thread_siblings_list", "")
        result = self.run_tool("--workers", "2")
        self.assertEqual(result["mtdd"]["pinned_cpus"], [2, 3])
        self.assertEqual(result["cpu"]["quota_cpus"], 0.5)
        self.assertIsNone(result["limits"]["nofile_soft"])
        self.assertEqual(result["idle"], {})
        text = self.run_tool(text=True)
        for term in ("Рекомендации", "cpuidle", "workers", "powersave"):
            self.assertIn(term, text)


    def single_queue_nic(self, name="eth0", cpus="0-7"):
        self.write("proc/self/status", "Cpus_allowed_list:\t%s\n" % cpus)
        self.write("sys/devices/system/cpu/online", cpus)
        net = "sys/class/net/" + name
        self.write(net + "/device/msi_irqs/40", "msix")
        self.write(net + "/queues/rx-0/rps_cpus", "00")
        self.write(net + "/queues/rx-0/rps_flow_cnt", "0")
        self.write(net + "/queues/tx-0/xps_cpus", "00")
        self.write("proc/irq/40/effective_affinity_list", "0")
        self.write("proc/sys/net/core/rps_sock_flow_entries", "0")
        self.write("proc/net/route", "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                   "%s 00000000 0101A8C0 0003 0 0 0 00000000\n"
                   "%s 0001A8C0 00000000 0001 0 0 0 00FFFFFF" % (name, name))
        return net

    def test_single_queue_nic_gets_rps_rfs_and_apply_is_idempotent_and_reverts(self):
        net = self.single_queue_nic()
        self.write("sys/class/net/docker0/queues/rx-0/rps_cpus", "00")  # virtual: ignored
        report = self.run_tool()
        self.assertEqual(list(report["interfaces"]), ["eth0"])
        plan = {item["path"]: item["value"] for item in report["plan"]}
        self.assertEqual(plan, {
            net + "/queues/rx-0/rps_cpus": "000000ff",
            "proc/sys/net/core/rps_sock_flow_entries": "32768",
            net + "/queues/rx-0/rps_flow_cnt": "32768",
        })
        # The NIC IRQ CPU is a small minority: reactors are offered the rest,
        # still within the 1.2 CPU cgroup quota of setUp.
        self.assertEqual(report["mtdd"]["worker_cpus_suggestion"],
                         {"workers": 2, "worker_cpus": "1-2"})
        applied = self.run_tool("--apply")["applied"]
        self.assertEqual({row["result"] for row in applied}, {"applied"})
        self.assertEqual((self.root / net / "queues/rx-0/rps_cpus").read_text(), "000000ff\n")
        again = self.run_tool("--apply")
        self.assertEqual(again["plan"], [])
        self.assertEqual(again["applied"], [])
        # An operator change after apply survives the revert.
        self.write(net + "/queues/rx-0/rps_flow_cnt", "1024")
        results = {row["path"]: row["result"] for row in self.run_tool("--revert")}
        self.assertEqual(results[net + "/queues/rx-0/rps_flow_cnt"], "kept: changed since apply")
        self.assertEqual((self.root / net / "queues/rx-0/rps_cpus").read_text(), "00\n")
        self.assertEqual((self.root / "proc/sys/net/core/rps_sock_flow_entries").read_text(), "0\n")
        self.assertEqual(self.run_tool("--revert"), [])

    def test_small_host_and_configured_rps_are_left_alone(self):
        net = self.single_queue_nic(cpus="0-1")
        report = self.run_tool()
        self.assertEqual(report["plan"], [])
        self.assertNotIn("worker_cpus_suggestion", report["mtdd"])
        self.assertIn("RPS не включаю", " ".join(report["advice"]))
        self.single_queue_nic()
        self.write(net + "/queues/rx-0/rps_cpus", "0f")
        self.assertEqual(self.run_tool()["plan"], [])

    def test_failed_write_is_reported_and_not_journaled(self):
        net = self.single_queue_nic()
        (self.root / net / "queues/rx-0/rps_flow_cnt").unlink()
        (self.root / net / "queues/rx-0/rps_flow_cnt").mkdir()
        with patch.object(tuning, "read_file", side_effect=lambda path: (
                "0" if path.name == "rps_flow_cnt" else tuning.Path.read_text(path).strip()
                if path.is_file() else None)):
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                status = tuning.main(["--json", "--apply"], root=self.root)
        self.assertEqual(status, 1)
        results = {row["path"]: row["result"] for row in json.loads(stdout.getvalue())["applied"]}
        self.assertTrue(results[net + "/queues/rx-0/rps_flow_cnt"].startswith("failed"))
        journal = (self.root / tuning.JOURNAL).read_text()
        self.assertNotIn("rps_flow_cnt", journal)
        self.assertIn("rps_cpus", journal)

    def test_multiqueue_irqs_spread_only_without_irqbalance(self):
        self.write("proc/self/status", "Cpus_allowed_list:\t0-3\n")
        net = "sys/class/net/ens5"
        for queue in range(2):
            self.write(net + "/queues/rx-%d/rps_cpus" % queue, "0")
            self.write(net + "/queues/tx-%d/xps_cpus" % queue, "0")
        # virtio-net: the MSI vectors belong to the PCI parent of virtioN.
        pci = self.root / "sys/devices/pci0000:00/0000:00:03.0"
        (pci / "virtio1").mkdir(parents=True)
        (self.root / net).mkdir(parents=True, exist_ok=True)
        (self.root / net / "device").symlink_to(pci / "virtio1")
        for irq in (24, 25, 26):
            self.write("sys/devices/pci0000:00/0000:00:03.0/msi_irqs/%d" % irq, "msix")
            self.write("proc/irq/%d/effective_affinity_list" % irq, "0")
            self.write("proc/irq/%d/smp_affinity_list" % irq, "0-3")
        report = self.run_tool("--interface", "ens5")
        nic = report["interfaces"]["ens5"]
        self.assertTrue(nic["virtio"])
        self.assertIsNone(nic["driver"])
        self.assertEqual(sorted(nic["irq"]), ["24", "25", "26"])
        plan = {item["path"]: item["value"] for item in report["plan"]}
        self.assertEqual(plan[net + "/queues/tx-0/xps_cpus"], "00000005")
        self.assertEqual(plan[net + "/queues/tx-1/xps_cpus"], "0000000a")
        self.assertEqual([plan["proc/irq/%d/smp_affinity_list" % irq] for irq in (24, 25, 26)],
                         ["0", "1", "2"])
        self.write("proc/4242/comm", "irqbalance")
        report = self.run_tool("--interface", "ens5")
        self.assertFalse(any(item["path"].startswith("proc/irq") for item in report["plan"]))
        self.assertIn("irqbalance", " ".join(report["advice"]))

    def test_conntrack_only_when_loaded_and_sized_by_ram(self):
        self.assertFalse(any("conntrack" in item["path"] for item in self.run_tool()["plan"]))
        self.write("proc/sys/net/netfilter/nf_conntrack_max", "65536")
        self.write("proc/sys/net/netfilter/nf_conntrack_count", "60000")
        self.write("proc/self/limits", "Max open files   1048576    1048576    files\n")
        report = self.run_tool()
        plan = {item["path"]: item["value"] for item in report["plan"]}
        # 8 GiB / 16 KiB caps the 4 x 524256 clients estimate.
        self.assertEqual(plan["proc/sys/net/netfilter/nf_conntrack_max"], str(524288))
        self.assertIn("conntrack заполнен на 91%", " ".join(report["advice"]))

    def test_config_file_and_numa_advice(self):
        self.write("proc/self/status", "Cpus_allowed_list:\t0-3\n")
        self.write("sys/devices/system/node/node0/cpulist", "0-1")
        self.write("sys/devices/system/node/node1/cpulist", "2-3")
        self.write("sys/class/net/eth1/device/numa_node", "1")
        self.write("sys/class/net/eth1/queues/rx-0/rps_cpus", "0")
        config = self.write("config.json", json.dumps({
            "workers": 2, "worker_cpus": "0-1", "max_connections": 100,
            "global_buffer_bytes": 64 << 20}))
        report = self.run_tool("--config", str(config))
        self.assertEqual(report["mtdd"]["pinned_cpus"], [0, 1])
        self.assertEqual(report["mtdd"]["listen_backlog"], 100)
        self.assertEqual(report["numa"], {"0": "0-1", "1": "2-3"})
        self.assertIn("NUMA-узле 1", " ".join(report["advice"]))
        bad = self.write("bad.json", json.dumps({"worker_cpus": "0-1"}))
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.run_tool("--config", str(bad))

    def test_cpu_list_helpers_round_trip(self):
        self.assertEqual(tuning.parse_cpu_list("0-2,5,7-8"), [0, 1, 2, 5, 7, 8])
        self.assertEqual(tuning.format_cpu_list([8, 0, 1, 2, 5, 7]), "0-2,5,7-8")
        self.assertEqual(tuning.format_mask([0, 33], "00000000"), "00000002,00000001")
        self.assertEqual(tuning.mask_cpus("00000002,00000001"), [0, 33])
        self.assertIsNone(tuning.mask_cpus(None))
        self.assertIsNone(tuning.mask_cpus(""))
        self.assertIsNone(tuning.mask_cpus("0x1"))
        self.assertEqual(tuning.core_first([0, 1, 2, 3], {0: "0-1", 1: "0-1", 2: "2-3", 3: "2-3"}.get),
                         [0, 2, 1, 3])

    def test_non_virtio_pci_ignores_parent_root_port_msi_irqs_and_missing_xps(self):
        self.write("proc/self/status", "Cpus_allowed_list:\t0-7\n")
        self.write("sys/devices/system/cpu/online", "0-7")
        root_port = self.root / "sys/devices/pci0000:00/0000:00:02.2"
        endpoint = root_port / "0000:01:00.0"
        endpoint.mkdir(parents=True)
        self.write("sys/devices/pci0000:00/0000:00:02.2/msi_irqs/30", "msix")
        self.write("sys/devices/pci0000:00/0000:00:02.2/0000:01:00.0/msi_irqs/99", "msix")
        self.write("sys/devices/pci0000:00/0000:00:02.2/0000:01:00.0/irq", "99")
        self.write("proc/irq/30/effective_affinity_list", "5")
        self.write("proc/irq/99/effective_affinity_list", "7")
        self.write("proc/interrupts",
                   "  CPU5 CPU7\n"
                   "30: 1 0 IR-PCI-MSI-0000:00:02.2 PCIe PME\n"
                   "99: 0 42 IR-PCI-MSI-0000:01:00.0 mt7921e\n")
        net = "sys/class/net/wlan0"
        (self.root / net / "queues/rx-0").mkdir(parents=True)
        (self.root / net / "queues/tx-0").mkdir(parents=True)  # xps_cpus absent
        (self.root / net / "device").symlink_to(endpoint)
        self.write(net + "/napi_defer_hard_irqs", "2")
        self.write(net + "/gro_flush_timeout", "1000000")
        report = self.run_tool("--interface", "wlan0")
        nic = report["interfaces"]["wlan0"]
        self.assertFalse(nic["virtio"])
        self.assertEqual(list(nic["irq"]), ["99"])
        self.assertIsNone(nic["tx"]["tx-0"]["xps_cpus"])
        self.assertEqual(nic["napi_defer_hard_irqs"], 2)
        self.assertEqual(nic["gro_flush_timeout"], 1000000)
        self.assertEqual(report["plan"], [])  # missing rps_cpus must not generate writes
        self.assertNotIn("worker_cpus_suggestion", report["mtdd"])  # pinned [0, 1] avoids CPU 7
        full = self.run_tool("--interface", "wlan0", "--workers", "8")
        # Only CPU 7 (endpoint IRQ 99) is excluded; CPU 5 (root port IRQ 30) is free.
        self.assertEqual(full["mtdd"]["worker_cpus_suggestion"],
                         {"workers": 7, "worker_cpus": "0-6"})
        text = self.run_tool("--interface", "wlan0", text=True)
        self.assertIn("NAPI defer=2 gro_flush=1000000", text)

    def test_missing_xps_on_multiqueue_nic_is_not_planned(self):
        self.write("proc/self/status", "Cpus_allowed_list:\t0-3\n")
        net = "sys/class/net/eth0"
        for q in range(2):
            (self.root / net / ("queues/tx-%d" % q)).mkdir(parents=True)
        self.write(net + "/device/irq", "0")
        report = self.run_tool("--interface", "eth0")
        self.assertEqual(report["plan"], [])

    def test_io_uring_limits_tcp_buffers_and_qdisc_advice(self):
        self.write("proc/self/limits",
                   "Max open files   1048576  1048576  files\n"
                   "Max locked memory  65536   65536   bytes\n"
                   "Max processes       16      16     processes\n")
        self.write("proc/sys/net/ipv4/tcp_congestion_control", "bbr")
        self.write("proc/sys/net/core/default_qdisc", "fq_codel")
        self.write("proc/sys/net/core/rmem_max", "212992")
        self.write("proc/sys/net/core/wmem_max", "212992")
        self.write("proc/version", "Linux version 5.4.0-100-generic (gcc)")
        report = self.run_tool()
        self.assertTrue(report["io_uring"]["available"])
        self.assertFalse(report["io_uring"]["memlock_exempt"])
        self.assertEqual(report["limits"]["memlock_soft"], 65536)
        self.assertEqual(report["limits"]["nproc_soft"], 16)
        advice = " ".join(report["advice"])
        for term in ("fq", "rmem_max", "wmem_max", "Max processes", "Max locked memory"):
            self.assertIn(term, advice)

        self.write("proc/sys/kernel/osrelease", "4.19.0")
        old_report = self.run_tool()
        self.assertFalse(old_report["io_uring"]["available"])
        self.assertIn("≥ 5.1", " ".join(old_report["advice"]))

    def test_live_qdisc_mismatch_with_bbr_is_reported(self):
        self.write("proc/sys/net/ipv4/tcp_congestion_control", "bbr")
        self.write("proc/sys/net/core/default_qdisc", "fq")
        net = "sys/class/net/eth0"
        (self.root / net / "queues/rx-0").mkdir(parents=True)
        (self.root / net / "device").mkdir(parents=True)
        self.write(net + "/device/irq", "0")
        with patch.object(tuning, "active_qdisc",
                          return_value={"root": "fq_codel", "handle": "0:", "leaves": []}):
            report = self.run_tool("--interface", "eth0")
            text = self.run_tool("--interface", "eth0", text=True)
        self.assertEqual(report["interfaces"]["eth0"]["qdisc"], "fq_codel")
        self.assertIn("tc qdisc replace dev eth0 root fq", " ".join(report["advice"]))
        self.assertIn("qdisc=fq_codel", text)
        live_host = tuning.Host(Path("/"), "self")
        with patch.object(
            tuning.subprocess,
            "check_output",
            return_value="qdisc fq_codel 0: root refcnt 2 limit 10240p\n",
        ):
            self.assertEqual(tuning.active_qdisc(live_host, "eth0"),
                             {"root": "fq_codel", "handle": "0:", "leaves": []})

        self.write("proc/sys/kernel/osrelease", "6.6.10")
        self.write("proc/sys/kernel/io_uring_disabled", "1")
        dis1 = self.run_tool()
        self.assertTrue(dis1["io_uring"]["available"])
        self.assertIn("io_uring_disabled=1", " ".join(dis1["advice"]))

        self.write("proc/sys/kernel/io_uring_disabled", "2")
        dis2 = self.run_tool()
        self.assertFalse(dis2["io_uring"]["available"])
        self.assertIn("io_uring_disabled=2", " ".join(dis2["advice"]))

    def test_io_uring_unknown_without_proc_release_does_not_leak_host(self):
        report = self.run_tool()
        self.assertIsNone(report["io_uring"]["kernel_release"])
        self.assertIsNone(report["io_uring"]["available"])

    def test_softirq_deltas_and_backward_compatible_snapshot(self):
        self.write("proc/softirqs",
                   "            CPU2  CPU6\n"
                   "  NET_TX:     10    20\n"
                   "  NET_RX:    100   200\n")
        before = self.run_tool()
        self.assertEqual(before["softirqs"]["NET_RX"], {"2": 100, "6": 200})
        self.write("proc/softirqs",
                   "            CPU2  CPU6\n"
                   "  NET_TX:     15    10\n"
                   "  NET_RX:    140   200\n")
        after = self.run_tool("--since", str(self.write("before", json.dumps(before))))
        self.assertEqual(after["delta"]["softirq"]["NET_RX"], {"2": 40, "6": 0})
        self.assertEqual(after["delta"]["softirq"]["NET_TX"], {"2": 5, "6": None})
        text = self.run_tool("--since", str(self.root / "before"), text=True)
        self.assertIn("softirq NET_RX: cpu2=40", text)
        before.pop("softirqs")
        compat = self.run_tool("--since", str(self.write("old", json.dumps(before))))
        self.assertEqual(compat["delta"]["softirq"], {})

    def test_config_rejects_booleans_zeros_and_non_string_worker_cpus(self):
        for payload in (
            {"workers": True},
            {"workers": 1, "max_connections": False},
            {"global_buffer_bytes": 0},
            {"max_frame_bytes": 0},
            {"max_connections": 0},
            {"worker_cpus": 123},
        ):
            with self.subTest(payload=payload):
                cfg = self.write("cfg.json", json.dumps(payload))
                with self.assertRaises(SystemExit) as error, contextlib.redirect_stderr(io.StringIO()):
                    self.run_tool("--config", str(cfg))
                self.assertEqual(error.exception.code, 2)

    def test_cpu_quota_zero_ignored_and_large_integer_exact(self):
        self.write("sys/fs/cgroup/slice/cpu.max", "0 100000")
        report = self.run_tool()
        self.assertIsNone(report["cpu"]["quota_cpus"])
        self.assertEqual(report["mtdd"]["workers"], 4)
        self.write("sys/fs/cgroup/slice/cpu.max", "%d %d" % (2 * 10**18 + 1, 10**18))
        report = self.run_tool()
        self.assertEqual(report["mtdd"]["workers"], 3)

    def test_cpu_affinity_false_suppresses_worker_cpus_suggestion(self):
        self.single_queue_nic()
        report = self.run_tool("--no-cpu-affinity")
        self.assertEqual(report["mtdd"]["pinned_cpus"], [])
        self.assertNotIn("worker_cpus_suggestion", report["mtdd"])

    def test_revert_keeps_failed_entries_and_ignores_mask_equality_for_counters(self):
        net = self.single_queue_nic()
        self.run_tool("--apply")
        # Write 0x8000 (hex for 32768): must NOT match decimal "32768" as a CPU mask.
        self.write(net + "/queues/rx-0/rps_flow_cnt", "0x8000")
        # Fail writing back rps_cpus while keeping it readable (e.g. non-root EACCES).
        rps_path = self.root / net / "queues/rx-0/rps_cpus"
        real_write_text = tuning.Path.write_text
        def fake_write(path, data, *args, **kwargs):
            if path == rps_path:
                raise PermissionError(13, "Permission denied")
            return real_write_text(path, data, *args, **kwargs)
        with patch.object(tuning.Path, "write_text", fake_write):
            results = {r["path"]: r["result"] for r in self.run_tool("--revert")}
        self.assertEqual(results[net + "/queues/rx-0/rps_flow_cnt"], "kept: changed since apply")
        self.assertTrue(results[net + "/queues/rx-0/rps_cpus"].startswith("failed"))
        journal = (self.root / tuning.JOURNAL).read_text()
        self.assertIn("rps_cpus", journal)
        self.assertNotIn("rps_flow_cnt", journal)

    def test_text_mode_handles_none_cpuidle_and_irq_fields(self):
        state = self.root / "sys/devices/system/cpu/cpu2/cpuidle/state0"
        state.mkdir(parents=True)  # name and latency missing
        state2 = self.root / "sys/devices/system/cpu/cpu2/cpuidle/state1"
        state2.mkdir(parents=True)
        self.write("sys/devices/system/cpu/cpu2/cpuidle/state1/name", "C1")
        self.write("sys/devices/system/cpu/cpu2/cpuidle/state1/latency", "10")
        self.write("sys/class/net/eth0/device/irq", "44")
        text = self.run_tool("--interface", "eth0", text=True)
        self.assertIn("state0 ?", text)
        self.assertIn("44→?", text)

    def test_default_route_ignores_loopback(self):
        self.write("proc/net/route",
                   "Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
                   "lo 00000000 00000000 0001 0 0 0 00000000\n"
                   "eth0 00000000 0101A8C0 0003 0 0 0 00000000\n")
        self.assertEqual(tuning.default_route_ifaces(tuning.Host(self.root)), ["eth0"])

    def test_parse_qdiscs_takes_only_direct_mq_children_in_hex_order(self):
        text = ("qdisc mq 8001: root \n"
                "qdisc fq_codel 0: parent 8001:10 limit 10240p flows 1024\n"
                "qdisc pfifo_fast 0: parent 8001:a bands 3\n"
                "qdisc fq 8005: parent 8001:9 limit 10000p\n"
                "qdisc netem 8006: parent 8005:1 limit 1000\n"
                "qdisc ingress ffff: parent ffff:fff1 ---------------- \n")
        self.assertEqual(tuning.parse_qdiscs(text), {
            "root": "mq", "handle": "8001:", "leaves": ["fq", "pfifo_fast", "fq_codel"]})
        self.assertEqual(
            tuning.parse_qdiscs("qdisc mq 0: root \nqdisc fq_codel 0: parent :a limit 1p\n"
                                "qdisc fq 0: parent :1 limit 1p\nqdisc clsact ffff: parent ffff:fff1 \n"),
            {"root": "mq", "handle": "0:", "leaves": ["fq", "fq_codel"]})
        self.assertEqual(
            tuning.parse_qdiscs("qdisc htb 1: root refcnt 9 r2q 10\nqdisc fq 10: parent 1:10 limit 1p\n"),
            {"root": "htb", "handle": "1:", "leaves": []})
        self.assertIsNone(tuning.parse_qdiscs("qdisc clsact ffff: parent ffff:fff1 \n"))

    def qdisc_advice(self, root, tx, handle="0:", leaves=(), bbr=True):
        nic = {"qdisc": root, "qdisc_handle": handle, "qdisc_leaves": list(leaves),
               "tx": {"tx-%d" % i: {} for i in range(tx)}}
        return tuning.qdisc_advice("eth0", nic, bbr, "fq")

    def test_qdisc_advice_is_silent_when_nothing_should_change(self):
        for root, tx, leaves in (("fq", 1, []), ("fq", 0, []), ("mq", 16, ["fq"] * 16), ("mq", 16, []),
                                 ("noqueue", 1, []), ("noqueue", 4, []), ("htb", 1, []),
                                 ("cake", 1, []), ("mqprio", 4, []), (None, 4, [])):
            with self.subTest(root=root, tx=tx):
                self.assertIsNone(self.qdisc_advice(root, tx, leaves=leaves))
        self.assertIsNone(self.qdisc_advice("mq", 2, leaves=["fq_codel"] * 2, bbr=False))

    def test_qdisc_advice_replaces_mq_leaves_but_not_root(self):
        leaves = ["fq"] * 15 + ["fq_codel"]
        loop = "for i in $(seq 1 16); do tc qdisc replace dev eth0 parent %s$(printf %%x $i) fq; done"
        advice = self.qdisc_advice("mq", 16, "0:", leaves)
        self.assertTrue(advice.endswith(
            ": tc qdisc replace dev eth0 root handle 1: mq && " + loop % "1:"), advice)
        advice = self.qdisc_advice("mq", 16, "8001:", leaves)
        self.assertTrue(advice.endswith(": " + loop % "8001:"), advice)
        self.assertNotIn("root", advice)

    def test_qdisc_advice_splits_multiqueue_root_fq_for_any_congestion_control(self):
        for bbr in (True, False):
            advice = self.qdisc_advice("fq", 12, "8002:", bbr=bbr)
            self.assertIn("блокировку", advice)
            self.assertIn("root handle 1: mq && for i in $(seq 1 12); do", advice)
        # Reusing the handle of the live fq would be rejected by the kernel.
        advice = self.qdisc_advice("fq", 12, "1:")
        self.assertIn("root handle 2: mq && ", advice)
        self.assertIn("parent 2:$(printf %x $i) fq", advice)

    def test_qdisc_advice_keeps_root_fq_for_single_queue_and_respects_shaping(self):
        for root in ("pfifo_fast", "fq_codel"):
            self.assertIn("tc qdisc replace dev eth0 root fq", self.qdisc_advice(root, 1))
        for root in ("htb", "tbf", "hfsc", "cake"):
            advice = self.qdisc_advice(root, 8)
            self.assertIn("оператору", advice)
            self.assertNotIn("tc qdisc", advice)

    def test_mq_leaves_are_reported_and_root_fq_is_flagged_without_bbr(self):
        net = self.single_queue_nic()
        self.write(net + "/queues/tx-1/xps_cpus", "00")
        self.write("proc/sys/net/ipv4/tcp_congestion_control", "cubic")
        with patch.object(tuning, "active_qdisc",
                          return_value={"root": "mq", "handle": "0:", "leaves": ["fq", "fq_codel"]}):
            nic = self.run_tool()["interfaces"]["eth0"]
            text = self.run_tool(text=True)
        self.assertEqual((nic["qdisc"], nic["qdisc_leaves"]), ("mq", ["fq", "fq_codel"]))
        self.assertIn("qdisc=mq (fq×1, fq_codel×1)", text)
        with patch.object(tuning, "active_qdisc",
                          return_value={"root": "fq", "handle": "8001:", "leaves": []}):
            self.assertIn("seq 1 2", " ".join(self.run_tool()["advice"]))


if __name__ == "__main__":
    unittest.main()
