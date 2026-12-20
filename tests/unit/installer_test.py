#!/usr/bin/env python3
"""Exercise the download path without root, systemd, or external network."""

import hashlib
import http.server
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
import unicodedata
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
INSTALLER = ROOT / "install.sh"


class KernelTuningTest(unittest.TestCase):
    # Fake modprobe bodies; the real one must never run from a test.
    MODPROBE_FAILS = "exit 1\n"
    # Loading tcp_bbr makes bbr appear in the available list, as on a stock
    # Debian/Ubuntu kernel (CONFIG_TCP_CONG_BBR=m).
    MODPROBE_LOADS = (
        'avail=proc/sys/net/ipv4/tcp_available_congestion_control\n'
        'case "$2" in\n'
        '  tcp_bbr) grep -qw bbr "$avail" || printf " bbr" >>"$avail"; exit 0 ;;\n'
        '  sch_fq) exit 0 ;;\n'
        'esac\n'
        'exit 1\n')

    def tune(self, root, page_size, files, modprobe=MODPROBE_FAILS):
        """Runs tune_kernel's script in `root`; returns the sysctl conf."""
        body = INSTALLER.read_text().split("tune_kernel() {", 1)[1]
        script = body.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
        for name, value in {
            "proc/meminfo": "MemTotal: 1048576 kB",
            "proc/sys/net/ipv4/tcp_mem": "1 2 3",
            "proc/sys/net/ipv4/tcp_max_orphans": "100",
            "proc/sys/net/core/somaxconn": "20000",
            **files,
        }.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value)
        bindir = root / "bin"
        bindir.mkdir(exist_ok=True)
        fake = bindir / "modprobe"
        fake.write_text('#!/bin/sh\necho "$*" >>modprobe.log\n' + modprobe)
        fake.chmod(0o755)
        (root / "modprobe.log").write_text("")
        script = script.replace("/proc/", "proc/").replace("/sys/fs/", "sys/fs/")
        env = dict(os.environ, PATH=f"{bindir}:{os.environ.get('PATH', '/usr/bin:/bin')}")
        subprocess.run(["python3", "-", "conf", "modules"], cwd=root, check=True, env=env,
                       input=f"import os; os.sysconf = lambda key: {page_size}\n" + script,
                       text=True)
        self.modprobe_calls = (root / "modprobe.log").read_text().splitlines()
        modules = root / "modules"
        self.modules = modules.read_text() if modules.exists() else None
        return (root / "conf").read_text()

    def generate(self, page_size, files, modprobe=MODPROBE_FAILS):
        with tempfile.TemporaryDirectory() as tmp:
            return self.tune(pathlib.Path(tmp), page_size, files, modprobe)

    def test_tcp_mem_uses_kernel_pages(self):
        for size, expected in [(4096, "16384 32768 65536"), (65536, "1024 2048 4096")]:
            with self.subTest(size=size):
                conf = self.generate(size, {"sys/fs/cgroup/memory.max": "max"})
                self.assertIn("net.ipv4.tcp_mem = " + expected + "\n", conf)

    def test_restricted_memory_skips_host_memory_limits(self):
        for files in [
            {"sys/fs/cgroup/memory.max": "268435456"},
            {"sys/fs/cgroup/memory/memory.limit_in_bytes": "268435456"},
            {"proc/self/cgroup": "0::/tenant/job\n", "sys/fs/cgroup/tenant/memory.max": "268435456"},
        ]:
            with self.subTest(files=files):
                conf = self.generate(4096, files)
                self.assertNotIn("tcp_mem", conf)
                self.assertNotIn("tcp_max_orphans", conf)
                self.assertNotIn("tcp_max_tw_buckets", conf)
                self.assertIn("net.core.somaxconn = 20000", conf)

    def test_tcp_max_orphans_scales_safely_with_ram(self):
        conf = self.generate(4096, {"sys/fs/cgroup/memory.max": "max"})
        # 1 GiB RAM -> 32768 orphans instead of 131072 (which risks kernel OOM).
        self.assertIn("net.ipv4.tcp_max_orphans = 32768\n", conf)

    def test_network_proxy_tunables_and_conditional_bbr(self):
        conf = self.generate(4096, {
            "sys/fs/cgroup/memory.max": "max",
            "proc/sys/net/ipv4/tcp_slow_start_after_idle": "1",
            "proc/sys/net/ipv4/tcp_notsent_lowat": "4294967295",
            "proc/sys/net/ipv4/ip_local_port_range": "32768 60999",
            "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic bbr",
            "proc/sys/net/ipv4/tcp_congestion_control": "cubic",
            "proc/sys/net/core/default_qdisc": "fq_codel",
        })
        self.assertIn("net.ipv4.tcp_slow_start_after_idle = 0\n", conf)
        self.assertIn("net.ipv4.tcp_notsent_lowat = 32768\n", conf)
        self.assertIn("net.ipv4.ip_local_port_range = 10240 65535\n", conf)
        self.assertIn("net.core.default_qdisc = fq\n", conf)
        self.assertIn("net.ipv4.tcp_congestion_control = bbr\n", conf)

        # Operator's non-default congestion control is preserved.
        custom = self.generate(4096, {
            "sys/fs/cgroup/memory.max": "max",
            "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic bbr",
            "proc/sys/net/ipv4/tcp_congestion_control": "htcp",
            "proc/sys/net/core/default_qdisc": "cake",
        })
        self.assertNotIn("tcp_congestion_control", custom)
        self.assertNotIn("default_qdisc", custom)
        self.assertEqual(self.modprobe_calls, [], "no module is loaded for a custom algorithm")
        self.assertIsNone(self.modules)

    def test_bbr_module_is_loaded_when_the_kernel_lists_only_loaded_algorithms(self):
        conf = self.generate(4096, {
            "sys/fs/cgroup/memory.max": "max",
            "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic",
            "proc/sys/net/ipv4/tcp_congestion_control": "cubic",
            "proc/sys/net/core/default_qdisc": "fq_codel",
        }, modprobe=self.MODPROBE_LOADS)
        self.assertEqual(self.modprobe_calls, ["-q tcp_bbr", "-q sch_fq"])
        self.assertIn("net.core.default_qdisc = fq\n", conf)
        self.assertIn("net.ipv4.tcp_congestion_control = bbr\n", conf)
        self.assertIsNotNone(self.modules)
        self.assertEqual([line for line in self.modules.splitlines() if not line.startswith("#")],
                         ["tcp_bbr", "sch_fq"])

    def test_failed_modprobe_keeps_cubic_without_error(self):
        # A container or a kernel without BBR: nothing changes, nothing fails.
        conf = self.generate(4096, {
            "sys/fs/cgroup/memory.max": "max",
            "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic",
            "proc/sys/net/ipv4/tcp_congestion_control": "cubic",
            "proc/sys/net/core/default_qdisc": "fq_codel",
        })
        self.assertEqual(self.modprobe_calls, ["-q tcp_bbr"])
        self.assertNotIn("tcp_congestion_control", conf)
        self.assertNotIn("default_qdisc", conf)
        self.assertIsNone(self.modules)
        self.assertIn("net.core.somaxconn = 20000\n", conf)

    def test_second_run_keeps_bbr_and_its_module_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            first = self.tune(root, 4096, {
                "sys/fs/cgroup/memory.max": "max",
                "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic",
                "proc/sys/net/ipv4/tcp_congestion_control": "cubic",
                "proc/sys/net/core/default_qdisc": "fq_codel",
            }, modprobe=self.MODPROBE_LOADS)
            first_modules = self.modules
            # What `sysctl -p` of the first run left behind; an update runs again.
            second = self.tune(root, 4096, {
                "proc/sys/net/ipv4/tcp_congestion_control": "bbr",
                "proc/sys/net/core/default_qdisc": "fq",
            }, modprobe=self.MODPROBE_LOADS)
            self.assertEqual(second, first)
            self.assertEqual(self.modules, first_modules)
            self.assertIn("net.ipv4.tcp_congestion_control = bbr\n", second)

    def test_module_file_goes_when_bbr_is_no_longer_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "modules").write_text("tcp_bbr\nsch_fq\n")
            conf = self.tune(root, 4096, {
                "sys/fs/cgroup/memory.max": "max",
                "proc/sys/net/ipv4/tcp_available_congestion_control": "reno cubic bbr htcp",
                "proc/sys/net/ipv4/tcp_congestion_control": "htcp",
                "proc/sys/net/core/default_qdisc": "fq",
            }, modprobe=self.MODPROBE_LOADS)
            self.assertNotIn("tcp_congestion_control", conf)
            self.assertIsNone(self.modules)

    def test_socket_buffer_ceilings_scale_with_ram(self):
        files = {
            "sys/fs/cgroup/memory.max": "max",
            "proc/sys/net/core/rmem_max": "212992",
            "proc/sys/net/core/wmem_max": "212992",
        }
        conf = self.generate(4096, files)
        self.assertIn("net.core.rmem_max = 4194304\n", conf)
        self.assertIn("net.core.wmem_max = 4194304\n", conf)
        small = self.generate(4096, {**files, "proc/meminfo": "MemTotal: 524288 kB"})
        self.assertIn("net.core.rmem_max = 2097152\n", small)
        # Only raised: an operator's larger ceiling stays.
        larger = self.generate(4096, {**files, "proc/sys/net/core/rmem_max": "16777216"})
        self.assertIn("net.core.rmem_max = 16777216\n", larger)
        restricted = self.generate(4096, {**files, "sys/fs/cgroup/memory.max": "268435456"})
        self.assertNotIn("rmem_max", restricted)


class UninstallTest(unittest.TestCase):
    """cmd_uninstall of install.sh against a fake /etc, /var/lib and systemctl."""

    def setUp(self):
        if not shutil.which("unshare") or subprocess.run(
                ["unshare", "-Ur", "-m", "true"], capture_output=True).returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        for name in ("etc/systemd/system", "etc/modules-load.d", "etc/sysctl.d", "bin",
                     "varlib/mtdd", "commands"):
            (self.root / name).mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def test_uninstall_removes_the_module_files(self):
        etc = self.root / "etc"
        (etc / "systemd/system/mtdd.service").write_text("[Unit]\n")
        (etc / "modules-load.d/mtdd-bbr.conf").write_text("tcp_bbr\nsch_fq\n")
        (etc / "modules-load.d/mtdd-tls.conf").write_text("tls\n")
        (etc / "modules-load.d/other.conf").write_text("loop\n")
        systemctl = self.root / "commands/systemctl"
        systemctl.write_text("#!/bin/sh\nexit 0\n")
        systemctl.chmod(0o755)
        env = dict(os.environ, PATH=f"{self.root / 'commands'}:/usr/bin:/bin", TERM="dumb",
                   MTDD_TEST_ROOT=str(self.root), MTDD_TEST_INSTALLER=str(INSTALLER),
                   MTDD_INSTALLER_SOURCE_ONLY="1")
        script = r'''
set -eu
mount --bind "$MTDD_TEST_ROOT/etc" /etc
mount --bind "$MTDD_TEST_ROOT/bin" /usr/local/bin
mount --bind "$MTDD_TEST_ROOT/varlib" /var/lib
source "$MTDD_TEST_INSTALLER"
cmd_uninstall --yes
'''
        result = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script], env=env,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((etc / "modules-load.d/mtdd-bbr.conf").exists())
        self.assertFalse((etc / "modules-load.d/mtdd-tls.conf").exists())
        self.assertTrue((etc / "modules-load.d/other.conf").exists())
        self.assertFalse((etc / "systemd/system/mtdd.service").exists())


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass


class InstallerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.branch = self.root / "channel-dev"
        self.branch.mkdir()
        self.binary = b"#!/bin/sh\necho mtdd-test\n"
        (self.branch / "mtdd-linux-x86_64").write_bytes(self.binary)
        self.checksum(hashlib.sha256(self.binary).hexdigest())
        handler = lambda *args, **kwargs: QuietHandler(  # noqa: E731
            *args, directory=str(self.root), **kwargs
        )
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.tmp.cleanup()

    def checksum(self, digest):
        (self.branch / "SHA256SUMS").write_text(f"{digest}  mtdd-linux-x86_64\n")

    def run_installer(self, *args):
        return subprocess.run(
            ["bash", str(INSTALLER), "--binary-only",
             "--repo", "example/mtdd", "--branch", "dev", "--base-url",
             f"http://127.0.0.1:{self.server.server_port}", "--output",
             str(self.root / "installed"), *args],
            text=True, capture_output=True, timeout=20,
        )

    def test_installs_selected_branch_and_checks_hash(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "installed").read_bytes(), self.binary)
        self.assertTrue((self.root / "installed").stat().st_mode & 0o111)
        self.assertIn("mtdd", result.stdout)
        self.assertIn("dev", result.stdout)
        self.assertIn("SHA-256", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)

    def test_bad_checksum_preserves_existing_binary(self):
        (self.root / "installed").write_bytes(b"previous")
        self.checksum("0" * 64)
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "installed").read_bytes(), b"previous")

    def publish(self, directory, binary):
        release = self.root / directory
        release.mkdir()
        (release / "mtdd-linux-x86_64").write_bytes(binary)
        (release / "SHA256SUMS").write_text(
            f"{hashlib.sha256(binary).hexdigest()}  mtdd-linux-x86_64\n")

    def test_main_installs_the_latest_release(self):
        binary = b"#!/bin/sh\necho latest\n"
        self.publish("latest", binary)
        result = self.run_installer("--branch", "main")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.root / "installed").read_bytes(), binary)

    def sh(self, body):
        env = os.environ.copy()
        env["MTDD_INSTALLER_SOURCE_ONLY"] = "1"
        return subprocess.run(["bash", "-c", f'set -Eeuo pipefail; source "{INSTALLER}"; {body}'],
                              text=True, capture_output=True, env=env, timeout=20)

    def test_default_main_url_is_github_latest(self):
        r = self.sh('repo=a/b channel=main release_version=; base_url=; init_base_url; release_url')
        self.assertEqual(r.stdout, "https://github.com/a/b/releases/latest/download")
        r = self.sh('repo=a/b channel=dev release_version=; base_url=; init_base_url; release_url')
        self.assertEqual(r.stdout, "https://github.com/a/b/releases/download/channel-dev")
        r = self.sh('repo=a/b channel=main release_version=v1.2.3; base_url=; init_base_url; '
                    'release_url')
        self.assertEqual(r.stdout, "https://github.com/a/b/releases/download/v1.2.3")

    def test_version_pins_an_immutable_main_release(self):
        for requested, directory in (("1.2.3", "v1.2.3"), ("v1.2.4", "v1.2.4")):
            with self.subTest(requested=requested):
                binary = f"#!/bin/sh\necho {directory}\n".encode()
                self.publish(directory, binary)
                result = self.run_installer("--branch", "main", "--version", requested)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual((self.root / "installed").read_bytes(), binary)
                self.assertIn(directory, result.stdout)

    def test_missing_version_fails_without_touching_the_binary(self):
        (self.root / "installed").write_bytes(b"previous")
        result = self.run_installer("--branch", "main", "--version", "9.9.9")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.root / "installed").read_bytes(), b"previous")

    def test_malformed_version_or_dev_version_is_rejected(self):
        for args in (("--branch", "main", "--version", "1.2"),
                     ("--branch", "main", "--version", "latest"),
                     ("--branch", "main", "--version", "dev-1a2b3c4"),
                     ("--branch", "main", "--version", "../channel-dev"),
                     ("--branch", "main", "--version", "1.2.3; id"),
                     ("--branch", "dev", "--version", "1.2.3")):
            with self.subTest(args=args):
                result = self.run_installer(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--version", result.stderr)
                self.assertFalse((self.root / "installed").exists())

    def test_invalid_branch_is_rejected(self):
        result = self.run_installer("--branch", "other")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "installed").exists())

    def test_help_describes_interactive_and_automation_options(self):
        result = subprocess.run(["bash", str(INSTALLER), "--help"],
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        for option in ("--branch", "--version", "--domain", "--ad-tag", "--public-host",
                       "--public-port", "--binary-only"):
            self.assertIn(option, result.stdout)

    def test_help_describes_management_commands(self):
        result = subprocess.run(["bash", str(INSTALLER), "--help"],
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        for token in ("status", "users add", "users remove", "users rotate",
                      "metrics", "uninstall", "menu", "mtdd-ctl", "logs",
                      "check-config", "host", "shaping set", "shaping reset"):
            self.assertIn(token, result.stdout)

    def test_unknown_command_is_rejected(self):
        result = subprocess.run(["bash", str(INSTALLER), "bogus"],
                                text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Неизвестная команда", result.stderr)

    def test_management_commands_are_incompatible_with_binary_only(self):
        result = subprocess.run(["bash", str(INSTALLER), "status", "--binary-only"],
                                text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--binary-only", result.stderr)

    def test_management_commands_fail_cleanly_without_installation(self):
        for command in (["status"], ["users", "list"], ["menu"], ["check-config"]):
            result = subprocess.run(["bash", str(INSTALLER), *command],
                                    text=True, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0, command)
            self.assertRegex(result.stderr + result.stdout, "root|установ")

    def test_terminal_colors_respect_no_color(self):
        if not shutil.which("script"):
            self.skipTest("script is required for a pseudo-terminal")
        args = ["bash", str(INSTALLER), "--binary-only",
                "--branch", "dev", "--base-url", f"http://127.0.0.1:{self.server.server_port}",
                "--output", str(self.root / "installed")]
        env = os.environ.copy()
        env["TERM"] = "xterm"
        env.pop("NO_COLOR", None)
        for disabled in (False, True):
            if disabled:
                env["NO_COLOR"] = "1"
            result = subprocess.run(["script", "-q", "-e", "-c", shlex.join(args), "/dev/null"],
                                    env=env, text=True, capture_output=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual("\x1b[" in result.stdout, not disabled)

    def test_interactive_install_accepts_answers_through_a_pipe(self):
        binary_path = os.environ.get("MTDD_INSTALLER_INTEGRATION_BINARY")
        if not binary_path or not shutil.which("unshare") or not shutil.which("script"):
            self.skipTest("integration binary, unshare and script are required")
        if subprocess.run(["unshare", "-Ur", "-m", "true"], capture_output=True).returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        binary = pathlib.Path(binary_path).resolve().read_bytes()
        (self.branch / "mtdd-linux-x86_64").write_bytes(binary)
        self.checksum(hashlib.sha256(binary).hexdigest())
        sandbox = self.root / "interactive"
        for name in ("etc", "etc/sysctl.d", "varlib", "bin", "run/systemd/system", "commands"):
            (sandbox / name).mkdir(parents=True)
        (sandbox / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\nmtdd:x:0:0:mtdd:/var/lib/mtdd:/usr/sbin/nologin\n")
        (sandbox / "etc/group").write_text("root:x:0:\nmtdd:x:0:\n")
        for name, content in {
            "systemctl": "#!/bin/sh\nexit 0\n",
            "curl": "#!/bin/sh\ncase \"$*\" in *api.ipify.org*) printf '8.8.8.8';; *) exec /usr/bin/curl \"$@\";; esac\n",
        }.items():
            command = sandbox / "commands" / name
            command.write_text(content)
            command.chmod(0o755)
        env = os.environ.copy()
        env.update(MTDD_TEST_SANDBOX=str(sandbox), MTDD_TEST_INSTALLER=str(INSTALLER),
                   MTDD_TEST_URL=f"http://127.0.0.1:{self.server.server_port}",
                   PATH=f"{sandbox / 'commands'}:/usr/bin:/bin", TERM="dumb")
        command = r'''
set -eu
mount --bind "$MTDD_TEST_SANDBOX/etc" /etc
mount --bind "$MTDD_TEST_SANDBOX/varlib" /var/lib
mount --bind "$MTDD_TEST_SANDBOX/bin" /usr/local/bin
mount --bind "$MTDD_TEST_SANDBOX/run" /run
script -q -e -c 'bash "$MTDD_TEST_INSTALLER" --branch dev --base-url "$MTDD_TEST_URL" --domain bob.example.org --ad-tag 00112233445566778899aabbccddeeff --port 14443 --user bob --public-host proxy.example.org --public-port 443' /dev/null
python3 -c 'from pathlib import Path; [Path(p).unlink() for p in ("/etc/mtdd/config.json", "/etc/mtdd/credentials.env", "/var/lib/mtdd/users.json")]'
printf 'dev\nee\nexample.org\n00112233445566778899aabbccddeeff\n14443\nalice\n' |
  script -q -e -c 'bash "$MTDD_TEST_INSTALLER" --base-url "$MTDD_TEST_URL" --public-port 443' /dev/null
'''
        result = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", command],
                                env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        self.assertEqual(config["proxy_port"], 14443)
        self.assertEqual(config["public_host"], "8.8.8.8")
        self.assertIn("alice: https://t.me/proxy?", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)

    def test_system_install_and_update_in_isolated_mount_namespace(self):
        binary_path = os.environ.get("MTDD_INSTALLER_INTEGRATION_BINARY")
        if not binary_path or not shutil.which("unshare"):
            self.skipTest("set MTDD_INSTALLER_INTEGRATION_BINARY and install unshare")
        probe = subprocess.run(["unshare", "-Ur", "-m", "true"], capture_output=True)
        if probe.returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        binary = pathlib.Path(binary_path).resolve().read_bytes()
        (self.branch / "mtdd-linux-x86_64").write_bytes(binary)
        self.checksum(hashlib.sha256(binary).hexdigest())
        sandbox = self.root / "sandbox"
        for name in ("etc", "etc/sysctl.d", "varlib", "bin", "run/systemd/system", "commands"):
            (sandbox / name).mkdir(parents=True)
        (sandbox / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\nmtdd:x:0:0:mtdd:/var/lib/mtdd:/usr/sbin/nologin\n"
        )
        (sandbox / "etc/group").write_text("root:x:0:\nmtdd:x:0:\n")
        systemctl = sandbox / "commands/systemctl"
        systemctl.write_text("#!/bin/sh\nexit 0\n")
        systemctl.chmod(0o755)
        curl = sandbox / "commands/curl"
        curl.write_text("""#!/bin/sh
case "$*" in
    */v1/health) echo '{"ok":true,"data":{"status":"ok"}}';;
    *api.ipify.org*) printf '8.8.8.8';;
    *) exec /usr/bin/curl "$@";;
esac
""")
        curl.chmod(0o755)
        env = os.environ.copy()
        env["MTDD_TEST_SANDBOX"] = str(sandbox)
        env["MTDD_TEST_INSTALLER"] = str(INSTALLER)
        env["MTDD_TEST_URL"] = f"http://127.0.0.1:{self.server.server_port}"
        env["PATH"] = f"{sandbox / 'commands'}:/usr/bin:/bin"
        script = r'''
set -eu
mount --bind "$MTDD_TEST_SANDBOX/etc" /etc
mount --bind "$MTDD_TEST_SANDBOX/varlib" /var/lib
mount --bind "$MTDD_TEST_SANDBOX/bin" /usr/local/bin
mount --bind "$MTDD_TEST_SANDBOX/run" /run
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev \
  --base-url "$MTDD_TEST_URL" --domain example.org \
  --ad-tag 00112233445566778899aabbccddeeff --port 14443 --user alice \
  --public-host proxy.example.org --public-port 443
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev \
  --base-url "$MTDD_TEST_URL" --domain ignored.example --port 14444
python3 -c 'import json; p="/etc/mtdd/config.json"; d=json.load(open(p)); del d["public_host"]; d["me_connections_per_dc"]=20; ram=next(int(l.split()[1])*1024 for l in open("/proc/meminfo") if l.startswith("MemTotal:")); d["global_buffer_bytes"]=max(64<<20, min(ram//4, 1<<30)); open(p,"w").write(json.dumps(d))'
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev \
  --base-url "$MTDD_TEST_URL"
cp /etc/mtdd/config.json /etc/mtdd/config.after-legacy.json
python3 -c 'import json; p="/etc/mtdd/config.json"; d=json.load(open(p)); d["global_buffer_bytes"]=3<<30; open(p,"w").write(json.dumps(d))'
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev \
  --base-url "$MTDD_TEST_URL"
'''
        result = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script],
                                env=env, text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        users = json.loads((sandbox / "varlib/mtdd/users.json").read_text())
        self.assertEqual(config["proxy_port"], 14443)
        self.assertEqual(config["tls_domain"], "example.org")
        self.assertEqual(config["public_host"], "8.8.8.8")
        self.assertEqual(config["public_port"], 443)
        self.assertEqual(users["users"][0]["name"], "alice")
        self.assertEqual(len(users["users"][0]["secret"]), 32)
        link = ("https://t.me/proxy?server=proxy.example.org&port=443&secret=ee"
                + users["users"][0]["secret"] + "example.org".encode().hex())
        self.assertEqual(result.stdout.count(link), 2)
        self.assertIn(link.replace("proxy.example.org", "8.8.8.8"), result.stdout)
        self.assertIn("Telegram", result.stdout)
        self.assertIn("systemctl status mtdd", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)
        self.assertEqual((sandbox / "etc/mtdd/credentials.env").stat().st_mode & 0o777, 0o600)
        self.assertTrue((sandbox / "etc/systemd/system/mtdd.service").exists())
        # Capacity defaults: filled when absent, never overriding an operator.
        # The budget is sized by the binary: a value an older installer wrote
        # (a quarter of RAM capped at 1 GiB) is dropped, an explicit one kept.
        legacy = json.loads((sandbox / "etc/mtdd/config.after-legacy.json").read_text())
        self.assertNotIn("global_buffer_bytes", legacy)
        self.assertEqual(config["global_buffer_bytes"], 3 << 30)
        self.assertEqual(config["me_connections_per_dc"], 20,
                         "an operator's explicit value must survive the update")
        unit = (sandbox / "etc/systemd/system/mtdd.service").read_text()
        self.assertIn("LimitNOFILE=1048576", unit)
        self.assertIn("ExecReload=/bin/kill -HUP $MAINPID", unit)
        nettune_unit = (sandbox / "etc/systemd/system/mtdd-nettune.service").read_text()
        self.assertIn("ExecStart=/usr/local/bin/mtdd-nettune start", nettune_unit)
        self.assertIn("ExecStop=/usr/local/bin/mtdd-nettune stop", nettune_unit)
        self.assertTrue(os.access(sandbox / "bin/mtdd-nettune", os.X_OK))
        sysctl = (sandbox / "etc/sysctl.d/99-mtdd-load.conf").read_text()
        self.assertIn("net.core.somaxconn = ", sysctl)
        self.assertIn("net.ipv4.tcp_orphan_retries = ", sysctl)
        bad_candidate = b"#!/bin/sh\nexit 1\n"
        (self.branch / "mtdd-linux-x86_64").write_bytes(bad_candidate)
        self.checksum(hashlib.sha256(bad_candidate).hexdigest())
        failed = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script],
                                env=env, text=True, capture_output=True, timeout=30)
        self.assertNotEqual(failed.returncode, 0)
        self.assertEqual((sandbox / "bin/mtdd").read_bytes(), binary)

    def test_management_subcommands_in_isolated_mount_namespace(self):
        binary_path = os.environ.get("MTDD_INSTALLER_INTEGRATION_BINARY")
        if not binary_path or not shutil.which("unshare") or not shutil.which("script"):
            self.skipTest("integration binary, unshare and script are required")
        if subprocess.run(["unshare", "-Ur", "-m", "true"], capture_output=True).returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        binary = pathlib.Path(binary_path).resolve().read_bytes()
        (self.branch / "mtdd-linux-x86_64").write_bytes(binary)
        self.checksum(hashlib.sha256(binary).hexdigest())
        sandbox = self.root / "manage"
        for name in ("etc", "etc/sysctl.d", "varlib", "bin", "run/systemd/system", "commands"):
            (sandbox / name).mkdir(parents=True)
        (sandbox / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\nmtdd:x:0:0:mtdd:/var/lib/mtdd:/usr/sbin/nologin\n")
        (sandbox / "etc/group").write_text("root:x:0:\nmtdd:x:0:\n")
        for name, content in {
            "systemctl": "#!/bin/sh\nexit 0\n",
            "curl": "#!/bin/sh\ncase \"$*\" in *api.ipify.org*) printf '8.8.8.8';; *) exec /usr/bin/curl \"$@\";; esac\n",
        }.items():
            command = sandbox / "commands" / name
            command.write_text(content)
            command.chmod(0o755)
        env = os.environ.copy()
        env.update(MTDD_TEST_SANDBOX=str(sandbox), MTDD_TEST_INSTALLER=str(INSTALLER),
                   MTDD_TEST_URL=f"http://127.0.0.1:{self.server.server_port}",
                   PATH=f"{sandbox / 'commands'}:/usr/bin:/bin", TERM="dumb")
        script = r'''
set -eu
mount --bind "$MTDD_TEST_SANDBOX/etc" /etc
mount --bind "$MTDD_TEST_SANDBOX/varlib" /var/lib
mount --bind "$MTDD_TEST_SANDBOX/bin" /usr/local/bin
mount --bind "$MTDD_TEST_SANDBOX/run" /run
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev \
  --base-url "$MTDD_TEST_URL" --domain example.org \
  --ad-tag 00112233445566778899aabbccddeeff --port 14443 --user alice \
  --public-host proxy.example.org --public-port 443 >/dev/null
test -x /usr/local/bin/mtdd-ctl
bash "$MTDD_TEST_INSTALLER" check-config
if bash "$MTDD_TEST_INSTALLER" status >"$MTDD_TEST_SANDBOX/status.out" 2>&1; then
  echo "status must fail while the API is down" >&2
  exit 1
fi
grep -q "не отвечает" "$MTDD_TEST_SANDBOX/status.out"
if bash "$MTDD_TEST_INSTALLER" users list >"$MTDD_TEST_SANDBOX/users.out" 2>&1; then
  echo "users list must fail while the API is down" >&2
  exit 1
fi
printf '0\n' | script -q -e -c 'bash "$MTDD_TEST_INSTALLER" menu' /dev/null
'''
        result = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script],
                                env=env, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Конфигурация корректна", result.stdout)
        self.assertIn("управление прокси", result.stdout)
        self.assertIn("Готово", result.stdout)
        self.assertNotIn("\x1b[", result.stdout)

    def mode_sandbox(self, name, extra_commands=None):
        binary_path = os.environ.get("MTDD_INSTALLER_INTEGRATION_BINARY")
        if not binary_path or not shutil.which("unshare"):
            self.skipTest("set MTDD_INSTALLER_INTEGRATION_BINARY and install unshare")
        if subprocess.run(["unshare", "-Ur", "-m", "true"], capture_output=True).returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        binary = pathlib.Path(binary_path).resolve().read_bytes()
        (self.branch / "mtdd-linux-x86_64").write_bytes(binary)
        self.checksum(hashlib.sha256(binary).hexdigest())
        sandbox = self.root / name
        for sub in ("etc", "etc/sysctl.d", "varlib", "bin", "run/systemd/system", "commands"):
            (sandbox / sub).mkdir(parents=True)
        (sandbox / "etc/passwd").write_text(
            "root:x:0:0:root:/root:/bin/sh\nmtdd:x:0:0:mtdd:/var/lib/mtdd:/usr/sbin/nologin\n")
        (sandbox / "etc/group").write_text("root:x:0:\nmtdd:x:0:\n")
        commands = {
            "systemctl": "#!/bin/sh\nexit 0\n",
            "curl": """#!/bin/sh
case "$*" in
    *api.ipify.org*) printf '8.8.8.8';;
    */v1/health) echo '{"ok":true,"data":{"status":"ok"}}';;
    *) exec /usr/bin/curl "$@";;
esac
""",
        }
        commands.update(extra_commands or {})
        for command_name, content in commands.items():
            command = sandbox / "commands" / command_name
            command.write_text(content)
            command.chmod(0o755)
        env = os.environ.copy()
        env.update(MTDD_TEST_SANDBOX=str(sandbox), MTDD_TEST_INSTALLER=str(INSTALLER),
                   MTDD_TEST_URL=f"http://127.0.0.1:{self.server.server_port}",
                   PATH=f"{sandbox / 'commands'}:/usr/bin:/bin", TERM="dumb")
        return sandbox, env

    def run_in_sandbox(self, env, body):
        script = 'set -eu\nmount --bind "$MTDD_TEST_SANDBOX/etc" /etc\n' \
                 'mount --bind "$MTDD_TEST_SANDBOX/varlib" /var/lib\n' \
                 'mount --bind "$MTDD_TEST_SANDBOX/bin" /usr/local/bin\n' \
                 'mount --bind "$MTDD_TEST_SANDBOX/run" /run\n' + body
        return subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script],
                              env=env, text=True, capture_output=True, timeout=60)

    def test_install_with_ee_and_dd_and_an_own_secret(self):
        sandbox, env = self.mode_sandbox("modes")
        secret = "00112233445566778899AABBCCDDEEFF"
        result = self.run_in_sandbox(env, f'''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes dd,ee --domain example.org --ad-tag 00112233445566778899aabbccddeeff \\
  --port 14443 --user alice --secret {secret} --public-host proxy.example.org --public-port 443
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        users = json.loads((sandbox / "varlib/mtdd/users.json").read_text())
        self.assertEqual(config["modes"], ["ee", "dd"])
        self.assertNotIn("web", config)
        self.assertEqual(users["users"][0]["secret"], secret.lower())
        self.assertIn("alice: https://t.me/proxy?server=proxy.example.org&port=443&secret=ee" + secret.lower(),
                      result.stdout)
        self.assertIn("alice · dd: https://t.me/proxy?server=proxy.example.org&port=443&secret=dd" + secret.lower(),
                      result.stdout)

    def test_install_with_web_sets_up_caddy_and_the_certificate(self):
        sandbox, env = self.mode_sandbox("web", {
            "caddy": "#!/bin/sh\nexit 0\n",
            "modprobe": "#!/bin/sh\nexit 0\n",
        })
        cert_dir = sandbox / "varlib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/web.example.org"
        cert_dir.mkdir(parents=True)
        (cert_dir / "web.example.org.crt").write_text("CERT\n")
        (cert_dir / "web.example.org.key").write_text("KEY\n")
        (sandbox / "etc/caddy").mkdir()
        (sandbox / "etc/caddy/Caddyfile").write_text(":80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n")
        result = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes web --web-domain Web.Example.ORG --ad-tag 00112233445566778899aabbccddeeff \\
  --port 14443 --user alice --public-host 203.0.113.5 --public-port 443 --acme-email ops@example.org
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        users = json.loads((sandbox / "varlib/mtdd/users.json").read_text())
        self.assertEqual(config["modes"], ["web"])
        self.assertNotIn("tls_domain", config, "no FakeTLS domain without ee")
        self.assertEqual(config["web"]["hosts"], ["web.example.org"])
        self.assertEqual(config["web"]["tls_cert_path"], "/etc/mtdd/web-tls/cert.pem")
        self.assertEqual(config["web"]["pad_bucket_max_bytes"], 4096)
        self.assertEqual((sandbox / "etc/mtdd/web-tls/cert.pem").read_text(), "CERT\n")
        self.assertEqual((sandbox / "etc/mtdd/web-tls/key.pem").stat().st_mode & 0o777, 0o640)
        caddyfile = (sandbox / "etc/caddy/Caddyfile").read_text()
        self.assertIn("import /etc/caddy/mtdd.caddy", caddyfile)
        self.assertNotIn("/usr/share/caddy", caddyfile, "the package default page is replaced")
        snippet = (sandbox / "etc/caddy/mtdd.caddy").read_text()
        self.assertIn("http://web.example.org {", snippet)
        self.assertIn("https://web.example.org:18443 {", snippet)
        self.assertIn("email ops@example.org", snippet)
        self.assertIn("http://:18081 {", snippet, "any Host: the gateway passes the visitor's")
        self.assertIn("bind 127.0.0.1", snippet)
        self.assertTrue((sandbox / "varlib/mtdd-site/index.html").exists())
        self.assertEqual((sandbox / "etc/modules-load.d/mtdd-tls.conf").read_text(), "tls\n")
        path_unit = (sandbox / "etc/systemd/system/mtdd-webcert-sync.path").read_text()
        self.assertIn("web.example.org.crt", path_unit)
        self.assertTrue((sandbox / "etc/systemd/system/mtdd-webcert-sync.timer").exists())
        self.assertIn("alice · WEB: https://t.me/webproxy?server=web.example.org&secret=dd"
                      + users["users"][0]["secret"], result.stdout)
        self.assertNotIn("alice: https://t.me/proxy?", result.stdout, "no ee link without ee")

        # Back to FakeTLS with a later --modes run: the web section stays, off.
        again = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes ee,web --domain ya.ru
''')
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        self.assertEqual(config["modes"], ["ee", "web"])
        self.assertEqual(config["tls_domain"], "ya.ru")
        self.assertEqual(config["web"]["hosts"], ["web.example.org"], "the WEB domain comes from the config")

    def test_selfsteal_serves_the_faketls_domain_with_mtdd_and_caddy_off_the_path(self):
        sandbox, env = self.mode_sandbox("selfsteal", {
            "caddy": "#!/bin/sh\nexit 0\n",
            "modprobe": "#!/bin/sh\nexit 0\n",
        })
        certs = sandbox / "varlib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory"
        for host in ("own.example.org", "web.example.org"):
            (certs / host).mkdir(parents=True)
            (certs / host / f"{host}.crt").write_text(f"CERT {host}\n")
            (certs / host / f"{host}.key").write_text(f"KEY {host}\n")
        result = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes ee --domain Own.Example.ORG --selfsteal --ad-tag 00112233445566778899aabbccddeeff \\
  --port 14443 --user alice --public-host 203.0.113.5 --public-port 443
''')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        users = json.loads((sandbox / "varlib/mtdd/users.json").read_text())
        self.assertEqual(config["tls_domain"], "own.example.org")
        self.assertEqual(config["own_tls"], {"cert_path": "/etc/mtdd/own-tls/cert.pem",
                                             "key_path": "/etc/mtdd/own-tls/key.pem",
                                             "site": "127.0.0.1:18081"})
        self.assertNotIn("web", config, "selfsteal needs no WEB section")
        self.assertEqual((sandbox / "etc/mtdd/own-tls/cert.pem").read_text(), "CERT own.example.org\n")
        self.assertEqual((sandbox / "etc/mtdd/own-tls/key.pem").stat().st_mode & 0o777, 0o640)
        snippet = (sandbox / "etc/caddy/mtdd.caddy").read_text()
        self.assertIn("http://own.example.org {", snippet)
        self.assertIn("https://own.example.org:18443 {", snippet)
        self.assertIn("http://:18081 {", snippet)
        self.assertIn("header -Server", snippet)
        self.assertNotIn(":443 {", snippet.replace(":18443 {", ""), "Caddy never takes the proxy port")
        self.assertIn("own.example.org.crt",
                      (sandbox / "etc/systemd/system/mtdd-owncert-sync.path").read_text())
        self.assertFalse((sandbox / "etc/systemd/system/mtdd-webcert-sync.path").exists())
        self.assertIn("alice: https://t.me/proxy?server=203.0.113.5&port=443&secret=ee"
                      + users["users"][0]["secret"], result.stdout)

        # WEB added later: both hosts in Caddy, own_tls kept.
        again = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes ee,web --web-domain web.example.org
''')
        self.assertEqual(again.returncode, 0, again.stdout + again.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        self.assertIn("own_tls", config)
        self.assertEqual(config["web"]["hosts"], ["web.example.org"])
        snippet = (sandbox / "etc/caddy/mtdd.caddy").read_text()
        self.assertIn("https://own.example.org:18443 {", snippet)
        self.assertIn("https://web.example.org:18443 {", snippet)
        self.assertEqual(snippet.count("http://:18081 {"), 1)

        # A foreign FakeTLS domain without --selfsteal: own_tls and its copy go.
        back = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes ee,web --domain ya.ru
''')
        self.assertEqual(back.returncode, 0, back.stdout + back.stderr)
        config = json.loads((sandbox / "etc/mtdd/config.json").read_text())
        self.assertEqual(config["tls_domain"], "ya.ru")
        self.assertNotIn("own_tls", config)
        self.assertFalse((sandbox / "etc/systemd/system/mtdd-owncert-sync.path").exists())
        self.assertFalse((sandbox / "etc/mtdd/own-tls").exists())
        self.assertNotIn("own.example.org", (sandbox / "etc/caddy/mtdd.caddy").read_text())

    def test_selfsteal_needs_ee(self):
        sandbox, env = self.mode_sandbox("selfstealbad")
        result = self.run_in_sandbox(env, '''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --modes dd --selfsteal --ad-tag 00112233445566778899aabbccddeeff --port 14443 --public-host 203.0.113.5
''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("нужен режим ee", result.stdout + result.stderr)
        self.assertFalse((sandbox / "etc/mtdd/config.json").exists())

    def test_web_requires_its_domain_and_port_443(self):
        sandbox, env = self.mode_sandbox("webbad")
        for args, text in (
            ("--modes web", "--web-domain"),
            ("--modes web --web-domain web.example.org --public-port 8443", "порту 443"),
            ("--modes ee,quic --domain example.org", "Режимы"),
        ):
            result = self.run_in_sandbox(env, f'''
bash "$MTDD_TEST_INSTALLER" --repo example/mtdd --branch dev --base-url "$MTDD_TEST_URL" \\
  --ad-tag 00112233445566778899aabbccddeeff --port 14443 --public-host 203.0.113.5 {args}
''')
            self.assertNotEqual(result.returncode, 0, args)
            self.assertIn(text, result.stdout + result.stderr, args)
            self.assertFalse((sandbox / "etc/mtdd/config.json").exists(), args)

    def test_metrics_dashboard_renders_without_api(self):
        """The metrics renderer works from a status JSON snapshot alone."""
        functions = self.root / "functions.sh"
        status = self.root / "status.json"
        history = self.root / "history.tsv"

        truncated = subprocess.run(
            ["bash", "-c", "sed '/^# Диспетчер/,$d' \"$1\"", "_", str(INSTALLER)],
            text=True, capture_output=True, check=True,
        )
        functions.write_text(truncated.stdout.replace(
            'readonly MTDD_METRICS_HISTORY="$MTDD_STATE/metrics-history.tsv"',
            'readonly MTDD_METRICS_HISTORY="{}"'.format(history),
        ))

        dc = {
            "dc": "2", "connected": True, "connections": 2, "ready_connections": 2,
            "pool_target": 2, "bound_clients": 1, "ping_rtt_us": 42000,
            "ready_queue_depth": 1, "ready_queue_clients": 1, "frames_queued_bytes": 0,
            "out_queued_bytes": 0, "rx_bytes_total": 1024, "tx_bytes_total": 2048,
            "creation_failures_total": 0, "proxy_ans_received_total": 0,
        }
        status.write_text(json.dumps({"data": {
            "ready": True, "revision": 3, "uptime_seconds": 900,
            "users_total": 2, "users_enabled": 2,
            "connections_active": 4, "connections_accepted_total": 12,
            "connections_rejected_total": 1, "unique_ips_active": 3,
            "handshakes_total": 12, "replay_cache_entries": 0,
            "buffer_bytes": {"queued": 0, "pending_write": 2048, "relay": 4096},
            "backpressure_events_total": {"c2s": 1, "s2c": 0},
            "unique_ip_history": {
                "hour": {"estimate": 5, "started_at": 0},
                "day": {"estimate": 7}, "week": {"estimate": 9},
                "relative_standard_error": 0.0325,
            },
            "build": {"version": "0.1.0"},
            "me": {"connected_dcs": 1, "pending_buffer_bytes": 0,
                   "requests_total": 5, "reconnects_total": 2, "dcs": [dc]},
        }}))
        with history.open("w", encoding="utf-8") as handle:
            for offset in range(3):
                handle.write("{}\t4\t3\t4096\t42.0\t1\t1\t12\n".format(1000000 + offset * 60))

        result = subprocess.run(
            ["bash", "-c", 'f=$1; s=$2; set --; source "$f"; metrics_render "$s" ""',
             "_", str(functions), str(status)],
            text=True, capture_output=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        for marker in ("Метрики", "Соединения", "Буферы и очереди", "ME / DC",
                       "RTT", "Уникальные IP", "Динамика"):
            self.assertIn(marker, result.stdout)
        self.assertNotIn("\x1b[", result.stdout)


class UpdateRollbackTest(unittest.TestCase):
    """Run the update path with private paths and a simulated service."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        script = INSTALLER.read_text().replace("((EUID == 0))", "true")
        for path in ("/usr/local/bin", "/etc", "/var/lib", "/run/systemd/system"):
            (self.root / path[1:]).mkdir(parents=True)
            script = script.replace(path, str(self.root) + path)
        (self.root / "install.sh").write_text(script)
        self.files = {
            "usr/local/bin/mtdd": "old",
            "usr/local/bin/mtdd-ctl": "old launcher",
            "etc/mtdd/config.json": '{"public_host":"old.example.org"}',
            "etc/mtdd/credentials.env": "MTDD_API_TOKEN=" + "a" * 64 + "\n",
            "etc/systemd/system/mtdd.service": "old unit",
            "var/lib/mtdd/users.json": "existing users",
        }
        for name, contents in self.files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
            path.chmod(0o755 if name.startswith("usr/") else 0o600)

    def update(self, failure):
        return subprocess.run(["bash", "-c", r'''
MTDD_INSTALLER_SOURCE_ONLY=1 source ./install.sh
public_host=new.example.org
if [[ $FAIL == certificates ]]; then
    modes=ee
    mode_inputs_from_config() { selfsteal_state=0; }
    mode_sites_setup() {
        echo replaced > "$MTDD_WEB_TLS/cert.pem"
        echo replaced > "$MTDD_OWN_TLS/cert.pem"
    }
    write_mode_config() { cp "$1" "$2"; }
fi
download_and_stage() {
    work=$(mktemp -d ./work.XXXXXXXX)
    staged=$work/staged
    printf '#!/bin/sh\nexit 0\n' > "$staged"
    chmod +x "$staged"
}
install_launcher_copy() { echo new > "$MTDD_CTL"; }
getent() { return 0; }
chown() { :; }
install() { if [[ $1 != -d ]]; then command install "$@"; fi; }
tune_kernel() { :; }
tune_network() { :; }
print_links_from_files() { :; }
sleep() { :; }
systemctl() {
    if [[ $1 == restart ]]; then
        if [[ $(cat "$MTDD_BIN") == old ]]; then
            echo old >> restarts
            [[ $FAIL != both ]]
        else
            echo new >> restarts
            echo 'live usage' > "$MTDD_STATE/usage.json"
            [[ $FAIL != restart && $FAIL != both && $FAIL != certificates ]]
        fi
    fi
}
curl() {
    [[ ${!#} == */v1/health ]] || return 1
    if [[ $FAIL == transient && $(cat "$MTDD_BIN") != old ]]; then
        [[ ! -e first-probe ]] || return 1
        touch first-probe
    fi
    if [[ $FAIL == health && $(cat "$MTDD_BIN") != old ]]; then
        echo '{"ok":false}'
    else
        echo '{"ok":true,"data":{"status":"ok"}}'
    fi
}
run_install
'''], cwd=self.root, env=dict(os.environ, FAIL=failure), text=True,
                              capture_output=True, timeout=15)

    def check_rollback(self, failure):
        result = self.update(failure)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual((self.root / "restarts").read_text(), "new\nold\n", result.stderr)
        for name, contents in self.files.items():
            self.assertEqual((self.root / name).read_text(), contents)
        self.assertEqual((self.root / "etc/mtdd/credentials.env").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.root / "var/lib/mtdd/usage.json").read_text(), "live usage\n")
        return result

    def test_restart_failure_restores_previous_installation(self):
        self.check_rollback("restart")

    def test_unhealthy_update_restores_previous_installation(self):
        self.check_rollback("health")

    def test_one_success_before_startup_failure_is_not_healthy(self):
        self.check_rollback("transient")

    def test_mode_rollback_preserves_both_certificate_copies(self):
        for name in ("own-tls", "web-tls"):
            path = f"etc/mtdd/{name}/cert.pem"
            self.files[path] = name
            (self.root / path).parent.mkdir()
            (self.root / path).write_text(name)
        self.check_rollback("certificates")

    def test_custom_admin_token_with_punctuation_passes_health_check(self):
        (self.root / "etc/mtdd/config.json").write_text('{"api_token_env":"CUSTOM_ADMIN"}')
        (self.root / "etc/mtdd/credentials.env").write_text("CUSTOM_ADMIN=" + "a.b-" * 12)
        result = self.update("")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failed_recovery_is_reported(self):
        result = self.check_rollback("both")
        self.assertIn("journalctl", result.stderr)

    def test_healthy_update_keeps_new_installation(self):
        result = self.update("")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((self.root / "restarts").read_text(), "new\n")
        self.assertFalse(list(self.root.glob("work.*")))
        config = json.loads((self.root / "etc/mtdd/config.json").read_text())
        self.assertEqual(config["public_host"], "new.example.org")


class LauncherTest(unittest.TestCase):
    """Launcher (mtdd-ctl) and credentials logic, tested without root or systemd."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.ctl = self.bin / "mtdd-ctl"
        # Copy of the installer whose launcher path points into the temp dir.
        self.script = self.root / "install-copy.sh"
        self.script.write_text(INSTALLER.read_text().replace(
            "/usr/local/bin/mtdd-ctl", str(self.ctl)))
        www = self.root / "www"
        www.mkdir()
        self.www = www
        handler = lambda *a, **k: QuietHandler(*a, directory=str(www), **k)  # noqa: E731
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/install.sh"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def sh(self, body, script=None, pipe=False, **env):
        full = os.environ.copy()
        full.update(MTDD_INSTALLER_SOURCE_ONLY="1", **env)
        path = script or self.script
        src = f'<(cat "{path}")' if pipe else f'"{path}"'
        prog = (f'set -Eeuo pipefail; source {src}; '
                "ensure_sudo_visibility() { :; }; " + body)
        return subprocess.run(["bash", "-c", prog], text=True, capture_output=True,
                              env=full, timeout=60)

    def test_launcher_url_follows_channel_and_repo(self):
        for channel in ("main", "dev"):
            r = self.sh(f'repo=a/b channel={channel}; launcher_source_url')
            self.assertEqual(r.stdout, f"https://raw.githubusercontent.com/a/b/{channel}/install.sh")
        r = self.sh('repo=a/b channel=dev; launcher_manual_command')
        self.assertIn("sudo curl -fsSLo", r.stdout)
        self.assertIn("a/b/dev/install.sh", r.stdout)
        self.assertIn("chmod 755", r.stdout)

    def test_fetch_validates_shebang_and_marker(self):
        dest = self.root / "fetched"
        (self.www / "install.sh").write_text("#!/usr/bin/env bash\n# install_launcher_copy\n")
        r = self.sh(f'fetch_launcher_source "{dest}"', MTDD_LAUNCHER_URL=self.url)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(dest.exists())
        (self.www / "install.sh").write_text("#!/usr/bin/env bash\necho unrelated\n")
        r = self.sh(f'fetch_launcher_source "{dest}"', MTDD_LAUNCHER_URL=self.url)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(dest.exists())
        (self.www / "install.sh").write_text("<html>install_launcher_copy</html>\n")
        r = self.sh(f'fetch_launcher_source "{dest}"', MTDD_LAUNCHER_URL=self.url)
        self.assertNotEqual(r.returncode, 0)

    def test_installs_regular_file_atomically(self):
        self.ctl.write_text("old")
        old_inode = self.ctl.stat().st_ino
        r = self.sh(f'work="{self.root}"; launcher_installed=0; install_launcher_copy; '
                    'echo "flag=$launcher_installed"')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("flag=1", r.stdout)
        self.assertEqual(self.ctl.read_text(), self.script.read_text())
        self.assertEqual(self.ctl.stat().st_mode & 0o777, 0o755)
        self.assertNotEqual(self.ctl.stat().st_ino, old_inode)
        self.assertEqual([p.name for p in self.bin.iterdir()], ["mtdd-ctl"])

    def test_update_from_launcher_refreshes_it(self):
        shutil.copy(self.script, self.ctl)
        self.ctl.chmod(0o755)
        fresh = "#!/usr/bin/env bash\n# install_launcher_copy fresh\n"
        (self.www / "install.sh").write_text(fresh)
        r = self.sh(f'work="{self.root}"; launcher_installed=0; install_launcher_copy; '
                    'echo "flag=$launcher_installed"', script=self.ctl,
                    MTDD_LAUNCHER_URL=self.url)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ctl.read_text(), fresh)
        self.assertEqual(self.ctl.stat().st_mode & 0o777, 0o755)
        self.assertIn("flag=1", r.stdout)

    def test_failed_refresh_keeps_existing_launcher_and_warns(self):
        shutil.copy(self.script, self.ctl)
        self.ctl.chmod(0o755)
        before = self.ctl.read_text()
        (self.www / "install.sh").write_text("garbage\n")
        r = self.sh(f'work="{self.root}"; launcher_installed=0; install_launcher_copy; '
                    'echo "flag=$launcher_installed"', script=self.ctl,
                    MTDD_LAUNCHER_URL=self.url)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.ctl.read_text(), before)
        self.assertIn("flag=1", r.stdout)
        self.assertIn("sudo curl -fsSLo", r.stdout)

    def test_pipe_mode_failure_prints_manual_command(self):
        (self.www / "install.sh").write_text("garbage\n")
        r = self.sh(f'work="{self.root}"; launcher_installed=0; repo=x/y channel=dev; '
                    'install_launcher_copy; echo "flag=$launcher_installed"',
                    pipe=True, MTDD_LAUNCHER_URL=self.url)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("НЕ УСТАНОВЛЕН", r.stdout)
        self.assertIn("x/y/dev/install.sh", r.stdout)
        self.assertIn("flag=0", r.stdout)
        self.assertFalse(self.ctl.exists())

    def test_path_has_dir(self):
        ok = self.sh('path_has_dir /sbin:/usr/local/bin:/bin /usr/local/bin')
        self.assertEqual(ok.returncode, 0)
        no = self.sh('path_has_dir /sbin:/bin:/usr/sbin /usr/local/bin')
        self.assertEqual(no.returncode, 1)
        no = self.sh('path_has_dir /usr/local/binx /usr/local/bin')
        self.assertEqual(no.returncode, 1)

    def test_launcher_installed_before_service_start(self):
        text = INSTALLER.read_text()
        body = text[text.index("\nrun_install() {"):]
        self.assertLess(body.index("install_launcher_copy"),
                        body.index('systemctl enable --now "$MTDD_SERVICE"'))
        self.assertLess(body.index("install_launcher_copy"), body.index("install -m 0644 /dev/stdin"))
        self.assertEqual(body.count("install_launcher_copy"), 1)

    def test_uninstall_removes_symlink_helper(self):
        text = INSTALLER.read_text()
        uninstall = text[text.index("cmd_uninstall() {"):]
        self.assertLess(uninstall.index("remove_ctl_links"), uninstall.index('rm -f -- "$MTDD_BIN"'))

    def test_fresh_install_generates_three_tokens(self):
        text = INSTALLER.read_text()
        for name in ("MTDD_API_TOKEN", "MTDD_API_READ_TOKEN", "MTDD_METRICS_TOKEN"):
            self.assertIn(f"'{name}'", text)
        self.assertIn("secrets.token_hex(32)", text)

    def test_config_references_scoped_tokens_with_old_binary_fallback(self):
        text = INSTALLER.read_text()
        body = text[text.index("\nrun_install() {"):]
        self.assertIn("for scoped in 1 0; do", body)
        self.assertIn("'api_read_token_env': 'MTDD_API_READ_TOKEN'", body)
        self.assertIn("'metrics_token_env': 'MTDD_METRICS_TOKEN'", body)
        self.assertIn("'usage_state_path': '/var/lib/mtdd/usage.json'", body)
        self.assertLess(body.index("for scoped in 1 0; do"), body.index('mv -f -- "$config_candidate" "$MTDD_CONF"'))

    def update_snippet(self):
        text = INSTALLER.read_text()
        start = text.index("python3 - \"$MTDD_CREDS\" <<'PY'\n") + len("python3 - \"$MTDD_CREDS\" <<'PY'\n")
        return text[start:text.index("\nPY\n", start)]

    def test_update_appends_only_missing_tokens_and_keeps_mode(self):
        creds = self.root / "credentials.env"
        creds.write_text("MTDD_API_TOKEN=" + "a" * 64)  # no trailing newline
        creds.chmod(0o600)
        ino = creds.stat().st_ino
        for _ in range(2):
            subprocess.run(["python3", "-c", self.update_snippet(), str(creds)], check=True)
        lines = creds.read_text().splitlines()
        self.assertEqual(lines[0], "MTDD_API_TOKEN=" + "a" * 64)
        values = dict(line.split("=", 1) for line in lines)
        self.assertEqual(set(values), {"MTDD_API_TOKEN", "MTDD_API_READ_TOKEN", "MTDD_METRICS_TOKEN"})
        self.assertEqual(len(lines), 3)
        for name in ("MTDD_API_READ_TOKEN", "MTDD_METRICS_TOKEN"):
            self.assertRegex(values[name], r"^[A-Za-z0-9]{32,512}$")
        self.assertEqual(creds.stat().st_mode & 0o777, 0o600)
        self.assertEqual(creds.stat().st_ino, ino)

    def test_update_preserves_existing_new_tokens(self):
        creds = self.root / "credentials.env"
        creds.write_text("MTDD_API_TOKEN=x\nMTDD_API_READ_TOKEN=r\nMTDD_METRICS_TOKEN=m\n")
        subprocess.run(["python3", "-c", self.update_snippet(), str(creds)], check=True)
        self.assertEqual(creds.read_text(), "MTDD_API_TOKEN=x\nMTDD_API_READ_TOKEN=r\nMTDD_METRICS_TOKEN=m\n")



def display_width(line):
    """Ширина строки в колонках терминала без ANSI-последовательностей."""
    plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
    return sum(0 if unicodedata.combining(ch)
               else 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
               for ch in plain)


class MetricsDashboardTest(unittest.TestCase):
    """Дашборд метрик и metrics_fetch: без root, systemd и сети."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        # Копия установщика, где пути конфигурации указывают во временный каталог.
        self.conf = self.root / "config.json"
        self.creds = self.root / "credentials.env"
        self.script = self.root / "install-copy.sh"
        self.script.write_text(INSTALLER.read_text()
                               .replace("/etc/mtdd/config.json", str(self.conf))
                               .replace("/etc/mtdd/credentials.env", str(self.creds)))
        self.dashboard = self.root / "dashboard.py"
        result = self.sh("metrics_python")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.dashboard.write_text(result.stdout)
        self.status = self.root / "status.json"
        self.history = self.root / "history.tsv"
        self.prom = self.root / "metrics.txt"
        self.write_fixture()

    def tearDown(self):
        self.tmp.cleanup()

    def sh(self, body, **env):
        full = os.environ.copy()
        full.update(MTDD_INSTALLER_SOURCE_ONLY="1", **env)
        return subprocess.run(
            ["bash", "-c", f'set -Eeuo pipefail; source "{self.script}"; ' + body],
            text=True, capture_output=True, env=full, timeout=60)

    def dc(self, number, up=True):
        return {"dc": str(number), "connected": up, "connections": 4,
                "ready_connections": 4 if up else 0, "pool_target": 4, "bound_clients": 31,
                "ping_rtt_us": 95000 if up else 0, "ready_queue_depth": 2,
                "ready_queue_clients": 1, "frames_queued_bytes": 2048, "out_queued_bytes": 512,
                "rx_bytes_total": 7_300_000_000, "tx_bytes_total": 2_100_000_000,
                "creation_failures_total": 1}

    def data(self, active_fields=True):
        history = {"hour": {"estimate": 410, "started_at": 1_700_000_000},
                   "day": {"estimate": 2210}, "week": {"estimate": 8120},
                   "relative_standard_error": 0.0325}
        data = {"ready": True, "revision": 17, "uptime_seconds": 273000,
                "users_total": 12, "users_enabled": 11, "connections_active": 142,
                "connections_accepted_total": 123456, "connections_rejected_total": 321,
                "unique_ips_active": 131, "handshakes_total": 124000,
                "replay_cache_entries": 5400,
                "buffer_bytes": {"queued": 4096, "pending_write": 20480, "relay": 1500000},
                "backpressure_events_total": {"c2s": 31, "s2c": 4},
                "unique_ip_history": history, "build": {"version": "0.9.0"},
                "me": {"connected_dcs": 2, "pending_buffer_bytes": 1024,
                       "requests_total": 55000, "reconnects_total": 3,
                       "dcs": [self.dc(1), self.dc(2), self.dc(4, up=False)]}}
        if active_fields:
            data["unique_ips_active"] = 118
            data["unique_ips_seen"] = 131
            history.update(hour_active={"estimate": 352}, day_active={"estimate": 1730},
                           week_active={"estimate": 6400}, min_bytes=4096)
        return data

    def write_fixture(self, points=60, active_fields=True):
        self.status.write_text(json.dumps({"data": self.data(active_fields)}))
        self.prom.write_text('mtdd_handshakes_total{result="success"} 123000\n'
                             'mtdd_connections_rejected_total{reason="limit"} 300\n'
                             "mtdd_handshakes_pending 3\n")
        now = time.time()
        with self.history.open("w", encoding="utf-8") as handle:
            for i in range(points):
                handle.write("{:.0f}\t{}\t{}\t{}\t{:.1f}\t3\t{}\t{}\n".format(
                    now - (points - i) * 25, 100 + i, 80 + i, i * 90_000_000,
                    40 + i % 30, 300 + i // 5, 120000 + i * 20))

    def render(self, columns, color=False):
        env = os.environ.copy()
        for name in ("NO_COLOR", "MTDD_LIVE"):
            env.pop(name, None)
        env.update(COLUMNS=str(columns), MTDD_JSON=str(self.status),
                   MTDD_METRICS_TXT=str(self.prom), MTDD_HISTORY_FILE=str(self.history),
                   MTDD_METRICS_INTERVAL="100000", MTDD_COLOR="1" if color else "0")
        if color:
            env.update(MTDD_C_RESET="\033[0m", MTDD_C_BOLD="\033[1m", MTDD_C_DIM="\033[2m",
                       MTDD_C_GRAY="\033[38;5;245m", MTDD_C_ACCENT="\033[38;5;45m",
                       MTDD_C_VIOLET="\033[38;5;141m", MTDD_C_GREEN="\033[38;5;114m",
                       MTDD_C_YELLOW="\033[38;5;221m", MTDD_C_RED="\033[38;5;203m")
        result = subprocess.run(["python3", str(self.dashboard)], text=True,
                                capture_output=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_render_never_exceeds_terminal_width(self):
        for columns in (60, 80, 120, 200):
            for color in (False, True):
                out = self.render(columns, color)
                widest = max(display_width(line) for line in out.splitlines())
                self.assertLess(widest, columns, f"{columns} cols, color={color}")

    def test_cards_adapt_to_width(self):
        wide = self.render(120)
        narrow = self.render(60)
        # Широкий терминал: все четыре карточки в одном ряду.
        row = next(line for line in wide.splitlines() if "Соединения" in line and "╭" in line)
        for title in ("Уникальные IP", "Трафик в секунду", "ME RTT"):
            self.assertIn(title, row)
        row = next(line for line in narrow.splitlines() if "Соединения" in line and "╭" in line)
        self.assertNotIn("ME RTT", row)

    def test_graphs_are_three_rows_and_separated(self):
        lines = self.render(80).splitlines()
        titles = [i for i, line in enumerate(lines) if "Активные соединения" in line and "сейчас" in line]
        self.assertEqual(len(titles), 1)
        top = titles[0]
        self.assertIn("┤", lines[top + 1])
        self.assertIn("│", lines[top + 2])
        self.assertIn("┤", lines[top + 3])
        self.assertEqual(lines[top + 4], "")
        self.assertTrue(any(ch in lines[top + 1] + lines[top + 2] + lines[top + 3]
                            for ch in "▁▂▃▄▅▆▇█"))

    def test_no_color_uses_symbols_and_no_escape_codes(self):
        out = self.render(80, color=False)
        self.assertNotIn("\x1b", out)
        for symbol in ("✓", "!", "✗"):
            self.assertIn(symbol, out)

    def test_color_mode_keeps_symbols(self):
        out = self.render(80, color=True)
        self.assertIn("\x1b[", out)
        for symbol in ("✓", "!", "✗"):
            self.assertIn(symbol, out)

    def test_active_and_seen_ips_are_shown_with_hint(self):
        out = self.render(80)
        self.assertIn("118 / 131", out)
        self.assertIn("≈352 / ≈410", out)
        self.assertIn("акт. — IP, передавшие", out)
        self.assertIn("4.0 KiB", out)

    def test_old_status_without_active_fields_renders(self):
        self.write_fixture(active_fields=False)
        out = self.render(80)
        self.assertIn("131 сейчас", out)
        self.assertIn("≈410", out)
        self.assertNotIn("акт. — IP", out)

    def test_short_history_shows_collecting_message(self):
        for points in (0, 1):
            self.write_fixture(points=points)
            out = self.render(80)
            self.assertIn("собираю историю…", out)
            self.assertNotIn("┤", out)

    def test_old_history_rows_still_parse(self):
        with self.history.open("a", encoding="utf-8") as handle:
            handle.write("broken line\n1\t2\t3\n")
        out = self.render(80)
        self.assertIn("Динамика · 60 точек", out)

    def serve(self, status=200):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                seen.append((handler.path, handler.headers.get("Authorization")))
                body = (b"mtdd_uptime_seconds 5\n" if status == 200 else b"nope\n")
                handler.send_response(status)
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)

            def log_message(handler, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        return server.server_port, seen

    def free_port(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            return sock.getsockname()[1]

    def configure(self, **config):
        self.conf.write_text(json.dumps(config))
        self.creds.write_text("MTDD_API_TOKEN=" + "a" * 40 + "\nMTDD_METRICS_TOKEN=" + "m" * 40 + "\n")

    def test_metrics_fetch_falls_back_to_api_port_without_metrics_port(self):
        api_port, api_seen = self.serve()
        self.configure(control_host="127.0.0.1", control_port=api_port)
        result = self.sh("metrics_fetch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mtdd_uptime_seconds", result.stdout)
        self.assertEqual(api_seen, [("/metrics", "Bearer " + "a" * 40)])

    def test_metrics_fetch_falls_back_when_metrics_listener_is_down(self):
        api_port, api_seen = self.serve()
        self.configure(control_host="127.0.0.1", control_port=api_port,
                       metrics_host="127.0.0.1", metrics_port=self.free_port())
        result = self.sh("metrics_fetch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mtdd_uptime_seconds", result.stdout)
        self.assertEqual(len(api_seen), 1)

    def test_metrics_fetch_falls_back_when_metrics_listener_rejects(self):
        api_port, api_seen = self.serve()
        metrics_port, metrics_seen = self.serve(status=401)
        self.configure(control_port=api_port, metrics_port=metrics_port)
        result = self.sh("metrics_fetch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(metrics_seen), 1)
        self.assertEqual(len(api_seen), 1)

    def test_metrics_fetch_prefers_metrics_port_with_its_token(self):
        api_port, api_seen = self.serve()
        metrics_port, metrics_seen = self.serve()
        self.configure(control_port=api_port, metrics_port=metrics_port,
                       metrics_token_env="MTDD_METRICS_TOKEN")
        result = self.sh("metrics_fetch")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(metrics_seen, [("/metrics", "Bearer " + "m" * 40)])
        self.assertEqual(api_seen, [])
        self.assertNotIn("m" * 40, result.stdout + result.stderr)

    def test_metrics_fetch_without_token_env_sends_no_authorization(self):
        api_port, api_seen = self.serve()
        metrics_port, metrics_seen = self.serve()
        self.configure(control_port=api_port, metrics_port=metrics_port)
        self.assertEqual(self.sh("metrics_fetch").returncode, 0)
        self.assertEqual(metrics_seen, [("/metrics", None)])
        self.assertEqual(api_seen, [])

    def test_metrics_port_zero_means_legacy_endpoint(self):
        api_port, api_seen = self.serve()
        self.configure(control_port=api_port, metrics_port=0)
        self.assertEqual(self.sh("metrics_fetch").returncode, 0)
        self.assertEqual(len(api_seen), 1)


class PolicyShellCase(unittest.TestCase):
    """Общая основа: копия установщика с путями во временном каталоге, без root."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.conf = self.root / "config.json"
        self.creds = self.root / "credentials.env"
        self.script = self.root / "install-copy.sh"
        self.script.write_text(INSTALLER.read_text()
                               .replace("/etc/mtdd/config.json", str(self.conf))
                               .replace("/etc/mtdd/credentials.env", str(self.creds)))

    def sh(self, body, *args):
        # Аргументы идут через окружение ($T1, $T2…): позиционные разбирал бы сам установщик.
        env = os.environ.copy()
        env["MTDD_INSTALLER_SOURCE_ONLY"] = "1"
        env.update({f"T{i}": value for i, value in enumerate(args, 1)})
        return subprocess.run(
            ["bash", "-c", f'set -Eeuo pipefail; source "{self.script}"; ' + body],
            text=True, capture_output=True, env=env, timeout=60)


class UserPolicyTest(PolicyShellCase):
    """Помощники политик пользователей в лаунчере: разбор ввода и JSON."""

    def body(self, field, value):
        return self.sh('policy_body "$T1" "$T2"', field, value)

    def assertBody(self, field, value, expected):
        result = self.body(field, value)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {field: expected})

    def assertRejected(self, field, value, text=None):
        result = self.body(field, value)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        if text:
            self.assertIn(text, result.stderr)

    def test_quota_accepts_binary_human_sizes(self):
        for raw, expected in (("10G", 10 * 1024 ** 3), ("500M", 500 * 1024 ** 2),
                              ("1T", 1024 ** 4), ("2k", 2048), ("1.5G", 1610612736),
                              ("10GiB", 10 * 1024 ** 3), ("12345", 12345), ("1", 1)):
            with self.subTest(raw=raw):
                self.assertBody("data_quota_bytes", raw, expected)

    def test_quota_clear_and_rejects_garbage(self):
        for raw in ("", "none", "NONE", "null", "-"):
            self.assertBody("data_quota_bytes", raw, None)
        for raw in ("0", "abc", "-5", "10X", "1e3", "0.0001K", "99999999999999999999T"):
            with self.subTest(raw=raw):
                self.assertRejected("data_quota_bytes", raw)

    def test_rate_limits_reject_below_one_kib(self):
        self.assertBody("rate_limit_up_bytes_per_sec", "2M", 2 * 1024 ** 2)
        self.assertBody("rate_limit_down_bytes_per_sec", "1K", 1024)
        self.assertBody("rate_limit_down_bytes_per_sec", "1024", 1024)
        self.assertBody("rate_limit_up_bytes_per_sec", "none", None)
        self.assertRejected("rate_limit_up_bytes_per_sec", "1023", "1K")
        self.assertRejected("rate_limit_down_bytes_per_sec", "0.5K", "1K")

    def test_media_rate_limits_accept_zero_as_exempt(self):
        self.assertBody("media_rate_limit_down_bytes_per_sec", "1M", 1024 ** 2)
        self.assertBody("media_rate_limit_up_bytes_per_sec", "0", 0)
        self.assertBody("media_rate_limit_down_bytes_per_sec", "none", None)
        self.assertRejected("media_rate_limit_up_bytes_per_sec", "512", "1K")
        self.assertRejected("media_rate_limit_down_bytes_per_sec", "abc")

    def test_unique_ip_limit_bounds(self):
        self.assertBody("max_unique_ips", "3", 3)
        self.assertBody("max_unique_ips", "4294967295", 4294967295)
        self.assertBody("max_unique_ips", "", None)
        for raw in ("0", "4294967296", "-1", "1.5", "x"):
            with self.subTest(raw=raw):
                self.assertRejected("max_unique_ips", raw)

    def test_canary_is_boolean(self):
        self.assertBody("canary", "true", True)
        self.assertBody("canary", "да", True)
        self.assertBody("canary", "false", False)
        self.assertBody("canary", "none", False)
        self.assertRejected("canary", "maybe")

    def test_device_limit_bounds(self):
        self.assertBody("max_devices", "2", 2)
        self.assertBody("max_devices", "1000000", 1000000)
        self.assertBody("max_devices", "none", None)
        for raw in ("0", "1000001", "-1", "1.5", "x"):
            with self.subTest(raw=raw):
                self.assertRejected("max_devices", raw)

    def test_ad_tag_is_lowercased_hex(self):
        self.assertBody("ad_tag", "00112233445566778899AABBCCDDEEFF", "00112233445566778899aabbccddeeff")
        self.assertBody("ad_tag", "none", None)
        for raw in ("0" * 32, "0011", "zz112233445566778899aabbccddeeff", "0" * 31 + "1" + "0"):
            with self.subTest(raw=raw):
                self.assertRejected("ad_tag", raw, "ad_tag")

    def test_expiry_date_becomes_end_of_day_utc(self):
        self.assertBody("expires_at", "2030-01-01", "2030-01-01T23:59:59Z")
        self.assertBody("expires_at", "2028-02-29", "2028-02-29T23:59:59Z")
        self.assertBody("expires_at", "2030-01-01T00:00:00Z", "2030-01-01T00:00:00Z")
        self.assertBody("expires_at", "2030-01-01t10:00:00+03:00", "2030-01-01T10:00:00+03:00")
        self.assertBody("expires_at", "none", None)
        self.assertBody("expires_at", "", None)
        for raw in ("2030-02-30", "2029-02-29", "2030-13-01", "01.01.2030", "2030-01-01T25:00:00Z",
                    "2030-01-01T00:00:00", "tomorrow"):
            with self.subTest(raw=raw):
                self.assertRejected("expires_at", raw)

    def test_note_is_json_escaped_and_validated(self):
        tricky = 'say "hi" \\ {"enabled":false} \u00e9 \u0434\u0430'
        self.assertBody("note", tricky, tricky)
        self.assertBody("note", "", "")
        self.assertBody("note", "a" * 256, "a" * 256)
        self.assertRejected("note", "a" * 257, "256")
        self.assertRejected("note", "tab\there", "управляющие")

    def test_modes_are_a_known_list_or_none(self):
        self.assertBody("modes", "web, ee", ["ee", "web"])
        self.assertBody("modes", "DD", ["dd"])
        self.assertBody("modes", "none", None)
        self.assertBody("modes", "all", None)
        for bad in ("ee,ee", "tls", ",", "ee;web"):
            self.assertRejected("modes", bad, "Режимы")

    def test_normalize_modes(self):
        result = self.sh('normalize_modes "web dd"')
        self.assertEqual(result.stdout.strip(), "dd,web")
        self.assertNotEqual(self.sh('normalize_modes "ee,ee"').returncode, 0)
        self.assertNotEqual(self.sh('normalize_modes ""').returncode, 0)

    def test_unknown_field_is_rejected(self):
        self.assertRejected("enabled", "true", "Неизвестное поле")

    def test_output_is_compact_json_with_single_key(self):
        result = self.body("max_unique_ips", "5")
        self.assertEqual(result.stdout.strip(), '{"max_unique_ips":5}')

    def test_users_set_validates_before_any_request(self):
        # Конфигурации нет: если бы запрос ушёл, ошибка была бы про токен, а не про размер.
        result = self.sh('cmd_users_set bob data_quota_bytes oops')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Неверный размер", result.stderr)
        self.assertNotIn("MTDD_API_TOKEN", result.stderr)
        result = self.sh('cmd_users_set "bad name" note x')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Неверное имя", result.stderr)


class UserPolicyApiTest(PolicyShellCase):
    """Запросы лаунчера к фиктивному API: тела, пути, показ данных и ошибок."""

    def start_api(self, responses):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def handle_any(handler):
                length = int(handler.headers.get("Content-Length") or 0)
                body = handler.rfile.read(length).decode() if length else ""
                seen.append((handler.command, handler.path, body,
                             handler.headers.get("Authorization")))
                status, payload = responses.get((handler.command, handler.path.split("?")[0]),
                                                (200, {"ok": True, "request_id": 1, "data": {}}))
                raw = json.dumps(payload).encode()
                handler.send_response(status)
                handler.send_header("Content-Length", str(len(raw)))
                handler.end_headers()
                handler.wfile.write(raw)

            do_GET = do_POST = do_PATCH = do_DELETE = handle_any

            def log_message(handler, *_args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (server.shutdown(), server.server_close()))
        self.conf.write_text(json.dumps({"control_host": "127.0.0.1",
                                         "control_port": server.server_port}))
        self.creds.write_text("MTDD_API_TOKEN=" + "a" * 40 + "\n")
        return seen

    def test_set_sends_patch_with_escaped_json(self):
        seen = self.start_api({})
        result = self.sh('cmd_users_set bob note "$T1"', 'x","enabled":false,"y":"')
        self.assertEqual(result.returncode, 0, result.stderr)
        method, path, body, auth = seen[0]
        self.assertEqual((method, path, auth), ("PATCH", "/v1/users/bob", "Bearer " + "a" * 40))
        self.assertEqual(json.loads(body), {"note": 'x","enabled":false,"y":"'})

    def test_users_add_sends_secret_and_modes_and_prints_links(self):
        links = {"name": "bob", "enabled": True, "links": {
            "ee": {"telegram": "https://t.me/proxy?secret=eeX", "native": "tg://proxy?secret=eeX"},
            "telegram": "https://t.me/proxy?secret=eeX", "native": "tg://proxy?secret=eeX",
            "web": [{"host": "w.example", "telegram": "https://t.me/webproxy?secret=ddX",
                     "native": "tg://webproxy?secret=ddX"}]}}
        seen = self.start_api({("GET", "/v1/users/bob/links"): (200, {"ok": True, "request_id": 4, "data": links})})
        result = self.sh('user_secret=00112233445566778899AABBCCDDEEFF modes="web ee"; cmd_users_add bob')
        self.assertEqual(result.returncode, 0, result.stderr)
        method, path, body, _ = seen[0]
        self.assertEqual((method, path), ("POST", "/v1/users"))
        self.assertEqual(json.loads(body), {"name": "bob", "secret": "00112233445566778899aabbccddeeff",
                                            "modes": ["ee", "web"]})
        self.assertIn("ee   https://t.me/proxy?secret=eeX", result.stdout)
        self.assertIn("WEB  https://t.me/webproxy?secret=ddX", result.stdout)
        self.assertNotIn("    dd   ", result.stdout, "no dd group in the API answer, none printed")
        bad = self.sh('user_secret=xyz; cmd_users_add bob')
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("Секрет", bad.stderr)
        self.assertEqual(len(seen), 2, "nothing is sent for a bad secret")

    def test_server_error_message_is_shown(self):
        self.start_api({("POST", "/v1/users/bob/reset-quota"): (
            500, {"ok": False, "request_id": 2,
                  "error": {"type": "internal", "message": "not wired yet"}})})
        result = self.sh("cmd_users_action bob reset-quota")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not wired yet", result.stderr)

    def test_actions_post_empty_body(self):
        seen = self.start_api({})
        for action in ("enable", "disable", "reset-quota"):
            self.assertEqual(self.sh(f"cmd_users_action bob {action}").returncode, 0)
        self.assertEqual([(m, p, b) for m, p, b, _ in seen],
                         [("POST", f"/v1/users/bob/{a}", "") for a in ("enable", "disable", "reset-quota")])

    def test_show_renders_policy_in_human_form(self):
        user = {"name": "bob", "enabled": True, "expires_at": "2030-01-01T23:59:59Z",
                "data_quota_bytes": 10 * 1024 ** 3, "quota_used_bytes": 1024 ** 3,
                "max_unique_ips": 3, "rate_limit_up_bytes_per_sec": 2 * 1024 ** 2,
                "rate_limit_down_bytes_per_sec": None, "max_connections": None,
                "note": "friend", "stats": {"active_connections": 2, "unique_ips_active": 1}}
        self.start_api({("GET", "/v1/users/bob"): (200, {"ok": True, "request_id": 3,
                                                       "data": {"user": user}})})
        result = self.sh("NO_COLOR=1; cmd_users_show bob")
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("2030-01-01 23:59:59 UTC", "1.0 GiB / 10.0 GiB (10%)", "2.0 MiB/s",
                     "friend", "без лимита"):
            self.assertIn(text, result.stdout)

    def test_suspects_lists_matches_signals_and_legend(self):
        rows = [{"ip": "203.0.113.9", "matches": 3, "score": 85.4, "hits": 5,
                 "signals": {"probe_session": 2, "raw_obfuscated2": 2, "multi_mode": 1},
                 "last_seen": "2030-01-01T00:00:00Z", "platform": "Linux", "user": "dd",
                 "watched": True, "shadow_banned": True},
                {"ip": "198.51.100.7", "matches": 1, "score": 40, "hits": 2,
                 "signals": {"wrong_secret": 2}, "last_seen": "2030-01-01T00:00:00Z",
                 "platform": "Undefined", "syn": {"layout": "windows", "ttl": 114}},
                {"ip": "198.51.100.8", "matches": 1, "score": 20, "hits": 1,
                 "signals": {"junk": 1}, "last_seen": "2030-01-01T00:00:00Z",
                 "platform": "Undefined"}]
        seen = self.start_api({("GET", "/v1/suspects"): (200, {"ok": True, "request_id": 6,
                               "data": {"total": 3, "by_matches": {"3": 1, "1": 2}, "watched": 1,
                                        "shadow_banned": 1, "suspects": rows}})})
        result = self.sh("NO_COLOR=1; cmd_suspects list 2")
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("по числу совпадений: 3×1", "203.0.113.9", "A2C2D", "85", "Linux", "dd",
                     "!бан", "A сессия-зонд", "ОС(SYN)", "ОС(SYN) — система по TCP-стеку"):
            self.assertIn(text, result.stdout)
        # Не клиент Telegram (Undefined), но ОС по SYN видна; без SYN — прочерк.
        windows_row = next(line for line in result.stdout.splitlines() if "198.51.100.7" in line)
        self.assertIn("Undefined", windows_row)
        self.assertIn("Windows", windows_row)
        bare_row = next(line for line in result.stdout.splitlines() if "198.51.100.8" in line)
        self.assertIn("—", bare_row.split("Undefined", 1)[1])
        self.assertIn("min_matches=2", seen[0][1])

    def test_devices_lists_platform_state_and_ip(self):
        keys = [{"id": "0000beef", "dc": 2, "connections": 3, "connected": True,
                 "idle_seconds": 0, "ip": "10.0.0.2", "platform": "Android"},
                {"id": "1a2b3c4d", "dc": 4, "connections": 0, "connected": False,
                 "idle_seconds": 180, "ip": "10.0.0.1", "platform": "Undefined"}]
        self.start_api({("GET", "/v1/users/bob/devices"): (200, {"ok": True, "request_id": 5,
                        "data": {"name": "bob", "devices_connected": 1, "devices": 2,
                                 "keys": keys}})})
        result = self.sh("NO_COLOR=1; cmd_users_devices bob")
        self.assertEqual(result.returncode, 0, result.stderr)
        for text in ("Подключено сейчас: 1 · за 15 мин: 2", "Android", "подключено (3)",
                     "10.0.0.2", "Undefined", "3 мин назад", "1a2b3c4d"):
            self.assertIn(text, result.stdout)

    def test_show_without_quota_used_still_works(self):
        user = {"name": "bob", "enabled": False, "data_quota_bytes": 5 * 1024 ** 2, "note": ""}
        self.start_api({("GET", "/v1/users/bob"): (200, {"ok": True, "request_id": 3,
                                                       "data": {"user": user}})})
        result = self.sh("cmd_users_show bob")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5.0 MiB", result.stdout)
        self.assertIn("отключён", result.stdout)

    def test_audit_lists_events_with_limit(self):
        events = [{"id": 1, "at": "2030-01-01T10:00:00Z", "action": "user.update",
                   "user": "bob", "source": "127.0.0.1", "revision": 7, "request_id": 9,
                   "applied": True, "fields": ["enabled", "note"]}]
        seen = self.start_api({("GET", "/v1/events"): (200, {"ok": True, "request_id": 4,
                                                           "data": {"events": events}})})
        result = self.sh("cmd_audit")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(seen[0][1], "/v1/events?limit=20")
        for text in ("2030-01-01 10:00:00", "user.update", "bob", "enabled, note"):
            self.assertIn(text, result.stdout)
        self.assertNotEqual(self.sh("cmd_audit abc").returncode, 0)

    def shaping_view(self, source="config"):
        rule = {"user_kbps": 8000, "total_kbps": 0, "burst_kib": 4096, "dcs": [-2, -4]}
        idle = {"active_users": 0, "heavy_users": 0, "light_bytes_per_sec": 0}
        return {"ok": True, "request_id": 7, "data": {
            "source": source,
            "effective": {"media_download": rule, "media_upload": dict(rule, user_kbps=0, dcs=[])},
            "configured": {"media_download": dict(rule, user_kbps=4000),
                           "media_upload": dict(rule, user_kbps=0, dcs=[])},
            "state": {"media_download": {"active_users": 5, "heavy_users": 2,
                                         "light_bytes_per_sec": 3 * 1024 ** 2},
                      "media_upload": idle}}}

    def test_shaping_show_renders_rules_source_and_load(self):
        seen = self.start_api({("GET", "/v1/shaping"): (200, self.shaping_view("api"))})
        result = self.sh("NO_COLOR=1; cmd_shaping")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(seen[0][:2], ("GET", "/v1/shaping"))
        for text in ("API", "8000 кбит/с", "4096 КиБ", "-2, -4", "все медиа-DC",
                     "5 (тяжёлых 2)", "3.0 МиБ/с", "без лимита", "В конфиге", "4000 кбит/с"):
            self.assertIn(text, result.stdout)

    def test_shaping_set_sends_patch_and_reset_sends_delete(self):
        seen = self.start_api({})
        result = self.sh('cmd_shaping set media_download dcs "$T1"', "-2,-4")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.sh("cmd_shaping set media_upload user_kbps 2000")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.sh("cmd_shaping reset")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([(m, p) for m, p, _, _ in seen],
                         [("PATCH", "/v1/shaping"), ("PATCH", "/v1/shaping"),
                          ("DELETE", "/v1/shaping")])
        self.assertEqual(json.loads(seen[0][2]), {"media_download": {"dcs": [-2, -4]}})
        self.assertEqual(json.loads(seen[1][2]), {"media_upload": {"user_kbps": 2000}})
        self.assertEqual(seen[2][2], "")

    def test_shaping_errors_are_shown_and_nothing_is_sent_for_bad_input(self):
        seen = self.start_api({("PATCH", "/v1/shaping"): (
            400, {"ok": False, "request_id": 8,
                  "error": {"type": "invalid_field", "message": "shaping.media_download.x"}})})
        result = self.sh("cmd_shaping set media_download user_kbps 1")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("shaping.media_download.x", result.stderr)
        self.assertEqual(len(seen), 1)
        for args in ("set media_video user_kbps 1", "set media_download speed 1",
                     "set media_download", "bogus"):
            with self.subTest(args=args):
                self.assertNotEqual(self.sh(f"cmd_shaping {args}").returncode, 0)
        self.assertEqual(len(seen), 1)


class ShapingBodyTest(PolicyShellCase):
    """Тело PATCH /v1/shaping из аргументов лаунчера."""

    def body(self, rule, field, value):
        return self.sh('shaping_body "$T1" "$T2" "$T3"', rule, field, value)

    def assertBody(self, rule, field, value, expected):
        result = self.body(rule, field, value)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {rule: {field: expected}})

    def assertRejected(self, rule, field, value):
        result = self.body(rule, field, value)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr.strip())

    def test_rates_are_kbps_integers_within_bounds(self):
        self.assertBody("media_download", "user_kbps", "8000", 8000)
        self.assertBody("media_upload", "total_kbps", "0", 0)
        self.assertBody("media_download", "total_kbps", "100000000", 100000000)
        for raw in ("", "-1", "1.5", "8M", "100000001", "abc"):
            with self.subTest(raw=raw):
                self.assertRejected("media_download", "user_kbps", raw)

    def test_burst_is_zero_or_within_limits(self):
        self.assertBody("media_download", "burst_kib", "0", 0)
        self.assertBody("media_download", "burst_kib", "16", 16)
        self.assertBody("media_upload", "burst_kib", "1048576", 1048576)
        for raw in ("8", "15", "1048577", "x"):
            with self.subTest(raw=raw):
                self.assertRejected("media_download", "burst_kib", raw)

    def test_dcs_list_or_all(self):
        self.assertBody("media_download", "dcs", "-2,-4", [-2, -4])
        self.assertBody("media_download", "dcs", " -1 , -5 ", [-1, -5])
        for raw in ("all", "none", ""):
            with self.subTest(raw=raw):
                self.assertBody("media_upload", "dcs", raw, [])
        for raw in ("2", "-6", "-2,-2", "-2;-4", "x"):
            with self.subTest(raw=raw):
                self.assertRejected("media_download", "dcs", raw)

    def test_unknown_rule_or_field_is_rejected(self):
        self.assertRejected("media_video", "user_kbps", "1")
        self.assertRejected("media_download", "rate", "1")


if __name__ == "__main__":
    unittest.main()


class NetTuneScriptTest(unittest.TestCase):
    """The mtdd-nettune script embedded in install.sh, run on a fake sysfs."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        text = INSTALLER.read_text()
        start = text.index("<<'NETTUNE'\n") + len("<<'NETTUNE'\n")
        end = text.index("\nNETTUNE\n", start)
        self.script = self.root / "mtdd-nettune"
        self.script.write_text(text[start:end] + "\n")
        self.script.chmod(0o755)
        self.sysfs = self.root / "sys"
        bindir = self.root / "bin"
        bindir.mkdir()
        # Fake `ip`: two default routes (v4 on eth0, v6 on eth1) plus a
        # non-default route on eth2 that must be ignored.
        ip = bindir / "ip"
        ip.write_text(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  -4) echo 'default via 10.0.0.1 dev eth0 proto dhcp' ;;\n"
            "  -6) echo 'default via fe80::1 dev eth1 metric 1024' ;;\n"
            "esac\n")
        ip.chmod(0o755)
        self.env = dict(os.environ, PATH=f"{bindir}:/usr/bin:/bin",
                        MTDD_NETTUNE_SYSFS=str(self.sysfs),
                        MTDD_NETTUNE_STATE=str(self.root / "state"))

    def tearDown(self):
        self.tmp.cleanup()

    def knob(self, dev, name, value=None):
        path = self.sysfs / "class/net" / dev / name
        if value is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n")
        return path.read_text().strip()

    def run_script(self, action):
        result = subprocess.run([str(self.script), action], env=self.env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_applies_defaults_only_and_restores_its_own_changes(self):
        self.knob("eth0", "napi_defer_hard_irqs", "0")
        self.knob("eth0", "gro_flush_timeout", "0")
        # Operator-tuned interface: left untouched.
        self.knob("eth1", "napi_defer_hard_irqs", "5")
        self.knob("eth1", "gro_flush_timeout", "0")
        # Not a default-route interface.
        self.knob("eth2", "napi_defer_hard_irqs", "0")
        self.run_script("start")
        self.assertEqual(self.knob("eth0", "napi_defer_hard_irqs"), "2")
        self.assertEqual(self.knob("eth0", "gro_flush_timeout"), "1000000")
        self.assertEqual(self.knob("eth1", "napi_defer_hard_irqs"), "5")
        self.assertEqual(self.knob("eth1", "gro_flush_timeout"), "1000000")
        self.assertEqual(self.knob("eth2", "napi_defer_hard_irqs"), "0")
        # A later operator change survives stop; our own values are reverted.
        self.knob("eth0", "gro_flush_timeout", "50000")
        self.run_script("stop")
        self.assertEqual(self.knob("eth0", "napi_defer_hard_irqs"), "0")
        self.assertEqual(self.knob("eth1", "napi_defer_hard_irqs"), "5")
        self.assertEqual(self.knob("eth1", "gro_flush_timeout"), "0")
        self.assertEqual(self.knob("eth0", "gro_flush_timeout"), "50000")
        # A second stop is a no-op.
        self.run_script("stop")

    def test_rps_is_left_alone(self):
        self.knob("eth0", "queues/rx-0/rps_cpus", "0")
        self.knob("eth0", "queues/rx-0/rps_flow_cnt", "0")
        self.run_script("start")
        self.assertEqual(self.knob("eth0", "queues/rx-0/rps_cpus"), "0")
        self.assertEqual(self.knob("eth0", "queues/rx-0/rps_flow_cnt"), "0")

    def test_second_start_keeps_the_restore_journal(self):
        self.knob("eth0", "napi_defer_hard_irqs", "0")
        self.knob("eth0", "gro_flush_timeout", "0")
        self.run_script("start")
        self.run_script("start")  # e.g. a manual run without stop
        self.run_script("stop")
        self.assertEqual(self.knob("eth0", "napi_defer_hard_irqs"), "0")
        self.assertEqual(self.knob("eth0", "gro_flush_timeout"), "0")

    def test_missing_knobs_and_interfaces_are_skipped(self):
        # Old kernel: the interface exists but has no NAPI deferral files.
        (self.sysfs / "class/net/eth0").mkdir(parents=True)
        self.run_script("start")
        self.assertFalse((self.sysfs / "class/net/eth0/napi_defer_hard_irqs").exists())
        self.run_script("stop")


class NetTuneOptOutTest(unittest.TestCase):
    """tune_network() of install.sh against fake /etc and systemctl."""

    def setUp(self):
        if not shutil.which("unshare") or subprocess.run(
                ["unshare", "-Ur", "-m", "true"], capture_output=True).returncode:
            self.skipTest("unprivileged mount namespaces unavailable")
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        for name in ("etc/systemd/system", "bin", "commands"):
            (self.root / name).mkdir(parents=True)
        self.log = self.root / "systemctl.log"

    def tearDown(self):
        self.tmp.cleanup()

    def run_tune(self, enabled):
        systemctl = self.root / "commands/systemctl"
        systemctl.write_text(
            "#!/bin/sh\n"
            f"echo \"$*\" >> {self.log}\n"
            f"case \"$1\" in is-enabled) exit {0 if enabled else 1} ;; esac\n"
            "exit 0\n")
        systemctl.chmod(0o755)
        env = dict(os.environ, PATH=f"{self.root / 'commands'}:/usr/bin:/bin", TERM="dumb",
                   MTDD_TEST_ROOT=str(self.root), MTDD_TEST_INSTALLER=str(INSTALLER),
                   MTDD_INSTALLER_SOURCE_ONLY="1")
        script = r'''
set -eu
mount --bind "$MTDD_TEST_ROOT/etc" /etc
mount --bind "$MTDD_TEST_ROOT/bin" /usr/local/bin
source "$MTDD_TEST_INSTALLER"
tune_network
'''
        result = subprocess.run(["unshare", "-Ur", "-m", "bash", "-c", script], env=env,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return self.log.read_text() if self.log.exists() else ""

    def test_fresh_install_enables(self):
        calls = self.run_tune(enabled=False)
        self.assertIn("enable mtdd-nettune.service", calls)
        self.assertIn("restart mtdd-nettune.service", calls)

    def test_update_keeps_operator_opt_out(self):
        (self.root / "etc/systemd/system/mtdd-nettune.service").write_text("[Unit]\n")
        calls = self.run_tune(enabled=False)
        self.assertNotIn("enable mtdd-nettune.service", calls)
        self.assertNotIn("restart mtdd-nettune.service", calls)

    def test_update_of_enabled_tuner_restarts_it(self):
        (self.root / "etc/systemd/system/mtdd-nettune.service").write_text("[Unit]\n")
        calls = self.run_tune(enabled=True)
        self.assertIn("restart mtdd-nettune.service", calls)
