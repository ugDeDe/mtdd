"""Run deterministic recovery tests of the embedded JavaScript bridge."""

import shutil
import subprocess
import unittest
from pathlib import Path


class WebBridgeRecoveryTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is required for bridge tests")
    def test_recovery_with_fault_injection(self):
        script = Path(__file__).resolve().parents[1] / "support" / "web_bridge_recovery.mjs"
        result = subprocess.run(
            ["node", "--test", str(script)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
