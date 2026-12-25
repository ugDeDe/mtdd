"""Run the embedded bridge against the idle-phase replay (web.idle_grace_seconds)."""

import shutil
import subprocess
import unittest
from pathlib import Path


class WebBridgeShellTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node is required for bridge tests")
    def test_empty_batches_then_close(self):
        script = Path(__file__).resolve().parents[1] / "support" / "web_bridge_shell.mjs"
        result = subprocess.run(
            ["node", "--test", str(script)], capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
