"""Smoke test for the multi-process simulation script."""

import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SimulateSmokeTest(unittest.TestCase):
    """Run the simulation with a small peer count."""

    def test_three_peers(self):
        """A three-peer simulation should finish and pass."""
        env = dict(os.environ)
        env["PEER_TTL"] = "3"
        result = subprocess.run(
            [sys.executable, "scripts/simulate.py", "--peers", "3"],
            cwd=ROOT, env=env, capture_output=True, text=True,
            timeout=120,
        )
        self.assertEqual(
            result.returncode, 0,
            result.stdout + result.stderr,
        )
        self.assertIn("simulate: PASS | N=3", result.stdout)
