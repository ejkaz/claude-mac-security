#!/usr/bin/env python3
"""firewall.sh runs without stray errors and does not offer a filter that can never match."""
import subprocess
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "skills/firewall/scripts/firewall.sh"


class FirewallScript(unittest.TestCase):
    def test_no_stray_errors(self):
        # Output describes this Mac, so it is never included in a failure message.
        r = subprocess.run(["bash", str(SCRIPT)], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0)
        self.assertTrue("## LuLu recent rules" in r.stdout, "recent section missing")
        self.assertEqual(r.stderr.count("command not found"), 0, "the script tried to run its own text")

    def test_no_recent_type_filter(self):
        # LuLu shows recent rules by creation date and never stores them as a type.
        for f in (SCRIPT, REPO / "skills/firewall/SKILL.md"):
            self.assertNotIn("(recent)", f.read_text(), f.name)


if __name__ == "__main__":
    unittest.main()
