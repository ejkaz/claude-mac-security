#!/usr/bin/env python3
"""Regression tests for sentinel.sh, baseline_diff.py, snapshot.py, and harden.sh.

Run: /usr/bin/python3 -I tests/test_sentinel_and_diff.py
"""
import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"


def load_snapshot_module():
    spec = importlib.util.spec_from_file_location("snapshot_mod", BIN / "snapshot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBaselineDiff(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mss_diff_"))
        (self.tmp / "snapshots").mkdir()
        (self.tmp / "baselines").mkdir()
        self.env = {**os.environ, "MAC_SECURITY_DATA": str(self.tmp)}

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_diff(self, kind, *extra):
        return subprocess.run(
            [sys.executable, str(BIN / "baseline_diff.py"), kind, *extra],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def test_clean_added_changed_removed_and_errors(self):
        snap = {"posture": {"sip": {"state": "enabled"}}, "launchd_files": {"a.plist": {"state": "present"}}}
        (self.tmp / "snapshots" / "posture.json").write_text(json.dumps(snap))

        # Missing baseline -> exit 2 (error, not finding)
        r = self.run_diff("posture")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no baseline", r.stderr)

        # Init baseline -> exit 0
        r = self.run_diff("posture", "--init")
        self.assertEqual(r.returncode, 0)

        # Clean -> exit 0
        r = self.run_diff("posture")
        self.assertEqual(r.returncode, 0)
        self.assertIn("# posture diff — 0 added / 0 changed / 0 removed", r.stdout)

        # Added -> exit 1
        snap2 = {"posture": {"sip": {"state": "enabled"}}, "launchd_files": {"a.plist": {"state": "present"}, "b.plist": {"state": "present"}}}
        (self.tmp / "snapshots" / "posture.json").write_text(json.dumps(snap2))
        r = self.run_diff("posture")
        self.assertEqual(r.returncode, 1)
        self.assertIn("1 added / 0 changed / 0 removed", r.stdout)

        # Removed only -> exit 0
        snap3 = {"posture": {"sip": {"state": "enabled"}}, "launchd_files": {}}
        (self.tmp / "snapshots" / "posture.json").write_text(json.dumps(snap3))
        r = self.run_diff("posture")
        self.assertEqual(r.returncode, 0)
        self.assertIn("0 added / 0 changed / 1 removed", r.stdout)

        # Corrupt JSON baseline -> exit 2
        (self.tmp / "baselines" / "posture.baseline.json").write_text("{not-json")
        r = self.run_diff("posture")
        self.assertEqual(r.returncode, 2)
        self.assertIn("invalid JSON", r.stderr)


class TestSentinelBehavior(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mss_sent_"))
        self.fake_bin = self.tmp / "bin"
        self.fake_bin.mkdir()
        self.data = self.tmp / "data"
        (self.data / "baselines").mkdir(parents=True)
        shutil.copy2(BIN / "sentinel.sh", self.fake_bin / "sentinel.sh")
        shutil.copy2(BIN / "baseline_diff.py", self.fake_bin / "baseline_diff.py")
        shutil.copy2(BIN / "snapshot_io.py", self.fake_bin / "snapshot_io.py")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_stub_snapshot(self, body):
        p = self.fake_bin / "snapshot.py"
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    def seed_baselines(self, kinds=("persistence", "egress", "posture")):
        for k in kinds:
            (self.data / "baselines" / f"{k}.baseline.json").write_text(json.dumps({"sec": {"k1": {"state": "ok"}}}))

    def run_sentinel(self):
        env = {
            **os.environ,
            "MAC_SECURITY_DATA": str(self.data),
            "SENTINEL_NO_NOTIFY": "1",
        }
        return subprocess.run(
            ["/bin/bash", str(self.fake_bin / "sentinel.sh"), "quick"],
            env=env,
            capture_output=True,
            text=True,
        )

    def test_clean_run_deletes_report_and_exits_zero(self):
        self.seed_baselines()
        self.write_stub_snapshot(
            'import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("✅ clean", r.stdout)
        self.assertEqual(list((self.data / "audits").glob("sentinel_*.md")), [])
        entry = json.loads((self.data / "ledger.jsonl").read_text().strip().splitlines()[-1])
        self.assertEqual(entry["errors"], 0)
        self.assertEqual(entry["added"], 0)

    def test_snapshot_error_is_never_clean_and_keeps_report(self):
        self.seed_baselines()
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence":\n'
            '    sys.exit("KnockKnock requires Full Disk Access")\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("✅ clean", r.stdout)
        self.assertIn("persistence:ERR", r.stdout)
        self.assertIn("1 error(s)", r.stdout)
        reports = list((self.data / "audits").glob("sentinel_*.md"))
        self.assertEqual(len(reports), 1)
        self.assertIn("KnockKnock requires Full Disk Access", reports[0].read_text())
        entry = json.loads((self.data / "ledger.jsonl").read_text().strip().splitlines()[-1])
        self.assertEqual(entry["errors"], 1)

    def test_diff_error_on_missing_baseline_is_never_clean(self):
        self.seed_baselines(kinds=("persistence", "egress"))  # posture baseline missing!
        self.write_stub_snapshot(
            'import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("✅ clean", r.stdout)
        self.assertIn("posture:DIFF_ERR", r.stdout)
        self.assertEqual(len(list((self.data / "audits").glob("sentinel_*.md"))), 1)

    def test_findings_plus_error_exits_one_and_reports_both(self):
        self.seed_baselines()
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence":\n'
            '    sys.exit("no FDA")\n'
            'if sys.argv[1] == "posture":\n'
            '    print(json.dumps({"sec": {"k1": {"state": "changed"}}}))\n'
            'else:\n'
            '    print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("1 finding(s), 1 error(s)", r.stdout)
        self.assertIn("persistence:ERR", r.stdout)
        self.assertIn("posture:+0/≠1/-0", r.stdout)

    def test_failed_snapshot_preserves_last_good_snapshot_and_records_attempt(self):
        self.seed_baselines()
        snaps = self.data / "snapshots"
        snaps.mkdir(parents=True, exist_ok=True)
        last_good = json.dumps({"sec": {"k1": {"state": "last_good"}}})
        (snaps / "persistence.json").write_text(last_good)
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence":\n'
            '    sys.exit("KnockKnock crashed mid-scan")\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual((snaps / "persistence.json").read_text(), last_good)
        err_text = (snaps / "persistence.err").read_text()
        self.assertIn("KnockKnock crashed mid-scan", err_text)
        self.assertEqual(list(snaps.glob(".*")), [])
        entry = json.loads((self.data / "ledger.jsonl").read_text().strip().splitlines()[-1])
        self.assertEqual(entry["errors"], 1)

    def test_empty_or_truncated_snapshot_preserves_last_good_snapshot(self):
        self.seed_baselines()
        snaps = self.data / "snapshots"
        snaps.mkdir(parents=True, exist_ok=True)
        good_egress = json.dumps({"sec": {"k1": {"state": "good_egress"}}})
        good_posture = json.dumps({"sec": {"k1": {"state": "good_posture"}}})
        (snaps / "egress.json").write_text(good_egress)
        (snaps / "posture.json").write_text(good_posture)
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "egress":\n'
            '    sys.exit(0)\n'
            'if sys.argv[1] == "posture":\n'
            '    sys.stdout.write("{truncated")\n'
            '    sys.exit(0)\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual((snaps / "egress.json").read_text(), good_egress)
        self.assertEqual((snaps / "posture.json").read_text(), good_posture)
        self.assertIn("egress:ERR", r.stdout)
        self.assertIn("posture:ERR", r.stdout)
        self.assertTrue((snaps / "egress.err").read_text().strip())
        self.assertTrue((snaps / "posture.err").read_text().strip())
        self.assertEqual(list(snaps.glob(".*")), [])
        entry = json.loads((self.data / "ledger.jsonl").read_text().strip().splitlines()[-1])
        self.assertEqual(entry["errors"], 2)

    def test_valid_candidate_replaces_previous_snapshot(self):
        self.seed_baselines()
        snaps = self.data / "snapshots"
        snaps.mkdir(parents=True, exist_ok=True)
        (snaps / "persistence.json").write_text(json.dumps({"sec": {"k1": {"state": "stale"}}}))
        self.write_stub_snapshot(
            'import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads((snaps / "persistence.json").read_text()), {"sec": {"k1": {"state": "ok"}}})
        self.assertEqual(list(snaps.glob(".*")), [])


class TestSnapshotHelpers(unittest.TestCase):
    def test_egress_fails_closed_when_lulu_cli_missing(self):
        mod = load_snapshot_module()
        with mock.patch.object(mod, "find_lulu_cli", return_value=None):
            with self.assertRaises(SystemExit) as cm:
                mod.snap_egress()
            self.assertIn("lulu-cli not found", str(cm.exception))

    def test_egress_fails_closed_when_empty_despite_rules_plist(self):
        mod = load_snapshot_module()
        empty_ok = subprocess.CompletedProcess(["lulu-cli", "list"], 0, "", "")
        with mock.patch.object(mod, "find_lulu_cli", return_value="/opt/homebrew/bin/lulu-cli"), \
             mock.patch.object(mod, "run_proc", return_value=empty_ok), \
             mock.patch("os.path.exists", return_value=True):
            with self.assertRaises(SystemExit) as cm:
                mod.snap_egress()
            self.assertIn("returned 0 rules", str(cm.exception))

    def test_persistence_surfaces_knockknock_stderr(self):
        mod = load_snapshot_module()
        err = subprocess.CompletedProcess(
            ["KnockKnock"], 255, "", "ERROR: KnockKnock requires Full Disk Access"
        )
        with mock.patch("os.path.exists", return_value=True), \
             mock.patch.object(mod, "run_proc", return_value=err):
            with self.assertRaises(SystemExit) as cm:
                mod.snap_persistence()
            self.assertIn("Full Disk Access", str(cm.exception))

    def test_harden_checks_objective_see_library_path(self):
        src = (REPO / "skills" / "harden" / "scripts" / "harden.sh").read_text()
        self.assertIn("/Library/Objective-See/${app}/${app}.app", src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
