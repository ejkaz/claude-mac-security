#!/usr/bin/env python3
"""Round-2 regression tests for P6B / C4 security scan output (SCAN_REVIEW.md findings 1-5 + mutations)."""

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"


class TestScanOutputRound2(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="mss_r2_"))
        self.fake_bin = self.tmp / "bin"
        self.fake_bin.mkdir()
        self.data = self.tmp / "data"
        (self.data / "baselines").mkdir(parents=True)
        (self.data / "snapshots").mkdir(parents=True)
        for name in ("sentinel.sh", "baseline_diff.py", "accept_delta.py", "bootstrap.sh", "snapshot_io.py"):
            src = BIN / name
            if src.exists():
                shutil.copy2(src, self.fake_bin / name)

    def tearDown(self):
        # Unlock any read-only dir before cleanup
        for p in [self.data / "snapshots", self.data]:
            if p.exists():
                try:
                    os.chmod(p, 0o755)
                except OSError:
                    pass
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_stub_snapshot(self, body):
        p = self.fake_bin / "snapshot.py"
        p.write_text(body)
        p.chmod(p.stat().st_mode | stat.S_IXUSR)

    def seed_state(self, kinds=("persistence", "egress", "posture"), state="ok"):
        snap = json.dumps({"sec": {"k1": {"state": state}}})
        for k in kinds:
            (self.data / "baselines" / f"{k}.baseline.json").write_text(snap)
            (self.data / "snapshots" / f"{k}.json").write_text(snap)

    def env(self):
        return {
            **os.environ,
            "HOME": str(self.tmp / "home"),
            "MAC_SECURITY_DATA": str(self.data),
            "SENTINEL_NO_NOTIFY": "1",
        }

    def run_sentinel(self):
        return subprocess.run(
            ["/bin/bash", str(self.fake_bin / "sentinel.sh"), "quick"],
            env=self.env(), capture_output=True, text=True,
        )

    def test_readers_refuse_stale_snapshot_after_failed_scan_and_allow_override(self):
        self.seed_state()
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence": sys.exit("no FDA")\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)

        # baseline_diff, baseline_diff --init, and accept_delta must refuse stale snapshot
        r_diff = subprocess.run([sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence"],
                                env=self.env(), capture_output=True, text=True)
        self.assertNotEqual(r_diff.returncode, 0, r_diff.stdout + r_diff.stderr)

        r_init = subprocess.run([sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence", "--init"],
                                env=self.env(), capture_output=True, text=True)
        self.assertNotEqual(r_init.returncode, 0, r_init.stdout + r_init.stderr)

        r_acc = subprocess.run(
            [sys.executable, str(self.fake_bin / "accept_delta.py"), "persistence", "k1", "-m", "test"],
            env=self.env(), capture_output=True, text=True,
        )
        self.assertNotEqual(r_acc.returncode, 0, r_acc.stdout + r_acc.stderr)

        # Explicit --allow-stale override succeeds
        r_override = subprocess.run(
            [sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence", "--allow-stale"],
            env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(r_override.returncode, 0, r_override.stdout + r_override.stderr)
        r_acc_ok = subprocess.run(
            [sys.executable, str(self.fake_bin / "accept_delta.py"), "persistence", "k1", "-m", "ok", "--allow-stale"],
            env=self.env(), capture_output=True, text=True,
        )
        self.assertEqual(r_acc_ok.returncode, 0, r_acc_ok.stdout + r_acc_ok.stderr)

    def test_empty_valid_json_scan_counts_as_failed_and_preserves_good_snapshot(self):
        self.seed_state()
        good = (self.data / "snapshots" / "persistence.json").read_text()
        for payload in ("{}", '{"Launch Items": {}}', '{"sec": {"k1": "not-a-dict"}}'):
            with self.subTest(payload=payload):
                self.write_stub_snapshot(
                    'import json, sys\n'
                    f'if sys.argv[1] == "persistence": print({payload!r}); sys.exit(0)\n'
                    'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
                )
                r = self.run_sentinel()
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("persistence:ERR", r.stdout)
                self.assertEqual((self.data / "snapshots" / "persistence.json").read_text(), good)

    def test_failed_final_mv_is_reported_as_error(self):
        self.seed_state()
        # Make snapshots/persistence.json a directory so mv -f file -> dir fails deterministically
        target = self.data / "snapshots" / "persistence.json"
        target.unlink()
        target.mkdir()
        self.write_stub_snapshot(
            'import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r = self.run_sentinel()
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("persistence:ERR", r.stdout)
        self.assertEqual(list((self.data / "snapshots").glob(".*")), [])
        entry = json.loads((self.data / "ledger.jsonl").read_text().strip().splitlines()[-1])
        self.assertGreaterEqual(entry["errors"], 1)

    def test_sigterm_interrupt_writes_ledger_cleans_candidates_and_blocks_readers(self):
        self.seed_state()
        good = (self.data / "snapshots" / "persistence.json").read_text()
        ready = self.tmp / "ready"
        self.write_stub_snapshot(
            'import pathlib, sys, time\n'
            f'pathlib.Path({str(ready)!r}).write_text("1")\n'
            'time.sleep(30)\n'
        )
        proc = subprocess.Popen(
            ["/bin/bash", str(self.fake_bin / "sentinel.sh"), "quick"],
            env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 5
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.05)
        self.assertTrue(ready.exists(), "stub snapshot did not start")
        proc.send_signal(signal.SIGTERM)
        proc.communicate(timeout=5)

        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual((self.data / "snapshots" / "persistence.json").read_text(), good)
        self.assertEqual(list((self.data / "snapshots").glob(".*")), [])
        ledger = self.data / "ledger.jsonl"
        self.assertTrue(ledger.exists(), "interrupted run wrote no ledger line")
        entry = json.loads(ledger.read_text().strip().splitlines()[-1])
        self.assertGreaterEqual(entry["errors"], 1)

        r_diff = subprocess.run([sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence"],
                                env=self.env(), capture_output=True, text=True)
        self.assertNotEqual(r_diff.returncode, 0, r_diff.stdout + r_diff.stderr)

    def test_sigkill_leftovers_cleaned_on_next_run_and_started_status_blocks_readers(self):
        self.seed_state()
        ready = self.tmp / "ready_kill"
        self.write_stub_snapshot(
            'import pathlib, sys, time\n'
            f'pathlib.Path({str(ready)!r}).write_text("1")\n'
            'time.sleep(30)\n'
        )
        proc = subprocess.Popen(
            ["/bin/bash", str(self.fake_bin / "sentinel.sh"), "quick"],
            env=self.env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 5
        while not ready.exists() and time.time() < deadline:
            time.sleep(0.05)
        proc.send_signal(signal.SIGKILL)
        proc.communicate(timeout=5)

        # Readers must refuse because attempt was marked started and never finished
        r_diff = subprocess.run([sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence"],
                                env=self.env(), capture_output=True, text=True)
        self.assertNotEqual(r_diff.returncode, 0, r_diff.stdout + r_diff.stderr)

        # Next good run cleans leftover candidates and restores ok status
        self.write_stub_snapshot('import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n')
        r_ok = self.run_sentinel()
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertEqual(list((self.data / "snapshots").glob(".*")), [])

    def test_bootstrap_seed_preserves_last_good_snapshot_on_failure(self):
        # Point DATA at $HOME/.mac-security-suite (still inside temp dir) so old bootstrap.sh hits the same path
        home_data = self.tmp / "home" / ".mac-security-suite"
        (home_data / "snapshots").mkdir(parents=True, exist_ok=True)
        (home_data / "baselines").mkdir(parents=True, exist_ok=True)
        good = json.dumps({"sec": {"k1": {"state": "last_good"}}})
        for k in ("persistence", "egress", "posture"):
            (home_data / "snapshots" / f"{k}.json").write_text(good)
            (home_data / "baselines" / f"{k}.baseline.json").write_text(good)
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence": sys.stdout.write("{trunc"); sys.exit(1)\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        env = {**self.env(), "MAC_SECURITY_DATA": str(home_data)}
        r = subprocess.run(
            ["/bin/bash", str(self.fake_bin / "bootstrap.sh"), "--seed"],
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual((home_data / "snapshots" / "persistence.json").read_text(), good)

    def test_valid_json_with_nonzero_exit_fails_and_recovered_run_clears_err(self):
        self.seed_state()
        good = (self.data / "snapshots" / "persistence.json").read_text()
        self.write_stub_snapshot(
            'import json, sys\n'
            'if sys.argv[1] == "persistence":\n'
            '    print(json.dumps({"sec": {"k1": {"state": "changed"}}}))\n'
            '    sys.stderr.write("partial failure\\n")\n'
            '    sys.exit(1)\n'
            'print(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n'
        )
        r_fail = self.run_sentinel()
        self.assertEqual(r_fail.returncode, 2, r_fail.stdout + r_fail.stderr)
        self.assertEqual((self.data / "snapshots" / "persistence.json").read_text(), good)
        self.assertIn("partial failure", (self.data / "snapshots" / "persistence.err").read_text())

        # Recovered good run clears old .err text and restores reader access
        self.write_stub_snapshot('import json, sys\nprint(json.dumps({"sec": {"k1": {"state": "ok"}}}))\n')
        r_ok = self.run_sentinel()
        self.assertEqual(r_ok.returncode, 0, r_ok.stdout + r_ok.stderr)
        self.assertEqual((self.data / "snapshots" / "persistence.err").read_text(), "")
        r_diff = subprocess.run([sys.executable, str(self.fake_bin / "baseline_diff.py"), "persistence"],
                                env=self.env(), capture_output=True, text=True)
        self.assertEqual(r_diff.returncode, 0, r_diff.stdout + r_diff.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
