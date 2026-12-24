#!/usr/bin/env python3
"""Shared snapshot validation, status tracking, and atomic capture for mac-security-suite."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def validate_file(kind: str, path: str) -> tuple[bool, str]:
    p = Path(path)
    try:
        if not p.is_file() or p.stat().st_size == 0:
            return False, "empty output"
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"invalid JSON ({exc})"
    if not isinstance(data, dict):
        return False, "top-level JSON is not an object"
    total = 0
    for sec, items in data.items():
        if not isinstance(items, dict):
            return False, f"section {sec!r} is not an object"
        for k, detail in items.items():
            if not isinstance(detail, dict):
                return False, f"item {sec!r}/{k!r} is not an object"
            total += 1
    if total == 0 and kind != "egress":
        return False, "snapshot has 0 items"
    return True, ""


def set_status(data_dir: str, kind: str, status: str, ts: str, reason: str = "") -> None:
    snaps = Path(data_dir) / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    payload = {"status": status, "ts": ts}
    if reason:
        payload["reason"] = reason
    target = snaps / f"{kind}.status.json"
    fd, tmp_name = tempfile.mkstemp(dir=str(snaps), prefix=f".{kind}.status.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, sort_keys=True)
            fh.write("\n")
        os.replace(tmp_name, target)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def check_fresh(data_dir: str, kind: str) -> tuple[bool, str]:
    st_path = Path(data_dir) / "snapshots" / f"{kind}.status.json"
    if not st_path.exists():
        return True, ""
    try:
        info = json.loads(st_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"unreadable snapshot status for {kind} ({exc}); pass --allow-stale to force"
    status = info.get("status")
    if status != "ok":
        reason = info.get("reason") or "did not complete"
        ts = info.get("ts") or "unknown time"
        return (
            False,
            f"latest {kind} snapshot attempt at {ts} has status={status!r} ({reason}); "
            f"refusing to treat old snapshot as current (pass --allow-stale to override)",
        )
    return True, ""


def safe_capture(snapshot_py: str, data_dir: str, kind: str, ts: str) -> int:
    snaps = Path(data_dir) / "snapshots"
    snaps.mkdir(parents=True, exist_ok=True)
    set_status(data_dir, kind, "started", ts, "in progress")
    fd_out, cand = tempfile.mkstemp(dir=str(snaps), prefix=f".{kind}.json.")
    fd_err, err_cand = tempfile.mkstemp(dir=str(snaps), prefix=f".{kind}.err.")
    try:
        with os.fdopen(fd_out, "wb") as fout, os.fdopen(fd_err, "wb") as ferr:
            proc = subprocess.run([sys.executable, snapshot_py, kind], stdout=fout, stderr=ferr)
        fail_reason = ""
        if proc.returncode != 0:
            fail_reason = f"snapshot.py exited {proc.returncode}"
        else:
            ok, msg = validate_file(kind, cand)
            if not ok:
                fail_reason = f"snapshot.py produced invalid snapshot ({msg})"
        if fail_reason:
            err_body = Path(err_cand).read_text(encoding="utf-8", errors="replace")
            (snaps / f"{kind}.err").write_text(f"# failed {ts} ({fail_reason})\n{err_body}", encoding="utf-8")
            set_status(data_dir, kind, "failed", ts, fail_reason)
            return 1
        try:
            os.replace(cand, snaps / f"{kind}.json")
            cand = ""
        except OSError as exc:
            reason = f"failed to replace {kind}.json ({exc})"
            (snaps / f"{kind}.err").write_text(f"# failed {ts} ({reason})\n", encoding="utf-8")
            set_status(data_dir, kind, "failed", ts, reason)
            return 1
        try:
            os.replace(err_cand, snaps / f"{kind}.err")
            err_cand = ""
        except OSError:
            pass
        set_status(data_dir, kind, "ok", ts)
        return 0
    finally:
        for tmp in (cand, err_cand):
            if tmp:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


def main() -> int:
    args = sys.argv[1:]
    if not args:
        return 2
    cmd = args[0]
    if cmd == "validate" and len(args) == 3:
        ok, msg = validate_file(args[1], args[2])
        if not ok:
            print(msg, file=sys.stderr)
            return 1
        return 0
    if cmd == "set-status" and len(args) in (5, 6):
        set_status(args[1], args[2], args[3], args[4], args[5] if len(args) == 6 else "")
        return 0
    if cmd == "replace" and len(args) == 3:
        try:
            os.replace(args[1], args[2])
            return 0
        except OSError as exc:
            print(str(exc), file=sys.stderr)
            return 1
    if cmd == "safe-capture" and len(args) == 5:
        return safe_capture(args[1], args[2], args[3], args[4])
    return 2


if __name__ == "__main__":
    sys.exit(main())
