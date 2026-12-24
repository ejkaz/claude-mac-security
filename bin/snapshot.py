#!/usr/bin/env python3
"""Canonical JSON snapshot for the mac-security-suite diff engine.

Usage: snapshot.py <persistence|egress|posture>

Emits {section: {key: detail}} on stdout — stable keys, diff-friendly details.
Set VT_KEY to include VirusTotal ratios in persistence snapshots (informational;
VT fields are excluded from diff identity since denominators drift).
Read-only: never mutates system state.
"""
import hashlib
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys

DATA = os.path.expanduser(os.environ.get("MAC_SECURITY_DATA", "~/.mac-security-suite"))
LULU_RULES_PLIST = "/Library/Objective-See/LuLu/rules.plist"
LULU_PREFS_PLIST = "/Library/Objective-See/LuLu/preferences.plist"
LULU_ACTIONS = {0: "Block", 1: "Allow"}
LULU_TYPES = {0: "default", 1: "apple", 2: "baseline", 3: "user", 4: "passive", 5: "recent"}


def run_proc(cmd, timeout=600):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as exc:
        return subprocess.CompletedProcess(cmd, 127, "", str(exc))
    except Exception as exc:
        return subprocess.CompletedProcess(cmd, 1, "", str(exc))


def run(cmd, timeout=600):
    return run_proc(cmd, timeout=timeout).stdout


def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def codesign_signer(path):
    proc = run_proc(["codesign", "-dvv", path], timeout=15)
    info = proc.stderr + "\n" + proc.stdout
    auth = ""
    team = ""
    for line in info.splitlines():
        if line.startswith("Authority=") and not auth:
            auth = line.split("=", 1)[1].strip()
        elif line.startswith("TeamIdentifier=") and not team:
            team = line.split("=", 1)[1].strip()
    if auth and auth != "(unavailable)":
        return auth
    if team and team != "not set":
        return f"Team:{team}"
    return "UNSIGNED"


def find_lulu_cli():
    found = shutil.which("lulu-cli")
    if found:
        return found
    for candidate in ("/opt/homebrew/bin/lulu-cli", "/usr/local/bin/lulu-cli"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def snap_persistence():
    kk = "/Applications/KnockKnock.app/Contents/MacOS/KnockKnock"
    if not os.path.exists(kk):
        sys.exit("KnockKnock not installed")
    cmd = [kk, "-whosthere", "-skipApple"]
    vt_key = os.environ.get("VT_KEY")
    if vt_key:
        cmd += ["-key", vt_key]
    proc = run_proc(cmd)
    if proc.returncode != 0 or not proc.stdout.strip():
        detail = (proc.stderr or proc.stdout or "").strip()
        sys.exit(f"KnockKnock failed (rc={proc.returncode}): {detail or 'empty output'}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        detail = (proc.stderr or proc.stdout[:300]).strip()
        sys.exit(f"KnockKnock output was not valid JSON ({exc}): {detail}")
    out = {}
    for cat, items in data.items():
        sec = {}
        for it in items:
            if not isinstance(it, dict):
                continue
            path = it.get("path", "?")
            sig = it.get("signature(s)")
            sig = sig if isinstance(sig, dict) else {}
            auths = sig.get("signatureAuthorities") or []
            hashes = it.get("hashes")
            sha = hashes.get("sha256", "") if isinstance(hashes, dict) else str(hashes or "")
            sec[path] = {
                "signer": auths[0] if auths else "UNSIGNED",
                "sha256": sha,
                "_vt": it.get("VT detection", ""),  # informational; excluded from diff
            }
        out[cat] = sec
    return out


def _check_lulu_profile(prefs_path):
    if not prefs_path or not os.path.exists(prefs_path):
        return
    try:
        with open(prefs_path, "rb") as fh:
            prefs = plistlib.load(fh)
    except Exception as exc:
        sys.exit(f"failed to read LuLu preferences at {prefs_path}: {exc}")
    if not isinstance(prefs, dict):
        sys.exit(f"unexpected LuLu preferences structure at {prefs_path}")
    profile = prefs.get("currentProfile")
    if profile:
        sys.exit(
            f"LuLu profile {profile!r} is active in {prefs_path}; "
            f"active rules live in that profile's rules.plist, not {LULU_RULES_PLIST}"
        )


def parse_lulu_rules(path=LULU_RULES_PLIST, prefs_path=None):
    """Read LuLu NSKeyedArchiver rules.plist directly with plistlib (read-only)."""
    _check_lulu_profile(prefs_path)
    if not os.path.exists(path):
        sys.exit(f"LuLu rules.plist not found at {path}")
    try:
        with open(path, "rb") as fh:
            pl = plistlib.load(fh)
        objs = pl["$objects"]
        if not isinstance(objs, list) or not objs:
            raise ValueError("missing or empty $objects")

        def resolve(val):
            if isinstance(val, plistlib.UID):
                if not (0 <= val.data < len(objs)):
                    raise ValueError(f"UID out of range: {val.data}")
                val = objs[val.data]
                if isinstance(val, plistlib.UID):
                    raise ValueError(f"UID loop or chained UID: {val.data}")
            return None if val == "$null" else val

        root = resolve(pl["$top"]["root"])
        if not isinstance(root, dict) or "NS.keys" not in root or "NS.objects" not in root:
            raise ValueError("unexpected NSKeyedArchiver root structure")
        keys, vals = root["NS.keys"], root["NS.objects"]
        if not isinstance(keys, list) or not isinstance(vals, list) or len(keys) != len(vals):
            raise ValueError("mismatched root NS.keys / NS.objects")

        rules = {}
        stored_count = 0
        decoded_count = 0
        for k_uid, v_uid in zip(keys, vals):
            key = resolve(k_uid)
            if not isinstance(key, str) or not key:
                raise ValueError(f"unexpected non-string rule key: {key!r}")
            entry = resolve(v_uid)
            if not isinstance(entry, dict) or "NS.keys" not in entry or "NS.objects" not in entry:
                raise ValueError(f"unexpected entry structure for {key!r}")
            e_keys, e_vals = entry["NS.keys"], entry["NS.objects"]
            if not isinstance(e_keys, list) or not isinstance(e_vals, list) or len(e_keys) != len(e_vals):
                raise ValueError(f"mismatched entry NS.keys / NS.objects for {key!r}")
            sub = dict(zip((resolve(x) for x in e_keys), (resolve(x) for x in e_vals)))
            if "rules" not in sub:
                raise ValueError(f"missing 'rules' key in entry for {key!r}")
            rules_arr = sub["rules"]
            if not isinstance(rules_arr, dict) or not isinstance(rules_arr.get("NS.objects"), list):
                raise ValueError(f"unexpected rules array structure for {key!r}")
            items = []
            stored_count += len(rules_arr["NS.objects"])
            for r_uid in rules_arr["NS.objects"]:
                r = resolve(r_uid)
                if not isinstance(r, dict):
                    raise ValueError(f"unexpected rule object type for {key!r}: {type(r).__name__}")
                raw_action = resolve(r.get("action"))
                if isinstance(raw_action, bool) or raw_action not in LULU_ACTIONS:
                    raise ValueError(f"unexpected LuLu rule action: {raw_action!r}")
                raw_type = resolve(r.get("type"))
                if isinstance(raw_type, bool) or raw_type not in LULU_TYPES:
                    raise ValueError(f"unexpected LuLu rule type: {raw_type!r}")
                raw_regex = resolve(r.get("isEndpointAddrRegex"))
                if raw_regex is not None and not isinstance(raw_regex, (bool, int)):
                    raise ValueError(f"unexpected isEndpointAddrRegex type: {type(raw_regex).__name__}")
                raw_disabled = resolve(r.get("isDisabled"))
                if raw_disabled is not None and not isinstance(raw_disabled, (bool, int)):
                    raise ValueError(f"unexpected isDisabled type: {type(raw_disabled).__name__}")
                if "endpointAddr" not in r or "endpointPort" not in r:
                    raise ValueError(f"missing endpointAddr/endpointPort for {key!r}")
                raw_addr = resolve(r["endpointAddr"])
                raw_port = resolve(r["endpointPort"])
                if raw_addr is not None and not isinstance(raw_addr, str):
                    raise ValueError(f"unexpected endpointAddr type: {type(raw_addr).__name__}")
                if raw_port is not None and not isinstance(raw_port, str):
                    raise ValueError(f"unexpected endpointPort type: {type(raw_port).__name__}")
                addr = raw_addr or "*"
                port = raw_port or "*"
                suffix = " [DISABLED]" if raw_disabled else ""
                items.append(f"{LULU_ACTIONS[raw_action]} addr={addr} port={port} ({LULU_TYPES[raw_type]}){suffix}")
                decoded_count += 1
            if items:
                rules[key] = {"rules": sorted(items)}
        if decoded_count != stored_count:
            raise ValueError(f"rule count mismatch: decoded {decoded_count} of {stored_count}")
    except SystemExit:
        raise
    except Exception as exc:
        sys.exit(f"failed to decode LuLu rules at {path}: {exc}")

    if not rules:
        sys.exit(f"LuLu rules at {path} decoded 0 rules")
    return {"lulu_rules": rules}


def snap_egress():
    return parse_lulu_rules(LULU_RULES_PLIST, prefs_path=LULU_PREFS_PLIST)


def snap_posture():
    checks = {
        "sip": run(["csrutil", "status"]).strip(),
        "gatekeeper": run(["spctl", "--status"]).strip(),
        "filevault": run(["fdesetup", "status"]).strip(),
        "app_firewall": run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).strip(),
        "stealth_mode": run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"]).strip(),
    }
    posture = {k: {"state": v} for k, v in checks.items()}

    sysext = {}
    for line in run(["systemextensionsctl", "list"]).splitlines():
        m = re.search(r"(\S+\.\S+)\s+\((\S+)\)\s+(.+?)\t\[(.+)\]", line)
        if m:
            sysext[m.group(1)] = {"state": m.group(4)}

    launchd = {}
    for d in ["/Library/LaunchDaemons", "/Library/LaunchAgents",
              os.path.expanduser("~/Library/LaunchAgents")]:
        try:
            for f in sorted(os.listdir(d)):
                if f.endswith(".plist"):
                    launchd[f"{d}/{f}"] = {"state": "present"}
        except OSError:
            pass

    priv_helpers = {}
    priv_dir = "/Library/PrivilegedHelperTools"
    try:
        for f in sorted(os.listdir(priv_dir)):
            full = f"{priv_dir}/{f}"
            if os.path.isfile(full):
                priv_helpers[full] = {
                    "signer": codesign_signer(full),
                    "sha256": sha256_file(full),
                }
    except OSError:
        pass

    shell_rc = {}
    for name in (".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile"):
        full = os.path.expanduser(f"~/{name}")
        if os.path.isfile(full):
            shell_rc[full] = {"sha256": sha256_file(full)}

    cron_proc = run_proc(["crontab", "-l"], timeout=15)
    cron_body = cron_proc.stdout.strip() if cron_proc.returncode == 0 else ""
    cron_state = (
        {"sha256": hashlib.sha256(cron_body.encode()).hexdigest()}
        if cron_body
        else {"state": "none"}
    )

    return {
        "posture": posture,
        "system_extensions": sysext,
        "launchd_files": launchd,
        "privileged_helpers": priv_helpers,
        "shell_rc": shell_rc,
        "crontab": {"user": cron_state},
    }


def main():
    kind = sys.argv[1] if len(sys.argv) > 1 else ""
    fn = {"persistence": snap_persistence, "egress": snap_egress, "posture": snap_posture}.get(kind)
    if not fn:
        sys.exit(__doc__)
    json.dump(fn(), sys.stdout, indent=1, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
