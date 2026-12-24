#!/usr/bin/env python3
"""Tests for direct NSKeyedArchiver LuLu rules.plist parsing in bin/snapshot.py (P7B).

All fixtures are synthetic and hand-built; no real rules, app names, or paths.
"""
import importlib.util
import os
import plistlib
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
BIN = REPO / "bin"


def load_snapshot_module():
    spec = importlib.util.spec_from_file_location("snapshot_lulu_mod", BIN / "snapshot.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_keyed_archive(entries: dict[str, list[dict]]) -> bytes:
    """Build a synthetic NSKeyedArchiver binary plist matching LuLu's rules.plist layout."""
    objs: list = ["$null"]

    def add(obj) -> plistlib.UID:
        idx = len(objs)
        objs.append(obj)
        return plistlib.UID(idx)

    top_keys, top_vals = [], []
    for key, rules in entries.items():
        top_keys.append(add(key))
        rule_uids = []
        for r in rules:
            r_dict = {
                "action": r["action"],
                "type": r["type"],
                "endpointAddr": add(r["endpointAddr"]) if r.get("endpointAddr") is not None else plistlib.UID(0),
                "endpointPort": add(r["endpointPort"]) if r.get("endpointPort") is not None else plistlib.UID(0),
                "isEndpointAddrRegex": r["isEndpointAddrRegex"],
                "uuid": add(r.get("uuid", "00000000-0000-0000-0000-000000000001")),
            }
            rule_uids.append(add(r_dict))
        rules_arr_uid = add({"NS.objects": rule_uids})
        entry_uid = add({"NS.keys": [add("rules")], "NS.objects": [rules_arr_uid]})
        top_vals.append(entry_uid)

    root_uid = add({"NS.keys": top_keys, "NS.objects": top_vals})
    archive = {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": root_uid},
        "$objects": objs,
    }
    return plistlib.dumps(archive, fmt=plistlib.FMT_BINARY)


class TestLuLuPlistReader(unittest.TestCase):
    def test_reads_both_bool_and_int_regex_flags_and_formats_like_lulu_cli(self):
        mod = load_snapshot_module()
        data = build_keyed_archive({
            "com.example.alpha": [
                {"action": 1, "type": 3, "endpointAddr": "example.test", "endpointPort": "443", "isEndpointAddrRegex": 0},
                {"action": 0, "type": 2, "endpointAddr": "*", "endpointPort": "*", "isEndpointAddrRegex": False},
            ],
            "/usr/local/bin/example-tool": [
                {"action": 1, "type": 1, "endpointAddr": "198.51.100.1", "endpointPort": "80", "isEndpointAddrRegex": True},
                {"action": 0, "type": 0, "endpointAddr": None, "endpointPort": None, "isEndpointAddrRegex": 1},
            ],
        })
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rules.plist"
            p.write_bytes(data)
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(p)):
                res = mod.snap_egress()
        self.assertEqual(res, {
            "lulu_rules": {
                "com.example.alpha": {
                    "rules": [
                        "Allow addr=example.test port=443 (user)",
                        "Block addr=* port=* (baseline)",
                    ]
                },
                "/usr/local/bin/example-tool": {
                    "rules": [
                        "Allow addr=198.51.100.1 port=80 (apple)",
                        "Block addr=* port=* (default)",
                    ]
                },
            }
        })

    def test_missing_or_corrupt_or_empty_rules_plist_fails_closed(self):
        mod = load_snapshot_module()
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "missing.plist"
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(missing)):
                with self.assertRaises(SystemExit):
                    mod.snap_egress()

            corrupt = Path(td) / "corrupt.plist"
            corrupt.write_bytes(b"not a plist")
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(corrupt)):
                with self.assertRaises(SystemExit):
                    mod.snap_egress()

            empty = Path(td) / "empty.plist"
            empty.write_bytes(build_keyed_archive({}))
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(empty)):
                with self.assertRaises(SystemExit):
                    mod.snap_egress()


if __name__ == "__main__":
    unittest.main(verbosity=2)
