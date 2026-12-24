#!/usr/bin/env python3
"""Tests for direct NSKeyedArchiver LuLu rules.plist parsing in bin/snapshot.py (P7B).

All fixtures are synthetic and hand-built; no real rules, app names, or paths.
"""
import importlib.util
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


def build_keyed_archive(entries: dict[str, list[dict]]) -> dict:
    """Build a synthetic NSKeyedArchiver plist dict matching LuLu's rules.plist layout."""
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
                "isEndpointAddrRegex": r.get("isEndpointAddrRegex", 0),
                "isDisabled": r["isDisabled"] if "isDisabled" in r else plistlib.UID(0),
                "uuid": add(r.get("uuid", "00000000-0000-0000-0000-000000000001")),
            }
            rule_uids.append(add(r_dict))
        rules_arr_uid = add({"NS.objects": rule_uids})
        entry_uid = add({"NS.keys": [add("rules")], "NS.objects": [rules_arr_uid]})
        top_vals.append(entry_uid)

    root_uid = add({"NS.keys": top_keys, "NS.objects": top_vals})
    return {
        "$version": 100000,
        "$archiver": "NSKeyedArchiver",
        "$top": {"root": root_uid},
        "$objects": objs,
    }


def dump_archive(archive: dict) -> bytes:
    return plistlib.dumps(archive, fmt=plistlib.FMT_BINARY)


GOOD_RULE = {"action": 1, "type": 3, "endpointAddr": "example.test", "endpointPort": "443", "isEndpointAddrRegex": 0}


class TestLuLuPlistReader(unittest.TestCase):
    def _run_with(self, mod, archive_bytes: bytes, prefs: dict | None = None):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "rules.plist"
            p.write_bytes(archive_bytes)
            prefs_p = Path(td) / "preferences.plist"
            if prefs is not None:
                prefs_p.write_bytes(plistlib.dumps(prefs))
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(p)), \
                 mock.patch.object(mod, "LULU_PREFS_PLIST", str(prefs_p), create=True):
                return mod.snap_egress()

    def test_reads_all_six_rule_types_both_regex_types_and_disabled_mark(self):
        mod = load_snapshot_module()
        archive = build_keyed_archive({
            "com.example.alpha": [
                {"action": 1, "type": 3, "endpointAddr": "example.test", "endpointPort": "443", "isEndpointAddrRegex": 0},
                {"action": 0, "type": 2, "endpointAddr": "*", "endpointPort": "*", "isEndpointAddrRegex": False, "isDisabled": 1},
                {"action": 1, "type": 4, "endpointAddr": "passive.test", "endpointPort": "443", "isEndpointAddrRegex": 0},
                {"action": 1, "type": 5, "endpointAddr": "recent.test", "endpointPort": "80", "isEndpointAddrRegex": 0, "isDisabled": True},
            ],
            "/usr/local/bin/example-tool": [
                {"action": 1, "type": 1, "endpointAddr": "198.51.100.1", "endpointPort": "80", "isEndpointAddrRegex": True, "isDisabled": 0},
                {"action": 0, "type": 0, "endpointAddr": None, "endpointPort": None, "isEndpointAddrRegex": 1, "isDisabled": False},
            ],
        })
        res = self._run_with(mod, dump_archive(archive))
        self.assertEqual(res, {
            "lulu_rules": {
                "com.example.alpha": {
                    "rules": [
                        "Allow addr=example.test port=443 (user)",
                        "Allow addr=passive.test port=443 (passive)",
                        "Allow addr=recent.test port=80 (recent) [DISABLED]",
                        "Block addr=* port=* (baseline) [DISABLED]",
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
            prefs_p = Path(td) / "preferences.plist"
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(missing)), \
                 mock.patch.object(mod, "LULU_PREFS_PLIST", str(prefs_p), create=True):
                with self.assertRaises(SystemExit):
                    mod.snap_egress()

            corrupt = Path(td) / "corrupt.plist"
            corrupt.write_bytes(b"not a plist")
            with mock.patch.object(mod, "LULU_RULES_PLIST", str(corrupt)), \
                 mock.patch.object(mod, "LULU_PREFS_PLIST", str(prefs_p), create=True):
                with self.assertRaises(SystemExit):
                    mod.snap_egress()

            with self.assertRaises(SystemExit):
                self._run_with(mod, dump_archive(build_keyed_archive({})))

    def test_active_lulu_profile_fails_with_clear_message(self):
        mod = load_snapshot_module()
        archive = dump_archive(build_keyed_archive({"com.example.alpha": [GOOD_RULE]}))
        with self.assertRaises(SystemExit) as cm:
            self._run_with(mod, archive, prefs={"currentProfile": "work"})
        self.assertIn("profile", str(cm.exception).lower())

    def test_all_damaged_structures_and_unknown_enums_fail_instead_of_partial(self):
        mod = load_snapshot_module()

        def mutate_and_expect_fail(label: str, mutator, expect_text: str = "") -> None:
            with self.subTest(case=label):
                arch = build_keyed_archive({"com.example.good": [GOOD_RULE], "com.example.bad": [GOOD_RULE]})
                mutator(arch)
                with self.assertRaises(SystemExit) as cm:
                    self._run_with(mod, dump_archive(arch))
                if expect_text:
                    self.assertIn(expect_text, str(cm.exception))

        def _root(a):
            return a["$objects"][a["$top"]["root"].data]

        def _bad_entry(a):
            return a["$objects"][_root(a)["NS.objects"][1].data]

        def _bad_rules_arr(a):
            return a["$objects"][_bad_entry(a)["NS.objects"][0].data]

        def _bad_rule(a):
            return a["$objects"][_bad_rules_arr(a)["NS.objects"][0].data]

        mutate_and_expect_fail("unknown_action", lambda a: _bad_rule(a).__setitem__("action", 9), "action")
        mutate_and_expect_fail("unknown_type", lambda a: _bad_rule(a).__setitem__("type", 6), "type")
        mutate_and_expect_fail("bad_disabled_type", lambda a: _bad_rule(a).__setitem__("isDisabled", "yes"))
        mutate_and_expect_fail("missing_endpoint_addr", lambda a: _bad_rule(a).pop("endpointAddr"))
        mutate_and_expect_fail("dict_endpoint_addr", lambda a: _bad_rule(a).__setitem__("endpointAddr", {"x": 1}))
        mutate_and_expect_fail("missing_endpoint_port", lambda a: _bad_rule(a).pop("endpointPort"))
        mutate_and_expect_fail("root_length_mismatch", lambda a: _root(a)["NS.objects"].pop())
        mutate_and_expect_fail("key_not_string", lambda a: a["$objects"].__setitem__(_root(a)["NS.keys"][1].data, 42))
        mutate_and_expect_fail("entry_wrong_class", lambda a: a["$objects"].__setitem__(_root(a)["NS.objects"][1].data, "not-dict"))
        mutate_and_expect_fail("entry_len_mismatch", lambda a: _bad_entry(a)["NS.objects"].append(plistlib.UID(0)))
        mutate_and_expect_fail("rules_key_renamed", lambda a: a["$objects"].__setitem__(_bad_entry(a)["NS.keys"][0].data, "rules_v2"))
        mutate_and_expect_fail("rules_array_renamed", lambda a: _bad_rules_arr(a).__setitem__("NS.items", _bad_rules_arr(a).pop("NS.objects")))
        mutate_and_expect_fail("rule_wrong_class", lambda a: a["$objects"].__setitem__(_bad_rules_arr(a)["NS.objects"][0].data, "not-rule"))
        mutate_and_expect_fail("uid_loop_on_rule", lambda a: a["$objects"].__setitem__(
            _bad_rules_arr(a)["NS.objects"][0].data, _bad_rules_arr(a)["NS.objects"][0]
        ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
