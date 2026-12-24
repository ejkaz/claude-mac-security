---
name: firewall
description: >-
  Reviews the Mac's network firewall in both directions, read-only: outbound flows and LuLu
  per-process allow/block rules (LuLu rules file, Netiquette), and inbound exposure — listening ports,
  application-firewall and stealth state, and pf packet-filter rules — diffed against a baseline;
  proposes rule changes as commands the user runs. Modes: review, rules, connections, recent,
  inbound. Use when: "what is my mac connecting to", "block this app from phoning home", "review
  my lulu rules", "is inbound traffic locked down", "what's listening on my mac", "which ports are
  open", "check my pf rules". NOT for a whole-machine monitoring or spyware sweep against a
  baseline (→ security-scan), a suspicious file, download or link click (→ malware-triage), launch
  items or autoruns (→ persistence-watch), or a Lynis/CIS hardening score and checklist (→
  harden).
---

# Firewall (egress advisor)

LuLu is the OSS per-process outbound firewall. Its rules live in
`/Library/Objective-See/LuLu/rules.plist` (NSKeyedArchiver), which `bin/snapshot.py egress`
reads directly via `plistlib` (read-only). **Netiquette** snapshots live connections as JSON.
Note: `lulu-cli` 0.2.0 cannot decode LuLu 4.6.0's `rules.plist` format; on LuLu 4.6+, read rules
via `bin/snapshot.py egress` and apply rule edits in LuLu.app.

## Preflight

```
bash ${CLAUDE_PLUGIN_ROOT}/bin/install-tools.sh   # confirms LuLu and Netiquette
```
LuLu must have been launched once and its system extension approved.

## Modes

| Invocation | What it does |
|---|---|
| `firewall` (default) | Review posture: list current rules + snapshot live egress, attribute each destination, flag anything unexpected vs `references/egress_baseline.md`. |
| `firewall rules` | `python3 ${CLAUDE_PLUGIN_ROOT}/bin/snapshot.py egress` — dump the current allow/block rule set, grouped by process. |
| `firewall connections` | `Netiquette -list -names -pretty -skipApple` → parse JSON, diff vs baseline, surface NEW listeners/flows. |
| `firewall recent` | Ask the user to open the recent view in LuLu's Rules window. LuLu works it out from creation dates; the rule list from `bin/snapshot.py egress` cannot show it. |
| `firewall inbound` | Inbound exposure: listening sockets (`lsof -iTCP -sTCP:LISTEN -nP`, `lsof -iUDP -nP`), app-firewall state (`socketfilterfw --getglobalstate --getstealthmode --getblockall --listapps`), and pf (`sudo pfctl -s info`, `sudo pfctl -s rules` — surface the command, the user runs it). Flag anything bound to `*`/`0.0.0.0` rather than `127.0.0.1`. |

## Run

```
bash ${CLAUDE_PLUGIN_ROOT}/skills/firewall/scripts/firewall.sh
```
One read-only snapshot: LuLu status + rules + recent, live connections (Netiquette, lsof
fallback), app-firewall posture, and inbound listeners. Then diff against the baseline per the procedure below.

## Procedure

1. **Snapshot live egress** (read-only, no sudo):
   ```
   Netiquette -list -names -pretty -skipApple
   ```
   Parse the JSON. For each process→remote, attribute the destination (cloud AI APIs,
   browser push, vendor telemetry, etc. — see `references/egress_baseline.md`).
2. **List current LuLu rules** (read-only):
   ```
   python3 ${CLAUDE_PLUGIN_ROOT}/bin/snapshot.py egress
   ```
3. **Diff** both against `references/egress_baseline.md`. Surface only NEW destinations /
   processes. A flow to an unrecognized IP from an unexpected process is the finding.
4. **For anything suspicious**, hand the hash/destination to the `malware-triage` skill or
   run `vt ip <addr>` for reputation.
5. **Propose** rule changes for the user to apply in LuLu.app (do NOT mutate rules yourself;
   `lulu-cli` 0.2.0 does not decode LuLu 4.6.0's `rules.plist`).

## Guardrails
- **Read before write.** Default mode never mutates rules.
- **Batch + single reload.** Never reload per-rule.
- **Attribution over alarm.** Most egress is legit vendor telemetry; name it, don't flag it.
- When confirmed-legit, append the destination to `references/egress_baseline.md` so it
  stops surfacing. See [[security-scan]] baseline pattern.

## Files
- `references/egress_baseline.md` — known-good destinations + processes (diff target).
