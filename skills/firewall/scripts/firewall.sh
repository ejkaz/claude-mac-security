#!/usr/bin/env bash
# firewall :: read-only snapshot — LuLu rules, live connections, inbound listeners.
# No sudo, no mutations. Emits Markdown to stdout. Reads LuLu rules.plist directly
# via bin/snapshot.py (lulu-cli 0.2.0 cannot decode LuLu 4.6.0 rules.plist).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PLUGIN_BIN="$(cd "$SCRIPT_DIR/../../../bin" && pwd)"

ts()   { date "+%Y-%m-%d %H:%M:%S %Z"; }
hr()   { printf '\n## %s\n\n' "$1"; }
note() { printf '%s\n' "$1"; }
code() { printf '```\n%s\n```\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

printf '# Firewall — egress snapshot (read-only)\n\n'
printf '_Host:_ `%s`  _Run:_ %s\n' "$(scutil --get LocalHostName 2>/dev/null || hostname)" "$(ts)"

# ── LuLu presence ──────────────────────────────────────────────────────────
hr "LuLu status"
if [ -d /Applications/LuLu.app ]; then
  note "✅ LuLu.app installed."
else
  note "❌ LuLu.app not found — install: \`brew install --cask lulu\` (then approve its system extension)."
fi
if [ -r /Library/Objective-See/LuLu/rules.plist ]; then
  note "✅ LuLu rules.plist readable (decoded directly via bin/snapshot.py)."
else
  note "❌ /Library/Objective-See/LuLu/rules.plist not readable."
fi

# ── LuLu rules (read-only) ─────────────────────────────────────────────────
hr "LuLu rules (current allow/block set)"
if [ -f "$PLUGIN_BIN/snapshot.py" ]; then
  code "$(python3 -B "$PLUGIN_BIN/snapshot.py" egress 2>&1 || true)"
else
  note "_bin/snapshot.py not found — skipping rule dump._"
fi

hr "LuLu recent rules"
note "_Open LuLu, then Rules, and choose its recent view. LuLu works this out from creation dates, so the list above cannot show it._"

# ── Live connections via Netiquette (JSON) ─────────────────────────────────
hr "Live connections (Netiquette)"
NETIQ="/Applications/Netiquette.app/Contents/MacOS/Netiquette"
if [ -x "$NETIQ" ]; then
  code "$("$NETIQ" -list -names -pretty -skipApple 2>&1 || true)"
elif have Netiquette; then
  code "$(Netiquette -list -names -pretty -skipApple 2>&1 || true)"
else
  note "_Netiquette not installed (objective-see.org/products/netiquette.html) — using lsof fallback below._"
fi

# ── Built-in fallback: established outbound (no extra tools) ────────────────
hr "Established outbound (lsof fallback, deduped)"
code "$(lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | awk 'NR>1{print $1, $9}' | sort -u | head -80)"

# ── System-level egress posture ────────────────────────────────────────────
hr "Application firewall posture"
code "$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate --getstealthmode 2>/dev/null || echo 'socketfilterfw: unavailable')"

# ── Inbound exposure (no sudo) ─────────────────────────────────────────────
hr "Inbound — listening sockets (your user; non-loopback binds are the finding)"
code "$(lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1{print $1, $9}' | sort -u)"
note "_pf rules need root: run \`sudo pfctl -s info\` and \`sudo pfctl -s rules\` yourself._"

printf '\n---\n_Read-only. On LuLu 4.6+, edit rules in LuLu.app (lulu-cli 0.2.0 cannot decode LuLu 4.6 rules.plist)._\n'
