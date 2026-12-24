#!/bin/bash
# sentinel.sh — the suite's ONE scheduled job. Deterministic, zero-LLM, read-only.
# Snapshots persistence/egress/posture, diffs each against its JSON baseline,
# appends a trend-ledger line, and notifies ONLY when something was added/changed.
#
# Usage: sentinel.sh [quick|deep]
#   quick: no VirusTotal (default for the weekly run)
#   deep:  adds VT reputation to the persistence snapshot
# With no arg: quick, auto-escalating to deep on the first run of each month.
# Schedule via launchd (see bin/install-sentinel.sh).

set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:${PATH:-}"
BIN="$(cd "$(dirname "$0")" && pwd)"
DATA="${MAC_SECURITY_DATA:-$HOME/.mac-security-suite}"
mkdir -p "$DATA/snapshots" "$DATA/audits"
LEDGER="$DATA/ledger.jsonl"
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"

MODE="${1:-auto}"
if [ "$MODE" = "auto" ]; then
  MODE=quick
  # deep once a month: first run on/after the 1st whose month isn't in the ledger yet
  MONTH="$(date +%Y-%m)"
  grep -q "\"mode\": \"deep\".*\"month\": \"$MONTH\"" "$LEDGER" 2>/dev/null || MODE=deep
fi
if [ "$MODE" = "deep" ]; then
  VT_KEY="$(awk -F'"' '/^apikey/{print $2}' "$HOME/.vt.toml" 2>/dev/null)"
  export VT_KEY
fi

REPORT="$DATA/audits/sentinel_$(date +%Y%m%d_%H%M%S).md"
TOTAL_ADDED=0; TOTAL_CHANGED=0; TOTAL_REMOVED=0; TOTAL_ERRORS=0; SUMMARY=""

validate_snapshot() {
  [ -s "$1" ] || return 1
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); sys.exit(0 if isinstance(d, dict) and all(isinstance(v, dict) for v in d.values()) else 1)' "$1" 2>/dev/null
}

{
  echo "# Sentinel run — $TS (mode: $MODE)"
  for kind in persistence egress posture; do
    cand="$(mktemp "$DATA/snapshots/.$kind.json.XXXXXX")"
    err_cand="$(mktemp "$DATA/snapshots/.$kind.err.XXXXXX")"
    python3 "$BIN/snapshot.py" "$kind" > "$cand" 2>"$err_cand"
    snap_rc=$?
    fail_reason=""
    if [ "$snap_rc" -ne 0 ]; then
      fail_reason="snapshot.py exited $snap_rc"
    elif [ ! -s "$cand" ]; then
      fail_reason="snapshot.py produced empty output"
    elif ! validate_snapshot "$cand"; then
      fail_reason="snapshot.py produced incomplete or invalid JSON"
    fi
    if [ -n "$fail_reason" ]; then
      rm -f "$cand"
      {
        echo "# failed $TS ($fail_reason)"
        cat "$err_cand"
      } > "$DATA/snapshots/$kind.err"
      rm -f "$err_cand"
      echo; echo "## $kind: SNAPSHOT FAILED ($fail_reason)"; cat "$DATA/snapshots/$kind.err"
      TOTAL_ERRORS=$((TOTAL_ERRORS+1))
      SUMMARY="$SUMMARY $kind:ERR"
      continue
    fi
    mv -f "$cand" "$DATA/snapshots/$kind.json"
    mv -f "$err_cand" "$DATA/snapshots/$kind.err"
    echo
    DIFF_OUT="$(python3 "$BIN/baseline_diff.py" "$kind" 2>&1)"
    DIFF_RC=$?
    echo "$DIFF_OUT"
    HEADER="$(printf '%s\n' "$DIFF_OUT" | head -1)"
    if [ "$DIFF_RC" -gt 1 ] || ! printf '%s\n' "$HEADER" | grep -qE "^# $kind diff — [0-9]+ added / [0-9]+ changed / [0-9]+ removed$"; then
      echo "## $kind: DIFF FAILED (rc=$DIFF_RC)"
      TOTAL_ERRORS=$((TOTAL_ERRORS+1))
      SUMMARY="$SUMMARY $kind:DIFF_ERR"
      continue
    fi
    counts="$(printf '%s\n' "$HEADER" | grep -oE '[0-9]+ (added|changed|removed)' | awk '{print $1}' | tr '\n' ' ')"
    a=$(echo "$counts" | awk '{print $1+0}'); c=$(echo "$counts" | awk '{print $2+0}'); r=$(echo "$counts" | awk '{print $3+0}')
    TOTAL_ADDED=$((TOTAL_ADDED+a)); TOTAL_CHANGED=$((TOTAL_CHANGED+c)); TOTAL_REMOVED=$((TOTAL_REMOVED+r))
    SUMMARY="$SUMMARY $kind:+$a/≠$c/-$r"
  done
} > "$REPORT" 2>&1

printf '{"ts": "%s", "mode": "%s", "month": "%s", "added": %d, "changed": %d, "removed": %d, "errors": %d, "report": "%s"}\n' \
  "$TS" "$MODE" "$(date +%Y-%m)" "$TOTAL_ADDED" "$TOTAL_CHANGED" "$TOTAL_REMOVED" "$TOTAL_ERRORS" "$REPORT" >> "$LEDGER"

FINDINGS=$((TOTAL_ADDED + TOTAL_CHANGED))
if [ "$FINDINGS" -gt 0 ] || [ "$TOTAL_ERRORS" -gt 0 ]; then
  if [ "${SENTINEL_NO_NOTIFY:-0}" != "1" ]; then
    osascript -e "display notification \"$FINDINGS delta(s), $TOTAL_ERRORS error(s):$SUMMARY — review $(basename "$REPORT")\" with title \"mac-security-suite sentinel\" sound name \"Basso\"" 2>/dev/null || true
  fi
  echo "⚠️ $FINDINGS finding(s), $TOTAL_ERRORS error(s) —$SUMMARY — $REPORT"
  [ "$FINDINGS" -gt 0 ] && exit 1 || exit 2
else
  # quiet on clean: ledger line only, no notification, drop the empty report
  rm -f "$REPORT"
  echo "✅ clean —$SUMMARY"
fi
