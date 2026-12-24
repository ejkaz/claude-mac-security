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
CURRENT_KIND=""; CURRENT_CAND=""; CURRENT_ERR=""; SNAP_PID=""; LEDGER_WRITTEN=0

# Clean up any leftover candidate files from a previous SIGKILLed run.
rm -f "$DATA/snapshots"/.*.json.* "$DATA/snapshots"/.*.err.* 2>/dev/null || true

on_interrupt() {
  sig="$1"
  rc="$2"
  if [ -n "${SNAP_PID:-}" ]; then
    kill "$SNAP_PID" 2>/dev/null || true
    wait "$SNAP_PID" 2>/dev/null || true
    SNAP_PID=""
  fi
  rm -f "${CURRENT_CAND:-}" "${CURRENT_ERR:-}" "$DATA/snapshots"/.*.json.* "$DATA/snapshots"/.*.err.* 2>/dev/null || true
  if [ -n "$CURRENT_KIND" ]; then
    printf '# failed %s (interrupted by SIG%s)\n' "$TS" "$sig" > "$DATA/snapshots/$CURRENT_KIND.err" 2>/dev/null || true
    python3 "$BIN/snapshot_io.py" set-status "$DATA" "$CURRENT_KIND" failed "$TS" "interrupted by SIG$sig" 2>/dev/null || true
  fi
  if [ "$LEDGER_WRITTEN" -eq 0 ]; then
    TOTAL_ERRORS=$((TOTAL_ERRORS+1))
    printf '{"ts": "%s", "mode": "%s", "month": "%s", "added": %d, "changed": %d, "removed": %d, "errors": %d, "interrupted": "SIG%s", "report": "%s"}\n' \
      "$TS" "$MODE" "$(date +%Y-%m)" "$TOTAL_ADDED" "$TOTAL_CHANGED" "$TOTAL_REMOVED" "$TOTAL_ERRORS" "$sig" "$REPORT" >> "$LEDGER"
    LEDGER_WRITTEN=1
  fi
  exit "$rc"
}
trap 'on_interrupt INT 130' INT
trap 'on_interrupt TERM 143' TERM

record_snap_fail() {
  kind="$1"; reason="$2"; err_src="$3"
  {
    echo "# failed $TS ($reason)"
    [ -f "$err_src" ] && cat "$err_src"
  } > "$DATA/snapshots/$kind.err"
  python3 "$BIN/snapshot_io.py" set-status "$DATA" "$kind" failed "$TS" "$reason" 2>/dev/null || true
  echo; echo "## $kind: SNAPSHOT FAILED ($reason)"; cat "$DATA/snapshots/$kind.err"
  TOTAL_ERRORS=$((TOTAL_ERRORS+1))
  SUMMARY="$SUMMARY $kind:ERR"
}

{
  echo "# Sentinel run — $TS (mode: $MODE)"
  for kind in persistence egress posture; do
    CURRENT_KIND="$kind"
    python3 "$BIN/snapshot_io.py" set-status "$DATA" "$kind" started "$TS" "in progress" 2>/dev/null || true
    cand="$(mktemp "$DATA/snapshots/.$kind.json.XXXXXX")"
    err_cand="$(mktemp "$DATA/snapshots/.$kind.err.XXXXXX")"
    CURRENT_CAND="$cand"; CURRENT_ERR="$err_cand"
    python3 "$BIN/snapshot.py" "$kind" > "$cand" 2>"$err_cand" &
    SNAP_PID=$!
    wait "$SNAP_PID"
    snap_rc=$?
    SNAP_PID=""
    fail_reason=""
    if [ "$snap_rc" -ne 0 ]; then
      fail_reason="snapshot.py exited $snap_rc"
    elif ! val_msg="$(python3 "$BIN/snapshot_io.py" validate "$kind" "$cand" 2>&1)"; then
      fail_reason="snapshot.py produced invalid snapshot (${val_msg:-invalid})"
    fi
    if [ -n "$fail_reason" ]; then
      rm -f "$cand"
      record_snap_fail "$kind" "$fail_reason" "$err_cand"
      rm -f "$err_cand"
      CURRENT_CAND=""; CURRENT_ERR=""; CURRENT_KIND=""
      continue
    fi
    if ! python3 "$BIN/snapshot_io.py" replace "$cand" "$DATA/snapshots/$kind.json" 2>>"$err_cand"; then
      rm -f "$cand"
      record_snap_fail "$kind" "failed to replace $kind.json" "$err_cand"
      rm -f "$err_cand"
      CURRENT_CAND=""; CURRENT_ERR=""; CURRENT_KIND=""
      continue
    fi
    mv -f "$err_cand" "$DATA/snapshots/$kind.err" 2>/dev/null || rm -f "$err_cand"
    python3 "$BIN/snapshot_io.py" set-status "$DATA" "$kind" ok "$TS" 2>/dev/null || true
    CURRENT_CAND=""; CURRENT_ERR=""; CURRENT_KIND=""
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
LEDGER_WRITTEN=1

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
