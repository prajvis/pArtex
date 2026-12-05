#!/usr/bin/env bash
#
# ax-budget-guard.sh — MANDATORY preflight cost guard for Ax fleet scans.
#
# Run this BEFORE every `ax fleet` (deploy) and BEFORE every `ax scan`.
# It refuses runaway fleet sizes and any scan whose projected compute cost
# exceeds the per-scan ceiling (default $50). Exit code 0 = safe to proceed,
# non-zero = ABORT (do not deploy / do not scan).
#
# Projected cost model (worst case):
#   projected_usd = instances * hourly_rate_usd * max_runtime_hours
#
# Cost is driven by: how many instances, how much each costs per hour, and how
# long they stay alive. The guard assumes the WHOLE fleet runs for the entire
# max_runtime window — pessimistic on purpose so reality lands under budget.
#
# Usage:
#   ax-budget-guard.sh -n <instances> (-r <hourly_usd> | -M <monthly_usd>) -t <max_hours> [-b <budget>]
#
# Pick ONE rate source:
#   -r <hourly_usd>   per-instance price per HOUR
#   -M <monthly_usd>  per-instance price per MONTH — exactly the "$/M" column from
#                     `ax ls`. The guard converts it: hourly = monthly / 730.
#
# Examples:
#   ax-budget-guard.sh -n 10 -r 0.018 -t 6          # 10 boxes, $0.018/hr each, 6h cap
#   ax-budget-guard.sh -n 10 -M 13.14 -t 6          # same, using the $/M from `ax ls`
#   ax-budget-guard.sh -n 25 -r 0.06  -t 4 -b 50    # explicit $50 cap
#
# Env overrides (hard ceilings — the script will not exceed these):
#   AX_MAX_BUDGET_USD   per-scan compute ceiling (default 50)
#   AX_MAX_INSTANCES    fleet-size ceiling       (default 25)
#
set -euo pipefail

MAX_BUDGET_USD="${AX_MAX_BUDGET_USD:-50}"
MAX_INSTANCES="${AX_MAX_INSTANCES:-25}"

instances=""
rate=""
monthly=""
hours=""
budget="$MAX_BUDGET_USD"

usage() {
  sed -n '3,34p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

while getopts ":n:r:M:t:b:h" opt; do
  case "$opt" in
    n) instances="$OPTARG" ;;
    r) rate="$OPTARG" ;;
    M) monthly="$OPTARG" ;;
    t) hours="$OPTARG" ;;
    b) budget="$OPTARG" ;;
    h) usage ;;
    *) echo "ABORT: unknown flag -$OPTARG" >&2; usage ;;
  esac
done

# Numeric validation helpers (integers for -n, positive decimals for the rest).
is_posint()  { [[ "$1" =~ ^[0-9]+$ ]] && [ "$1" -gt 0 ]; }
is_posnum()  { [[ "$1" =~ ^[0-9]+([.][0-9]+)?$ ]] && awk "BEGIN{exit !($1 > 0)}"; }

# Resolve the hourly rate from either -r (hourly) or -M (monthly from `ax ls`).
if [ -n "$rate" ] && [ -n "$monthly" ]; then
  echo "ABORT: pass only ONE of -r (hourly) or -M (monthly), not both." >&2; usage
fi
if [ -n "$monthly" ]; then
  is_posnum "$monthly" || { echo "ABORT: -M must be a positive number (got '$monthly')." >&2; exit 3; }
  rate="$(awk "BEGIN{printf \"%.6f\", $monthly / 730}")"
fi

[ -z "$instances" ] || [ -z "$rate" ] || [ -z "$hours" ] && {
  echo "ABORT: need -n <instances>, a rate (-r hourly OR -M monthly), and -t <max_hours>." >&2
  usage
}

is_posint "$instances" || { echo "ABORT: -n must be a positive integer (got '$instances')." >&2; exit 3; }
is_posnum "$rate"      || { echo "ABORT: rate must be a positive number (got '$rate')." >&2; exit 3; }
is_posnum "$hours"     || { echo "ABORT: -t must be a positive number (got '$hours')." >&2; exit 3; }
is_posnum "$budget"    || { echo "ABORT: -b must be a positive number (got '$budget')." >&2; exit 3; }

# Clamp budget to the hard ceiling — a caller cannot raise it above AX_MAX_BUDGET_USD.
if awk "BEGIN{exit !($budget > $MAX_BUDGET_USD)}"; then
  echo "NOTE: requested budget \$$budget exceeds hard ceiling \$$MAX_BUDGET_USD — clamping to \$$MAX_BUDGET_USD." >&2
  budget="$MAX_BUDGET_USD"
fi

projected="$(awk "BEGIN{printf \"%.2f\", $instances * $rate * $hours}")"

echo "─────────────────────────────────────────────"
echo " Ax fleet cost preflight"
echo "─────────────────────────────────────────────"
printf "  instances        : %s\n" "$instances"
printf "  hourly rate (ea) : \$%s\n" "$rate"
printf "  max runtime (h)  : %s\n" "$hours"
printf "  projected cost   : \$%s   (instances x rate x hours)\n" "$projected"
printf "  budget ceiling   : \$%s\n" "$budget"
printf "  instance ceiling : %s\n" "$MAX_INSTANCES"
echo "─────────────────────────────────────────────"

fail=0

# Guard 1: fleet-size hard cap.
if [ "$instances" -gt "$MAX_INSTANCES" ]; then
  echo "FAIL: $instances instances exceeds hard cap of $MAX_INSTANCES. Reduce -n or raise AX_MAX_INSTANCES deliberately." >&2
  fail=1
fi

# Guard 2: projected cost vs budget.
if awk "BEGIN{exit !($projected > $budget)}"; then
  # Largest instance count that still fits the budget at this rate/runtime.
  safe_n="$(awk "BEGIN{n=int($budget / ($rate * $hours)); if (n<0) n=0; print n}")"
  echo "FAIL: projected \$$projected exceeds budget \$$budget." >&2
  echo "      Stay under budget by one of:" >&2
  echo "        • drop to <= $safe_n instances (same rate/runtime), or" >&2
  echo "        • shorten -t max runtime, or" >&2
  echo "        • choose a cheaper instance size (lower -r)." >&2
  fail=1
fi

if [ "$fail" -ne 0 ]; then
  echo "RESULT: ABORT — do NOT run \`ax fleet\` / \`ax scan\` with these parameters." >&2
  exit 1
fi

echo "RESULT: PASS — within budget and instance cap. Safe to proceed."
echo "Reminder: always teardown — \`ax rm '<prefix>*' -f\`, then verify with \`ax ls\`."
exit 0
