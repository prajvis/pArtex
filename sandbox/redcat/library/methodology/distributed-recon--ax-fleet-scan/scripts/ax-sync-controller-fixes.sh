#!/usr/bin/env bash
#
# ax-sync-controller-fixes.sh
#
# Re-applies OpenHunt's controller-side ax fixes that `ax update` reverts
# (because it re-clones upstream attacksurge/ax). Idempotent — safe to run
# any number of times, and after every `ax update`.
#
# Fixes applied:
#   1. Sync the pipe-free, scheme-robust ffuf module (ax/modules/ffuf.json)
#      to ~/.axiom/modules/ffuf.json.
#   2. Patch add_extra_args() in ~/.axiom/interact/axiom-scan so extra CLI
#      args passed to `ax scan` are appended at the END of one-shot module
#      commands instead of being spliced on a literal `|` (which corrupts a
#      `case $t in http://*|https://*)` scheme guard and silently 0-results).
#      See references/modules.md "Gotcha: extra-arg injection vs literal |".
#
set -euo pipefail

AXIOM_PATH="${AXIOM_PATH:-$HOME/.axiom}"
SCAN="$AXIOM_PATH/interact/axiom-scan"
MODULES_DIR="$AXIOM_PATH/modules"

# Repo root = two levels up from this script's skill dir (.../skills/ax-fleet-scan/scripts)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Walk up to the OpenHunt repo root (dir that contains ax/modules/ffuf.json)
REPO_ROOT="$SCRIPT_DIR"
while [[ "$REPO_ROOT" != "/" && ! -f "$REPO_ROOT/ax/modules/ffuf.json" ]]; do
  REPO_ROOT="$(dirname "$REPO_ROOT")"
done
SRC_FFUF="$REPO_ROOT/ax/modules/ffuf.json"

fail() { echo "ERROR: $*" >&2; exit 1; }

# ---------------------------------------------------------------------------
# 1. Sync ffuf module
# ---------------------------------------------------------------------------
[[ -f "$SRC_FFUF" ]] || fail "source ffuf module not found at $SRC_FFUF"
[[ -d "$MODULES_DIR" ]] || fail "controller modules dir not found at $MODULES_DIR (is ax installed?)"

if cmp -s "$SRC_FFUF" "$MODULES_DIR/ffuf.json" 2>/dev/null; then
  echo "[ffuf module] already in sync."
else
  cp "$SRC_FFUF" "$MODULES_DIR/ffuf.json"
  echo "[ffuf module] synced -> $MODULES_DIR/ffuf.json"
fi

# ---------------------------------------------------------------------------
# 2. Patch add_extra_args() one-shot early-return
# ---------------------------------------------------------------------------
[[ -f "$SCAN" ]] || fail "axiom-scan not found at $SCAN"

MARKER='One-shot modules (per-target, run via interlace) may contain a literal'
if grep -qF "$MARKER" "$SCAN"; then
  echo "[axiom-scan] add_extra_args one-shot patch already present."
else
  cp "$SCAN" "$SCAN.pre-oneshot-extraargs-bak"
  echo "[axiom-scan] backed up -> $SCAN.pre-oneshot-extraargs-bak"

  # Insert the early-return block immediately after the args_set init line
  # inside add_extra_args(). Anchored on the line:  args_set="false"
  python3 - "$SCAN" <<'PY'
import sys, re
path = sys.argv[1]
src = open(path).read()

block = (
    '    args_set="false"\n'
    '\n'
    '    # One-shot modules (per-target, run via interlace) may contain a literal \'|\'\n'
    '    # that is NOT a shell pipeline separator -- e.g. a \'case $t in http://*|https://*)\'\n'
    '    # scheme guard, or a \'|\' inside a regex/quoted string. The pipe-splitting logic\n'
    '    # below assumes a \'tool ... | cat | tee\' pipeline and would splice extra args into\n'
    '    # the middle of such a command, producing a shell parse error and a silent 0-result\n'
    '    # run. For one-shot commands there is no pipeline to step over, so just append the\n'
    '    # extra args at the end (after the tool\'s own flags) and return.\n'
    '    if [[ "$command" == *"_target_"* ]] || [[ "$command" == *"_safe-target_"* ]] || [[ "$command" == *"_cleantarget_"* ]]; then\n'
    '        echo "$command $args"\n'
    '        return\n'
    '    fi\n'
)

# Replace the first occurrence of the bare init line inside add_extra_args.
needle = '    args_set="false"\n'
idx = src.find('add_extra_args() {')
if idx == -1:
    sys.exit("add_extra_args() not found")
pos = src.find(needle, idx)
if pos == -1:
    sys.exit('args_set="false" anchor not found')
src = src[:pos] + block + src[pos + len(needle):]
open(path, 'w').write(src)
print('[axiom-scan] add_extra_args one-shot patch applied.')
PY

  bash -n "$SCAN" || fail "patched axiom-scan failed syntax check"
  echo "[axiom-scan] syntax OK."
fi

echo "Done. Controller fixes are in sync."
