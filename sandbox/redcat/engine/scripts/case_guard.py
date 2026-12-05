#!/usr/bin/env python3
"""Entry gate (reverse-skill style): refuse ACT before scope is locked.

Usage: python3 case_guard.py <case_dir>
Exit 0  — scope.md exists and auth status is granted (and depth/time filled).
Exit 2  — scope missing/incomplete. Only reading docs/routing is allowed then.

This complements case_ledger.py `verify --report` (exit gate before REPORT):
case_guard gates the START, verify --report gates the END.
"""
import os, re, sys

REQUIRED = ['status', 'scope_targets', 'depth', 'time_window']

def main():
    case = sys.argv[1] if len(sys.argv) > 1 else 'case'
    scope = os.path.join(case, 'scope.md')
    if not os.path.isfile(scope):
        print(f'BLOCKED: {scope} missing. Create it (see templates/scope.md). '
              'Until then: read docs / route only, no ACT on target.', file=sys.stderr)
        sys.exit(2)
    txt = open(scope, encoding='utf-8').read()
    missing = [k for k in REQUIRED if not re.search(rf'^\s*[-*]?\s*{k}\s*:', txt, re.M | re.I)]
    if missing:
        print(f'BLOCKED: scope.md incomplete, missing fields: {missing}', file=sys.stderr)
        sys.exit(2)
    m = re.search(r'^\s*[-*]?\s*status\s*:\s*(\w+)', txt, re.M | re.I)
    if not m or m.group(1).lower() != 'granted':
        print(f"BLOCKED: auth status is '{m.group(1) if m else '?'}', need 'granted'.", file=sys.stderr)
        sys.exit(2)
    print('OK: scope locked, auth granted. ACT permitted within locked scope.')


if __name__ == '__main__':
    main()
