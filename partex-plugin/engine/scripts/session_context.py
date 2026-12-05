#!/usr/bin/env python3
"""SessionStart hook: inject case blackboard if a case exists in CWD.

Looks for ./case/ledger.jsonl under the current working directory; if found,
prints the blackboard (confirmed facts / provisional / active / deferred /
integrity errors) via case_ledger.py context. Silent no-op otherwise.
"""
import os, subprocess, sys

case = os.path.join(os.getcwd(), 'case')
ledger = os.path.join(case, 'ledger.jsonl')
if os.path.isfile(ledger):
    cli = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'case_ledger.py')
    try:
        out = subprocess.run([sys.executable, cli, 'context', case],
                             capture_output=True, text=True, timeout=30)
        if out.returncode == 0 and out.stdout.strip():
            print(out.stdout)
    except Exception:
        pass
