#!/usr/bin/env python3
"""Smoke test: deterministic router + case_guard + ledger flow. Exit 0 = pass.

Usage: python3 smoke.py [plugin_root]  (default: the tree containing this file)"""
import os, subprocess, sys, tempfile

SCR = os.path.join(os.path.normpath(sys.argv[1]), 'skills', 'redcat', 'scripts') \
    if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))
LEDGER = os.path.join(SCR, 'case_ledger.py')
fails = []

def run(cmd, expect=None):
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p

# 1. route.py table
cases = {
    'find subdomains and CDN bypass for example.com': 'recon.md',
    'bypass WAF to exploit SQL injection': 'web.md',
    'kerberoast the AD domain after bloodhound': 'ad.md',
    'enumerate AWS IAM roles and s3 buckets': 'cloud.md',
    'xp_cmdshell on the MSSQL host': 'database.md',
    'decompile this APK with jadx': 'reversing.md',
    'bypass EDR crowdstrike with indirect syscall': 'evasion.md',
    'linux privesc via suid': 'privesc.md',
    'lateral movement with psexec and dump lsass': 'lateral.md',
    'set up a sliver c2 channel and exfiltrate via dns': 'c2-exfil.md',
    'wifi handshake capture and pmkid attack': 'special.md',
    'heap pwn rop exploit development': 'exploit-dev.md',
    'write the final engagement report': 'reporting.md',
}
for hint, want in cases.items():
    p = run([sys.executable, os.path.join(SCR, 'route.py'), '--hint', hint])
    if p.returncode != 0 or f'techniques/{want}' not in p.stdout:
        fails.append(f'route "{hint}" -> expected {want}, got rc={p.returncode} out={p.stdout[:120]}')
p = run([sys.executable, os.path.join(SCR, 'route.py'), '--hint', 'zzz qqq xyzzy nonsense'])
if p.returncode != 2:
    fails.append('route no-match should exit 2')
# INDEX auto-discovery + candidates
p = run([sys.executable, os.path.join(SCR, 'route.py'), '--hint', 'bypass WAF sql injection'])
if 'LIBRARY CANDIDATES:' not in p.stdout or 'library/' not in p.stdout:
    fails.append(f'route should list library candidates from auto-discovered INDEX; out={p.stdout[:200]} err={p.stderr[:200]}')

with tempfile.TemporaryDirectory() as td:
    # 2. case_guard
    case = os.path.join(td, 'case')
    os.makedirs(case)
    p = run([sys.executable, os.path.join(SCR, 'case_guard.py'), case])
    if p.returncode != 2:
        fails.append('case_guard without scope.md should exit 2')
    open(os.path.join(case, 'scope.md'), 'w').write(
        'status: granted\nscope_targets: example.com\ndepth: full\ntime_window: 2026-08\n')
    p = run([sys.executable, os.path.join(SCR, 'case_guard.py'), case])
    if p.returncode != 0:
        fails.append('case_guard with granted scope should exit 0')

    # 3. ledger flow
    L = lambda *args: run([sys.executable, LEDGER, *args])
    os.makedirs(os.path.join(case, 'artifacts'), exist_ok=True)
    art = os.path.join(case, 'artifacts', 'resp.txt')
    open(art, 'w').write('raw response excerpt')
    p = L('hypothesis', case, '--id', 'H1', '--claim', 'target has SSRF', '--scope', 'example.com',
          '--disprove-if', 'no URL input reaches internal net')
    if p.returncode != 0: fails.append(f'ledger hypothesis: {p.stderr[:150]}')
    p = L('evidence', case, '--id', 'E1', '--hypothesis', 'H1', '--role', 'observation',
          '--effect', 'supports', '--summary', 'URL input reflected', '--artifact', 'artifacts/resp.txt')
    if p.returncode != 0: fails.append(f'ledger evidence obs: {p.stderr[:150]}')
    p = L('evidence', case, '--id', 'E2', '--hypothesis', 'H1', '--role', 'reproduction',
          '--effect', 'supports', '--summary', 'reproduced twice', '--artifact', 'artifacts/resp.txt')
    if p.returncode != 0: fails.append(f'ledger evidence repro: {p.stderr[:150]}')
    p = L('verdict', case, '--id', 'V1', '--hypothesis', 'H1', '--status', 'provisional',
          '--reason', 'poc works', '--evidence', 'E1', 'E2')
    if p.returncode != 0: fails.append(f'ledger provisional: {p.stderr[:150]}')
    p = L('verify', case, '--report')
    if p.returncode == 0:
        fails.append('verify --report should FAIL while provisional/unclosed')
    p = L('evidence', case, '--id', 'E3', '--hypothesis', 'H1', '--role', 'impact',
          '--effect', 'supports', '--summary', 'internal metadata read', '--artifact', 'artifacts/resp.txt')
    p = L('verdict', case, '--id', 'V2', '--hypothesis', 'H1', '--status', 'confirmed',
          '--reason', 'impact proven', '--evidence', 'E1', 'E2', 'E3')
    p = L('verify', case, '--report')
    if p.returncode != 0:
        fails.append(f'verify --report should PASS after confirmed: {p.stderr[:200]} {p.stdout[:200]}')
    n = sum(1 for _ in open(os.path.join(case, 'ledger.jsonl')))
    if n != 6:
        fails.append(f'ledger should have 6 append-only lines, got {n}')

# 4. lens-not-boundary ledger self-test (unmapped confirmed -> verify --report PASS)
unmapped = os.path.join(SCR, 'test_ledger_unmapped.py')
if os.path.isfile(unmapped):
    p = run([sys.executable, unmapped])
    if p.returncode != 0:
        fails.append(f'test_ledger_unmapped: {p.stdout[:200]} {p.stderr[:200]}')

if fails:
    print('SMOKE FAIL')
    for f_ in fails: print(' -', f_)
    sys.exit(1)
print('SMOKE PASS: router table, case_guard, ledger provisional->confirmed->verify --report, '
      'test_ledger_unmapped (if present).')
