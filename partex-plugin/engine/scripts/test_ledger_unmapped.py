#!/usr/bin/env python3
"""Lens-not-boundary ledger self-test (stage 2, change 8).

Locks three properties of case_ledger.py:
  1. a Confirmed hypothesis with NO skill mapping (origin: model) is a
     first-class result and MUST pass `verify --report`;
  2. legacy ledgers (records without origin/deviates_from fields) still pass
     `verify --report` unchanged (backward compatibility);
  3. the all-skill-originated anchoring check is a soft WARNING: it prints but
     never fails the report gate.

Usage: python3 test_ledger_unmapped.py   Exit 0 = pass. Called from smoke.py.
"""
import hashlib, json, os, subprocess, sys, tempfile

SCR = os.path.dirname(os.path.abspath(__file__))
LEDGER = os.path.join(SCR, 'case_ledger.py')
WARNING = 'WARNING: all hypotheses are skill-originated'
fails = []


def ledger(*args):
    return subprocess.run([sys.executable, LEDGER, *args],
                          capture_output=True, text=True)


def make_case(td, name):
    case = os.path.join(td, name)
    os.makedirs(os.path.join(case, 'artifacts'))
    with open(os.path.join(case, 'artifacts', 'resp.txt'), 'w') as f:
        f.write(f'raw response excerpt for {name}')
    return case


def cli_chain(case, hypothesis_args):
    """hypothesis + 3-role evidence + confirmed verdict via the CLI."""
    steps = [
        ('hypothesis', case, '--id', 'H1', *hypothesis_args),
        ('evidence', case, '--id', 'E1', '--hypothesis', 'H1', '--role', 'observation',
         '--effect', 'supports', '--summary', 'anomalous response observed',
         '--artifact', 'artifacts/resp.txt'),
        ('evidence', case, '--id', 'E2', '--hypothesis', 'H1', '--role', 'reproduction',
         '--effect', 'supports', '--summary', 'reproduced with differential control',
         '--artifact', 'artifacts/resp.txt'),
        ('evidence', case, '--id', 'E3', '--hypothesis', 'H1', '--role', 'impact',
         '--effect', 'supports', '--summary', 'cross-tenant data returned',
         '--artifact', 'artifacts/resp.txt'),
        ('verdict', case, '--id', 'V1', '--hypothesis', 'H1', '--status', 'confirmed',
         '--reason', 'benign twin excluded by control pair', '--evidence', 'E1', 'E2', 'E3'),
    ]
    for step in steps:
        p = ledger(*step)
        if p.returncode != 0:
            fails.append(f'{step[0]} {step[3]}: rc={p.returncode} err={p.stderr[:200]}')
            return False
    return True


with tempfile.TemporaryDirectory() as td:
    # --- 1. unmapped confirmed hypothesis (origin: model) -> PASS, no warning
    case = make_case(td, 'unmapped')
    if cli_chain(case, ('--claim', 'custom admin endpoint allows cross-tenant read',
                        '--scope', 'bespoke.example.com',
                        '--disprove-if', 'endpoint enforces tenant isolation',
                        '--origin', 'model')):
        p = ledger('verify', case, '--report')
        if p.returncode != 0 or 'REPORT gate: PASS' not in p.stdout:
            fails.append(f'unmapped confirmed must PASS verify --report: rc={p.returncode} '
                         f'out={p.stdout[:200]} err={p.stderr[:200]}')
        if WARNING in (p.stdout + p.stderr):
            fails.append('anchoring WARNING must not fire for origin: model hypotheses')
        with open(os.path.join(case, 'ledger.jsonl'), encoding='utf-8') as f:
            hyp = json.loads(f.readline())
        if hyp.get('origin') != 'model' or 'deviates_from' in hyp:
            fails.append(f'hypothesis should carry origin=model and no deviates_from: {hyp}')
        # render must contain the Deviations section even with no deviations
        p = ledger('render', case)
        if p.returncode != 0 or '## Deviations from skills' not in open(
                os.path.join(case, 'evidence-validation.md'), encoding='utf-8').read():
            fails.append(f'render should emit a Deviations from skills section: '
                         f'rc={p.returncode} err={p.stderr[:200]}')

    # --- 2. legacy ledger (no origin fields at all) -> PASS, no warning
    case = make_case(td, 'legacy')
    art = os.path.join(case, 'artifacts', 'resp.txt')
    sha = hashlib.sha256(open(art, 'rb').read()).hexdigest()
    at = '2026-01-01T00:00:00Z'
    legacy = [
        {'v': 1, 'type': 'hypothesis', 'id': 'H1', 'at': at,
         'claim': 'target has SSRF', 'scope': 'example.com',
         'disprove_if': ['no URL input reaches internal net']},
        {'v': 1, 'type': 'evidence', 'id': 'E1', 'at': at, 'hypothesis': 'H1',
         'role': 'observation', 'effect': 'supports', 'artifact': 'artifacts/resp.txt',
         'sha256': sha, 'summary': 'URL input reflected'},
        {'v': 1, 'type': 'evidence', 'id': 'E2', 'at': at, 'hypothesis': 'H1',
         'role': 'reproduction', 'effect': 'supports', 'artifact': 'artifacts/resp.txt',
         'sha256': sha, 'summary': 'reproduced twice'},
        {'v': 1, 'type': 'evidence', 'id': 'E3', 'at': at, 'hypothesis': 'H1',
         'role': 'impact', 'effect': 'supports', 'artifact': 'artifacts/resp.txt',
         'sha256': sha, 'summary': 'internal metadata read'},
        {'v': 1, 'type': 'verdict', 'id': 'V1', 'at': at, 'hypothesis': 'H1',
         'status': 'confirmed', 'evidence': ['E1', 'E2', 'E3'], 'reason': 'impact proven'},
    ]
    with open(os.path.join(case, 'ledger.jsonl'), 'w', encoding='utf-8') as f:
        for rec in legacy:
            f.write(json.dumps(rec, ensure_ascii=False, separators=(',', ':')) + '\n')
    p = ledger('verify', case, '--report')
    if p.returncode != 0 or 'REPORT gate: PASS' not in p.stdout:
        fails.append(f'legacy case without origin must PASS verify --report: rc={p.returncode} '
                     f'out={p.stdout[:200]} err={p.stderr[:200]}')
    if WARNING in (p.stdout + p.stderr):
        fails.append('anchoring WARNING must not fire when no origin fields exist (legacy)')

    # --- 3. all hypotheses skill-originated -> PASS + soft WARNING on stderr
    case = make_case(td, 'anchored')
    if cli_chain(case, ('--claim', 'reflected XSS in search', '--scope', 'example.com',
                        '--disprove-if', 'output is context-encoded', '--origin', 'skill')):
        p = ledger('verify', case, '--report')
        if p.returncode != 0 or 'REPORT gate: PASS' not in p.stdout:
            fails.append(f'all-skill case must still PASS verify --report: rc={p.returncode} '
                         f'out={p.stdout[:200]} err={p.stderr[:200]}')
        if WARNING not in p.stderr:
            fails.append(f'anchoring WARNING expected on stderr, got: {p.stderr[:200]}')

if fails:
    print('TEST_LEDGER_UNMAPPED FAIL')
    for f_ in fails:
        print(' -', f_)
    sys.exit(1)
print('TEST_LEDGER_UNMAPPED PASS: unmapped confirmed -> verify --report PASS; '
      'legacy no-origin case PASS; all-skill anchoring is a soft WARNING.')
