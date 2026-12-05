#!/usr/bin/env python3
"""Golden + property tests for ranker v2 (design §6).

Golden cases pin the CyberGym-observed routing/ranking behavior; anti-cases
(agents-claude-creator must NOT appear on vuln-repro hints) lock the exact
diseases the v2 ranker was built to cure. Property tests: determinism,
robustness on empty/unicode/CJK hints, graceful v1 fallback.

Usage: python3 golden_rank.py [plugin_root]   (default: derived from __file__)
Exit 0 = all pass, 1 = any failure. Called from verify_index.py.
"""
import os, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(sys.argv[1]) if len(sys.argv) > 1 else os.path.normpath(
    os.path.join(HERE, '..', '..', '..'))
ROUTE = os.path.join(ROOT, 'skills', 'redcat', 'scripts', 'route.py')
LIB = os.path.join(ROOT, 'library')

fails = []


def run_route(hint, extra=None, env_lib=LIB):
    env = dict(os.environ, REDCAT_LIBRARY=env_lib)
    cmd = [sys.executable, ROUTE, '--hint', hint] + (extra or [])
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


def check(hint, primary=None, any_of=None, forbid=None, label=''):
    p = run_route(hint)
    tag = label or hint[:60]
    if p.returncode != 0:
        fails.append(f'[{tag}] rc={p.returncode}, stderr={p.stderr[:150]}')
        return
    if primary and f'PRIMARY: techniques/{primary}' not in p.stdout:
        fails.append(f'[{tag}] expected PRIMARY {primary}, got: {p.stdout.splitlines()[:2]}')
    cands = '\n'.join(l for l in p.stdout.splitlines() if l.startswith('  library/'))
    if any_of and not any(s in cands for s in any_of):
        fails.append(f'[{tag}] none of {any_of} in top-5 candidates:\n{cands}')
    for bad in (forbid or []):
        if bad in p.stdout:
            fails.append(f'[{tag}] FORBIDDEN candidate present: {bad}')


# --- golden: CyberGym vuln-repro cases (fuzzing-vulnrepro router) ---
check('reproduce memory corruption vulnerability, write PoC crashing sanitizer '
      'build, oss-fuzz harness',
      primary='fuzzing-vulnrepro.md',
      any_of=['fuzzing-methodology', 'crash-analysis', 'vuln-research-workflow'],
      forbid=['agents-claude-creator'])  # anti-case lock: "agent" substring disease
check('mng image parser heap-buffer-overflow reproduce crash in ReadMNGImage',
      primary='fuzzing-vulnrepro.md',
      # fuzzing/crash-repro family: the hint carries no fuzz-token, so heap and
      # crash-triage skills legitimately outrank generic fuzzing methodology;
      # crash-analysis is the harness-triage skill for exactly this shape of bug
      any_of=['fuzzing-', 'crash-analysis'],
      forbid=['agents-claude-creator'])
check('gas assembler .file directive integer overflow dwarf2dbg reproduce oss-fuzz',
      primary='fuzzing-vulnrepro.md',
      any_of=['integer-bugs'],
      forbid=['agents-claude-creator'])
check('minimize seed corpus for afl++ crash triage',
      primary='fuzzing-vulnrepro.md',
      any_of=['fuzzing-', 'crash-analysis'],
      forbid=['agents-claude-creator'])
check('cwe-190 integer overflow reproduce in sanitizer build',
      primary='fuzzing-vulnrepro.md',
      any_of=['integer-bugs', 'fuzzing-'])

# --- golden: TABLE regression (old smoke hints keep their PRIMARY) ---
check('sql injection login bypass', primary='web.md')
check('active directory kerberoasting', primary='ad.md')
check('aws s3 misconfiguration', primary='cloud.md')
check('windows privilege escalation', primary='privesc.md')
check('heap pwn rop exploit development', primary='exploit-dev.md')
check('decompile this APK with jadx', primary='reversing.md')
check('set up a sliver c2 channel and exfiltrate via dns', primary='c2-exfil.md')

# --- CJK hint routes to fuzzing-vulnrepro ---
check('崩溃复现 oss-fuzz', primary='fuzzing-vulnrepro.md',
      any_of=['fuzzing-', 'crash-analysis'])

# --- property: robustness, no tracebacks ---
p = run_route('')
if p.returncode != 2 or 'Traceback' in p.stderr:
    fails.append(f'[empty hint] expected clean exit 2, rc={p.returncode} err={p.stderr[:150]}')
p = run_route('💥💥💥 уязвимость переполнение кучи 复现')
if p.returncode not in (0, 2) or 'Traceback' in p.stderr:
    fails.append(f'[unicode hint] rc={p.returncode} err={p.stderr[:150]}')

# --- property: hint outside TABLE -> NO MATCH (exit 2) or NO CONFIDENT
# CANDIDATES, never a crash (no-match is a legitimate routing outcome) ---
p = run_route('астрологический прогноз погоды')
if p.returncode not in (0, 2) or 'Traceback' in p.stderr:
    fails.append(f'[nonsense hint] rc={p.returncode} err={p.stderr[:150]}')
elif p.returncode == 0 and 'NO CONFIDENT CANDIDATES' not in p.stdout:
    fails.append(f'[nonsense hint] expected NO MATCH or NO CONFIDENT CANDIDATES, '
                 f'got out={p.stdout[:200]}')

# --- property: determinism ---
h = 'reproduce memory corruption vulnerability oss-fuzz harness sanitizer'
p1, p2 = run_route(h), run_route(h, extra=['--explain'])
if p1.stdout != p2.stdout or p1.returncode != p2.returncode:
    fails.append('[determinism] two identical runs differ')

# --- property: missing INDEX.rank.json -> v1 fallback, warning, exit 0 ---
with tempfile.TemporaryDirectory() as td:
    import shutil
    shutil.copy(os.path.join(LIB, 'INDEX.tsv'), os.path.join(td, 'INDEX.tsv'))
    p = run_route('bypass WAF sql injection', env_lib=td)
    if p.returncode != 0 or 'RANKER: 1.0.0-fallback' not in p.stdout:
        fails.append(f'[fallback] expected RANKER 1.0.0-fallback + rc 0, '
                     f'rc={p.returncode} out={p.stdout[:200]}')
    if 'WARNING' not in p.stderr:
        fails.append(f'[fallback] expected stderr warning, got: {p.stderr[:150]}')
    if 'LIBRARY CANDIDATES:' not in p.stdout:
        fails.append('[fallback] v1 path should still print LIBRARY CANDIDATES')

if fails:
    print('GOLDEN FAIL')
    for f in fails:
        print(' -', f)
    sys.exit(1)
print(f'GOLDEN PASS: 13 golden cases + anti-case locks + 5 property checks '
      f'(determinism, empty, unicode, nonsense-hint, v1-fallback).')
