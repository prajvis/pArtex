#!/usr/bin/env python3
"""Routing-coherence verifier (reverse-skill verify-routing-coherence style).

Usage: python3 verify_index.py [plugin_root]  (default: derived from __file__)

Checks, from the plugin root:
  1. every INDEX.tsv row -> library/<collection_dir>/SKILL.md exists (case-insensitive)
  2. every library dir (2 levels) appears in INDEX.tsv
  3. every router used in INDEX.tsv exists in skills/redcat/techniques/
  4. every technique file in techniques/ is mentioned in SKILL.md
  5. route.py TABLE router names == techniques/ files
  6. every technique file has a library ("Deep echelon" pointer section
     and the resilience phrase
  7. scripts/data/synonyms.tsv: term in at most one group, <=6 terms per
     group, <=100 groups; domain_tokens.txt: no duplicates, <=200 entries
  8. scripts/data/adjacency.tsv: symmetric, <=4 neighbors per router, all
     routers exist in techniques/
  9. library/INDEX.rank.json freshness: rebuild to temp, compare
     index_sha256 and ranker_version (catches "INDEX edited, stats stale")
 10. golden_rank.py passes (golden + property tests of ranker v2)
Exit 0 when all pass, 1 otherwise.
"""
import csv, os, re, subprocess, sys, tempfile

ROOT = os.path.normpath(sys.argv[1]) if len(sys.argv) > 1 else os.path.normpath(
    os.path.join(os.path.dirname(__file__), '..', '..', '..'))
IDX = os.path.join(ROOT, 'library', 'INDEX.tsv')
TECH = os.path.join(ROOT, 'skills', 'redcat', 'techniques')
SKILL = os.path.join(ROOT, 'skills', 'redcat', 'SKILL.md')
SCRIPTS = os.path.join(ROOT, 'skills', 'redcat', 'scripts')
ROUTE = os.path.join(SCRIPTS, 'route.py')
DATA = os.path.join(SCRIPTS, 'data')

errors = []

# 1+2
idx_dirs, idx_routers = set(), set()
with open(IDX, encoding='utf-8') as f:
    for row in csv.DictReader(f, delimiter='\t'):
        idx_dirs.add(row['collection_dir'])
        idx_routers.add(row['router'])
for d in sorted(idx_dirs):
    dd = os.path.join(ROOT, 'library', d)
    if not os.path.isdir(dd) or not any(x.lower() == 'skill.md' for x in os.listdir(dd)):
        errors.append(f'INDEX row without skill dir/file: {d}')
lib_dirs = set()
for cat in os.listdir(os.path.join(ROOT, 'library')):
    cp = os.path.join(ROOT, 'library', cat)
    if not os.path.isdir(cp):
        continue
    for sub in os.listdir(cp):
        if os.path.isdir(os.path.join(cp, sub)):
            lib_dirs.add(f'{cat}/{sub}')
for d in sorted(lib_dirs - idx_dirs):
    errors.append(f'library dir missing from INDEX.tsv: {d}')

# 3
tech_files = set(os.listdir(TECH))
for rt in sorted(idx_routers):
    if rt not in tech_files:
        errors.append(f'INDEX router has no technique file: {rt}')

# 4
skill_txt = open(SKILL, encoding='utf-8').read()
for tf in sorted(tech_files):
    if not tf.endswith('.md'):
        continue
    if f'techniques/{tf}' not in skill_txt:
        errors.append(f'technique file not referenced in SKILL.md: {tf}')

# 5
route_txt = open(ROUTE, encoding='utf-8').read()
route_routers = set(re.findall(r"\('([\w-]+\.md)', \[", route_txt))
if route_routers != {t for t in tech_files if t.endswith('.md')}:
    errors.append(f'route.py TABLE != techniques/: only-in-route={sorted(route_routers - tech_files)}, '
                  f'only-in-techniques={sorted(tech_files - route_routers)}')

# 6
for tf in sorted(tech_files):
    if tf.endswith('.md'):
        t = open(os.path.join(TECH, tf), encoding='utf-8').read()
        if 'Deep echelon' not in t and 'library/' not in t:
            errors.append(f'technique file lacks library pointer section: {tf}')
        # Resilience phrase is matched against technique file CONTENT, so the
        # CN form stays a valid key while some techniques remain untranslated.
        if ('放弃之前' not in t and 'giving up' not in t.lower()
                and 'path is impossible' not in t):
            errors.append(f'technique file lacks resilience phrase: {tf}')

# 7: synonyms.tsv anti-sprawl (design §3) + domain_tokens.txt sanity
seen_terms, ngroups = {}, 0
syn_path = os.path.join(DATA, 'synonyms.tsv')
if not os.path.isfile(syn_path):
    errors.append('missing data/synonyms.tsv')
else:
    with open(syn_path, encoding='utf-8') as f:
        for ln, line in enumerate(f, 1):
            line = line.rstrip('\n')
            if not line.strip() or line.startswith('#'):
                continue
            ngroups += 1
            terms = [t.strip() for t in line.split('\t') if t.strip()]
            if len(terms) > 6:
                errors.append(f'synonyms.tsv line {ln}: {len(terms)} terms > 6')
            for t_ in terms:
                if t_ in seen_terms:
                    errors.append(f'synonyms.tsv line {ln}: term "{t_}" also in group '
                                  f'line {seen_terms[t_]}')
                seen_terms[t_] = ln
    if ngroups > 100:
        errors.append(f'synonyms.tsv: {ngroups} groups > 100')
tok_path = os.path.join(DATA, 'domain_tokens.txt')
if not os.path.isfile(tok_path):
    errors.append('missing data/domain_tokens.txt')
else:
    toks = [l.strip().lower() for l in open(tok_path, encoding='utf-8')
            if l.strip() and not l.startswith('#')]
    if len(toks) != len(set(toks)):
        errors.append('domain_tokens.txt: duplicate entries')
    if len(toks) > 200:
        errors.append(f'domain_tokens.txt: {len(toks)} entries > 200')

# 8: adjacency.tsv (design §6): symmetry, <=4 neighbors, routers exist
adj_path = os.path.join(DATA, 'adjacency.tsv')
edges = set()
if not os.path.isfile(adj_path):
    errors.append('missing data/adjacency.tsv')
else:
    with open(adj_path, encoding='utf-8') as f:
        for ln, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split('\t')
            if len(parts) != 2:
                errors.append(f'adjacency.tsv line {ln}: expected 2 tab-separated routers')
                continue
            a, b = parts
            if a == b:
                errors.append(f'adjacency.tsv line {ln}: self-loop {a}')
            edges.add((a, b))
    for a, b in sorted(edges):
        if (b, a) not in edges:
            errors.append(f'adjacency.tsv: asymmetric edge {a}->{b}')
        for r in (a, b):
            if f'{r}.md' not in tech_files:
                errors.append(f'adjacency.tsv: unknown router "{r}" (no techniques/{r}.md)')
    neigh = {}
    for a, b in edges:
        neigh.setdefault(a, set()).add(b)
    for r, ns in sorted(neigh.items()):
        if len(ns) > 4:
            errors.append(f'adjacency.tsv: router "{r}" has {len(ns)} neighbors > 4')

# 9: INDEX.rank.json freshness — rebuild to temp, compare hashes (design §1)
rank_path = os.path.join(ROOT, 'library', 'INDEX.rank.json')
if not os.path.isfile(rank_path):
    errors.append('missing library/INDEX.rank.json (run scripts/build_rank.py)')
else:
    with tempfile.TemporaryDirectory() as td:
        tmp_rank = os.path.join(td, 'INDEX.rank.json')
        p = subprocess.run([sys.executable, os.path.join(SCRIPTS, 'build_rank.py'),
                            '--index', IDX, '--out', tmp_rank],
                           capture_output=True, text=True)
        if p.returncode != 0:
            errors.append(f'build_rank.py failed: {p.stderr[:200]}')
        else:
            import json
            fresh = json.load(open(tmp_rank, encoding='utf-8'))
            committed = json.load(open(rank_path, encoding='utf-8'))
            if fresh.get('index_sha256') != committed.get('index_sha256'):
                errors.append('INDEX.rank.json stale: index_sha256 differs from a fresh '
                              'build (INDEX.tsv edited; rerun scripts/build_rank.py)')
            if fresh.get('ranker_version') != committed.get('ranker_version'):
                errors.append('INDEX.rank.json ranker_version mismatch vs fresh build')

# 10: golden + property tests of the ranker
p = subprocess.run([sys.executable, os.path.join(SCRIPTS, 'golden_rank.py'), ROOT],
                   capture_output=True, text=True)
if p.returncode != 0:
    errors.append(f'golden_rank.py FAILED:\n{p.stdout[:800]}\n{p.stderr[:300]}')

if errors:
    print('FAIL')
    for e in errors:
        print(' -', e)
    sys.exit(1)
print(f'PASS: {len(idx_dirs)} INDEX rows, {len(tech_files)} technique files, '
      f'synonyms/adjacency/rank.json coherent, golden tests green.')
