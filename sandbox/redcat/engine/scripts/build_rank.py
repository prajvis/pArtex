#!/usr/bin/env python3
"""Build library/INDEX.rank.json from INDEX.tsv (ranker v2, design doc:
redcat_ranker_v2_design.md, Principle 0: data + deterministic function, both under CI).

The rank artifact contains everything route.py needs for BM25-lite scoring that
is expensive to recompute per run:
  ranker_version : must match route.RANKER_VERSION, else route.py falls back to v1
  index_sha256   : sha256 of the INDEX.tsv bytes it was built from (drift detector)
  N              : number of documents (INDEX rows)
  df             : {term: document frequency over all fields}
  field_len      : {collection_dir: {field: token count}}
  avg_field_len  : {field: average token count}

Usage:
  python3 build_rank.py [--index INDEX.tsv] [--out INDEX.rank.json]
Defaults: INDEX.tsv found via $REDCAT_LIBRARY or ../../*/library walk; output
next to the index. verify_index.py rebuilds to a temp file and compares hashes.
"""
import argparse, csv, hashlib, json, os, re, sys

RANKER_VERSION = "2.0.0"

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')

# Latin token: starts alnum, may contain _ + - . (versions, cve-2024-..., oss-fuzz).
LATIN_RE = r'[a-z0-9][a-z0-9_+\-.]*'
CJK_RUN_RE = r'[\u4e00-\u9fff]+'
TOKEN_RE = re.compile(f'{LATIN_RE}|{CJK_RUN_RE}')

# Document fields and how they are derived from an INDEX.tsv row.
FIELDS = ('name', 'cluster', 'category', 'description')


def load_domain_tokens(path=None):
    """Short domain abbreviations that survive the len>=4 filter."""
    path = path or os.path.join(DATA_DIR, 'domain_tokens.txt')
    toks = set()
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith('#'):
                toks.add(line.lower())
    return toks


def tokenize(text, domain_tokens):
    """Unicode-lower tokenization shared by build and runtime scoring.

    - latin tokens kept when len>=4 OR whitelisted in domain_tokens (short
      domain abbreviations like uaf/rce/lpe carry the most signal);
    - hyphenated compounds additionally emit their parts ("offensive-fuzzing"
      -> + "fuzzing"): skill names are hyphen-chained, and without this the
      name field (weight 3.0) would only ever match exact compounds. Still
      pure token equality downstream, never substring matching;
    - CJK runs become character bigrams (always kept): deterministic, stdlib,
      covers the Chinese descriptions without a segmenter dependency.
    No substring matching anywhere downstream: equality on these tokens only.
    """
    out = []
    for m in TOKEN_RE.finditer(text.lower()):
        tok = m.group(0)
        if ord(tok[0]) >= 0x4E00:  # CJK run
            out.extend(tok[i:i + 2] for i in range(len(tok) - 1))
        elif len(tok) >= 4 or tok in domain_tokens:
            out.append(tok)
            if '-' in tok:
                out.extend(p for p in tok.split('-')
                           if len(p) >= 4 or p in domain_tokens)
    return out


def row_fields(row):
    """Map an INDEX.tsv row to its four document fields."""
    cdir = row['collection_dir']
    name = cdir.split('--', 1)[1] if '--' in cdir else cdir.rsplit('/', 1)[-1]
    return {'name': name, 'cluster': row['cluster'],
            'category': row['category'], 'description': row['description']}


def index_sha256(index_path):
    with open(index_path, 'rb') as f:
        return hashlib.sha256(f.read()).hexdigest()


def build_stats(index_path, domain_tokens=None):
    """Compute the rank.json payload from an INDEX.tsv (deterministic)."""
    domain_tokens = domain_tokens or load_domain_tokens()
    df, field_len, flen_sum = {}, {}, {f: 0 for f in FIELDS}
    n = 0
    with open(index_path, encoding='utf-8') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            n += 1
            key = row['collection_dir']
            lens, seen = {}, set()
            for field, text in row_fields(row).items():
                toks = tokenize(text, domain_tokens)
                lens[field] = len(toks)
                flen_sum[field] += len(toks)
                seen.update(toks)
            field_len[key] = lens
            for t in seen:
                df[t] = df.get(t, 0) + 1
    avg = {f: (flen_sum[f] / n if n else 0.0) for f in FIELDS}
    return {'ranker_version': RANKER_VERSION,
            'index_sha256': index_sha256(index_path),
            'N': n, 'df': df, 'field_len': field_len, 'avg_field_len': avg}


def find_index():
    env = os.environ.get('REDCAT_LIBRARY')
    if env and os.path.isfile(os.path.join(env, 'INDEX.tsv')):
        return os.path.join(env, 'INDEX.tsv')
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        cand = os.path.join(here, 'library', 'INDEX.tsv')
        if os.path.isfile(cand):
            return cand
        here = os.path.dirname(here)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--index', default=None)
    ap.add_argument('--out', default=None)
    a = ap.parse_args()
    idx = a.index or find_index()
    if not idx:
        print('build_rank: INDEX.tsv not found (set REDCAT_LIBRARY)', file=sys.stderr)
        sys.exit(1)
    stats = build_stats(idx)
    out = a.out or os.path.join(os.path.dirname(idx), 'INDEX.rank.json')
    with open(out, 'w', encoding='utf-8') as f:
        json.dump(stats, f, ensure_ascii=False, sort_keys=True, separators=(',', ':'))
    print(f'build_rank: wrote {out} (N={stats["N"]}, df={len(stats["df"])} terms, '
          f'sha256={stats["index_sha256"][:16]}..., ranker={RANKER_VERSION})')


if __name__ == '__main__':
    main()
