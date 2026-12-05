#!/usr/bin/env python3
"""Deterministic PRIMARY router for the redcat plugin.

Usage:
  python3 route.py --hint "<task text>" [--index <path to INDEX.tsv>] [--top N]
                   [--domain auto|all] [--explain]

Prints PRIMARY technique router, ALT router (if any), a RANKER version line and
top-N library candidates matching the hint. Exit 2 when no router keyword
matched -> caller MUST fall back to reading INDEX.md / proposing a new skill
(never force-fit).

Ranker v2 (design: redcat_ranker_v2_design.md): BM25-lite per-field scoring
over tokens built by build_rank.py into library/INDEX.rank.json, synonym query
expansion (data/synonyms.tsv), domain gate with explicit router adjacency
(data/adjacency.tsv), threshold-to-ideal normalization with score-cliff cut,
and an unconditional graceful fallback to the v1 substring scorer when
INDEX.rank.json is missing or stale. Output format of PRIMARY/ALT/LIBRARY
CANDIDATES and exit codes (0/2) are a contract consumed by smoke.py.

Table mirrors the routing section of skills/redcat/SKILL.md;
scripts/verify_index.py checks coherence between them.
"""
import argparse, csv, math, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import build_rank
except ImportError:  # ranker v2 unavailable entirely -> always v1 fallback
    build_rank = None

RANKER_VERSION = "2.0.0"
FALLBACK_VERSION = "1.0.0-fallback"

# ======================= RANK_CONFIG (ranker v2) =======================
# Every scoring constant lives in this one block, each with its rationale
# (design doc: "magic numbers spread over code are the main source of
# future pain"). Tune only with golden_rank.py evidence, never ad hoc.
K1 = 1.2            # BM25 tf saturation: caps keyword-stuffed descriptions
                    # (a term repeated 20x scores ~k1x a single hit, not 20x).
B = 0.75            # BM25 length normalization vs avg_field_len; 0.75 is the
                    # standard value, keeps long keyword-sheet descriptions
                    # from dominating purely by bulk.
FIELD_WEIGHTS = {'name': 3.0,       # skill name = strongest intent signal
                 'cluster': 2.0,    # curated cluster label
                 'category': 1.5,   # coarser grouping
                 'description': 1.0}  # verbose, keyword-stuffed -> lowest trust
TOP_K = 5           # the ranker filters noise, it is not a recommender:
                    # show at most 5 candidates, the agent makes the final pick.
T_MIN = 0.12        # min norm (score / score-of-ideal-document) to print a
                    # candidate: the "right to stay silent" threshold; set
                    # with margin, recalibrate only on >=30 real routings.
CLIFF_RATIO = 0.6   # score-cliff cut: stop the list when norm drops below
                    # 0.6 * previous printed norm (no tail of random hits).
GATE_T1 = 2         # domain gate fires iff top router weight d1 >= GATE_T1 ...
GATE_T2 = 1         # ... AND margin (d1 - d2) >= GATE_T2; the margin matters
                    # more than the absolute: "web vs database, both weak" is
                    # not "exploit-dev is confident".
DOMAIN_BONUS = 1.15 # when the gate does NOT fire: soft x1.15 bonus (not a
                    # penalty, deliberately asymmetric) for candidates in the
                    # PRIMARY router's domain; a false-negative domain
                    # classification then merely withholds a boost instead of
                    # burying the correct skill.
# =======================================================================

# router file -> list of (weight, regex). First match in order wins for
# PRIMARY; subsequent matches become ALT candidates. Router weights (sum of
# matched pattern weights) feed the ranker v2 domain gate.
# CN/RU keyword variants are kept next to their EN equivalents on purpose:
# hints arrive in multiple languages and all spellings must route the same.
TABLE = [
    ('recon.md', [
        (3, r'subdomain|osint|recon|asset discovery|attack surface|whois|crt\.sh|certificate transparen|cdn bypass|fofa|shodan|censys|hunter|zoomeye|quake|icp|wayback|commoncrawl|passive dns|asn|bgp|favicon|source ?map|intelligence gathering|information gathering|asset mapping|icp filing|情报收集|信息收集|资产|测绘|子域|备案|разведк|субдомен'),
    ]),
    ('web.md', [
        (3, r'\bwaf\b|sqli|sql inject|xss|ssrf|ssti|xxe|graphql|jwt|saml|deseriali|fastjson|log4|idor|bola|csrf|ssrf|api fuzz|web ?api|http smuggl|request smuggl|web cache|upload|rce\b|command inject|lfi|rfi|open redirect|web vuln|pentest|penetration test|unauthorized access|web漏洞|渗透|注入|反序列化|绕过|веб'),
    ]),
    ('ad.md', [
        (3, r'\bad\b|active directory|kerberos|krb|bloodhound|adcs|esc\d|dcsync|golden ticket|silver ticket|delegation|ntlm|relay|gpo|domain controller|intranet|internal network|域|内网|横向'),
    ]),
    ('cloud.md', [
        (3, r'aws|azure|gcp|iam|s3 bucket|eks|kubernetes|k8s|container escape|docker escape|metadata 169\.254|lambda|serverless|cloud|云|容器逃逸'),
    ]),
    ('database.md', [
        (3, r'mysql|mssql|postgres|oracle db|redis|mongodb|nosql|xp_cmdshell|tns poison|linked server|database|数据库'),
    ]),
    ('reversing.md', [
        (3, r'\bapk\b|\bipa\b|jadx|frida|objection|smali|reverse|decompil|ghidra|ida pro|radare2|binary patch|firmware|binwalk|unpack|app hardening|脱壳|逆向|加固|砸壳|реверс'),
    ]),
    ('evasion.md', [
        (3, r'\bedr\b|\bav\b|antivirus|amsi|etw|defender|crowdstrike|sentinel|bypass av|shellcode|loader|obfuscat|syscall|bof\b|opsec|evasion|av signature|免杀|特征码|обход'),
    ]),
    ('privesc.md', [
        (3, r'privesc|privilege escalat|privilege elevat|sudo|suid|capabilities|kernel exploit|uac bypass|token impersonat|potato|提权|привилег'),
    ]),
    ('lateral.md', [
        (3, r'lateral|psexec|wmi|winrm|pth|pass.the.hash|ptt|pass.the.ticket|credential dump|credentials|mimikatz|lsass|sam dump|persistence|run key|scheduled task|横向移动|凭据|持久化|лateral'),
    ]),
    ('c2-exfil.md', [
        (3, r'\bc2\b|cobalt|sliver|mythic|beacon|implant|exfil|dns tunnel|icmp tunnel|doh\b|command and control|tunnel|隧道|上线|эксфильтр'),
    ]),
    ('special.md', [
        (3, r'wifi|wireless|sdr|bluetooth|zigbee|rfid|nfc|\biot\b|hardware|uart|jtag|smart contract|web3|blockchain|crypto.?analy|cipher|llm|prompt inject|ai red|\bics\b|scada|industrial control|无线|工控|智能合约|无线'),
    ]),
    # fuzzing-vulnrepro sits BEFORE exploit-dev: hints about reproducing a
    # vuln/crash via a fuzz harness route here, while pure "write exploit /
    # rop / shellcode" hints keep flowing to exploit-dev below.
    ('fuzzing-vulnrepro.md', [
        (3, r'oss-?fuzz|libfuzzer|honggfuzz|crash[- ]?(repro|triage|analysis)|reproduce (the )?(vuln|bug|crash)|seed corpus|repro\b|reproduce|崩溃复现|复现'),
        (2, r'\bfuzz(ing)?\b|sanitizer|\basan\b|\bmsan\b|\bubsan\b|\barvo\b|crash|minimi[sz]e|cwe-\d+|崩溃'),
    ]),
    ('exploit-dev.md', [
        (3, r'pwn\b|rop\b|heap|stack overflow|buffer overflow|exploit dev|exploitation|fuzzing|afl|shellcode dev|cve-?\d|n-day|0day|漏洞利用|fuzz'),
    ]),
    ('reporting.md', [
        (3, r'report|writeup|deliverable|executive summary|finding report|engagement report|报告|отч[её]т'),
    ]),
    ('methodology.md', [
        (1, r'methodolog|playbook|checklist|workflow|plan\b|triage|ctf\b|process|方法论|流程'),
    ]),
]

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')

# AI build-time quality score (per-skill 0-30: completeness + flexibility +
# variability, thresholds elite>=24 / strong>=18 / usable>=12). Not a display
# label: it is the tie-break signal of both scorers (v1 primary order, v2
# after BM25 norm) and mirrors the best-per-cluster library selection.
TIER_RANK = {'elite': 0, 'strong': 1, 'usable': 2, 'thin': 3}


def find_index():
    """Locate library/INDEX.tsv robustly across install layouts.

    Order: $REDCAT_LIBRARY env -> walk up from this file (plugin layout,
    ~/.claude/skills layout, symlinked layouts) -> None.
    """
    env = os.environ.get('REDCAT_LIBRARY')
    if env:
        p = os.path.join(env, 'INDEX.tsv')
        if os.path.isfile(p):
            return p
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        cand = os.path.join(here, 'library', 'INDEX.tsv')
        if os.path.isfile(cand):
            return cand
        here = os.path.dirname(here)
    return None


def router_weights(t):
    """Sum of matched pattern weights per router (feeds the domain gate)."""
    weights = {}
    for router, pats in TABLE:
        w = sum(w for w, pat in pats if re.search(pat, t))
        if w:
            weights[router[:-3]] = w  # strip '.md'
    return weights


def load_adjacency(path=None):
    """Undirected router adjacency from data/adjacency.tsv -> {router: set}."""
    adj = {}
    path = path or os.path.join(DATA_DIR, 'adjacency.tsv')
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                a, b = line.split('\t')[:2]
                adj.setdefault(a, set()).add(b)
    except OSError:
        pass
    return adj


def load_synonym_groups(tokenize):
    """data/synonyms.tsv -> list of groups; each group = list of token tuples
    (multi-word terms become token sequences, matched as phrases)."""
    groups = []
    path = os.path.join(DATA_DIR, 'synonyms.tsv')
    try:
        with open(path, encoding='utf-8') as f:
            for line in f:
                line = line.rstrip('\n')
                if not line.strip() or line.startswith('#'):
                    continue
                phrases = []
                for term in line.split('\t'):
                    tt = tuple(tokenize(term))
                    if tt:
                        phrases.append(tt)
                if phrases:
                    groups.append(phrases)
    except OSError:
        pass
    return groups


def count_phrase(tokens, phrase):
    """Contiguous occurrences of phrase (tuple) in the token list."""
    n, plen = 0, len(phrase)
    if plen == 1:
        return tokens.count(phrase[0])
    for i in range(len(tokens) - plen + 1):
        if tuple(tokens[i:i + plen]) == phrase:
            n += 1
    return n


def expand_query(qtokens, groups):
    """Query tokens -> list of query terms; a term is a list of phrase tuples
    (a synonym group expanded to all its members, or a singleton token).
    Greedy longest-phrase-first so multi-word synonyms win over their parts."""
    terms, used = [], set()
    ordered = []
    for g in groups:
        for ph in g:
            ordered.append((len(ph), ph, g))
    ordered.sort(key=lambda x: -x[0])
    covered_groups = set()
    for plen, ph, g in ordered:
        if plen > len(qtokens):
            continue
        hit = -1
        for i in range(len(qtokens) - plen + 1):
            if any(j in used for j in range(i, i + plen)):
                continue
            if tuple(qtokens[i:i + plen]) == ph:
                hit = i
                break
        if hit >= 0 and id(g) not in covered_groups:
            covered_groups.add(id(g))
            terms.append(list(g))
            for j in range(hit, hit + plen):
                used.add(j)
    for i, tok in enumerate(qtokens):
        if i not in used:
            terms.append([(tok,)])
    return terms


def term_idf(term, df, n):
    """idf of a query term = max idf over member phrases (design §3: the rarer
    variant is more informative); a phrase's idf = max idf of its tokens.
    Members absent from the corpus (df=0) are ignored when at least one member
    exists: a member that matches nothing anywhere carries no discriminative
    information and would only inflate the weight."""
    def tok_idf(tok):
        d = df.get(tok, 0)
        return math.log(1 + (n - d + 0.5) / (d + 0.5))
    toks = [tok for ph in term for tok in ph]
    existing = [t for t in toks if df.get(t, 0) > 0]
    return max(tok_idf(t) for t in (existing or toks))


def term_in_corpus(term, df):
    """True when at least one member token exists in the corpus. Terms with
    df=0 can never match a document, so they are excluded from score_ideal;
    counting them would make the T_MIN threshold unreachable (§5 calibration
    note, visible in --explain)."""
    return any(df.get(tok, 0) > 0 for ph in term for tok in ph)


def score_row(field_tokens, field_lens, avg_lens, terms, idfs, explain_rows=None):
    """BM25-lite per-field score (design §2):
    score = Sigma_field W_field * Sigma_term idf * tf_sat(field, term),
    tf_sat = tf*(k1+1) / (tf + k1*(1 - b + b*len/avg_len))."""
    total = 0.0
    for field, toks in field_tokens.items():
        w = FIELD_WEIGHTS[field]
        flen = field_lens[field]
        avg = avg_lens.get(field) or 1.0
        for term, idf in zip(terms, idfs):
            tf = sum(count_phrase(toks, ph) for ph in term)
            if not tf:
                continue
            tf_sat = tf * (K1 + 1) / (tf + K1 * (1 - B + B * flen / avg))
            contrib = w * idf * tf_sat
            total += contrib
            if explain_rows is not None:
                explain_rows.append((field, '/'.join('+'.join(p) for p in term),
                                     round(idf, 3), round(tf_sat, 3), round(contrib, 3)))
    return total


def v1_candidates(idx, t, top):
    """The original v1 substring scorer, kept verbatim as the graceful
    degradation path (design §1) when INDEX.rank.json is missing/stale.
    Keyword evidence ranks first; AI build-time score (tier, then total)
    breaks ties — exactly as in the pre-routing-selection era."""
    words = [w for w in re.split(r'[^a-z0-9\u4e00-\u9fff]+', t) if len(w) > 3][:8]
    hits = []
    with open(idx, encoding='utf-8') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            hay = (row['cluster'] + ' ' + row['collection_dir'] + ' ' + row['description']).lower()
            score = sum(1 for w in words if w in hay)
            if score:
                hits.append((score, TIER_RANK.get(row['tier'], 4), -int(row['total']),
                             row['collection_dir'], row))
    hits.sort(key=lambda x: (-x[0], x[1], x[2], x[3]))
    return [row for *_, row in hits[:top]]


def load_rank(idx):
    """Load INDEX.rank.json next to INDEX.tsv; None when unusable (missing,
    corrupt, version mismatch or INDEX.tsv drifted -> sha256 mismatch)."""
    if build_rank is None:
        return None, 'build_rank module unavailable'
    path = os.path.join(os.path.dirname(idx), 'INDEX.rank.json')
    if not os.path.isfile(path):
        return None, f'{path} not found'
    try:
        import json
        with open(path, encoding='utf-8') as f:
            rank = json.load(f)
    except (OSError, ValueError) as e:
        return None, f'unreadable: {e}'
    if rank.get('ranker_version') != RANKER_VERSION:
        return None, f"ranker_version {rank.get('ranker_version')!r} != {RANKER_VERSION}"
    actual = build_rank.index_sha256(idx)
    if rank.get('index_sha256') != actual:
        return None, 'index_sha256 mismatch (INDEX.tsv drifted; run build_rank.py)'
    return rank, None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--hint', required=True)
    ap.add_argument('--index', default=None)
    ap.add_argument('--top', type=int, default=TOP_K)
    ap.add_argument('--domain', choices=['auto', 'all'], default='auto',
                    help="'all' disables the domain gate and the domain bonus")
    ap.add_argument('--explain', action='store_true',
                    help='stderr: per-term idf, per-field tf_sat contributions, '
                         'gate decision, norm of shown and pruned candidates')
    a = ap.parse_args()
    t = a.hint.lower()

    primary, alts = None, []
    for router, pats in TABLE:
        for w, pat in pats:
            if re.search(pat, t):
                if primary is None:
                    primary = router
                elif router != primary and router not in alts:
                    alts.append(router)
                break

    if primary is None:
        # no-match is a valid routing outcome; see SKILL.md "Legitimate no-match"
        print('NO MATCH: no router keyword hit. Fallback: grep library/INDEX.tsv, '
              'read techniques/methodology.md, or propose a new skill (see GAPS.tsv).', file=sys.stderr)
        sys.exit(2)

    print(f'PRIMARY: techniques/{primary}')
    for alt in alts[:2]:
        print(f'ALT:     techniques/{alt}')

    idx = a.index or find_index()
    if not idx or not os.path.exists(idx):
        print('(library INDEX.tsv not found; router decision still valid. '
              'Set REDCAT_LIBRARY=/path/to/library)', file=sys.stderr)
        return

    rank, why = load_rank(idx)
    if rank is None:
        # Graceful degradation: routing never breaks, caller learns the ranker
        # is degraded and ledger entries stay interpretable via the marker.
        print(f'WARNING: ranker v2 unavailable ({why}); using v1 scoring.',
              file=sys.stderr)
        print(f'RANKER: {FALLBACK_VERSION}')
        rows = v1_candidates(idx, t, a.top)
        print('LIBRARY CANDIDATES:')
        for row in rows:
            print(f"  library/{row['collection_dir']}  ({row['tier']}, {row['total']}/30)")
        return

    print(f'RANKER: {RANKER_VERSION}')

    # --- ranker v2 scoring ---
    domain_tokens = build_rank.load_domain_tokens()
    qtokens = build_rank.tokenize(t, domain_tokens)
    tok1 = lambda s: build_rank.tokenize(s, domain_tokens)
    groups = load_synonym_groups(tok1)
    terms = expand_query(qtokens, groups)
    df, n = rank['df'], rank['N']
    idfs = [term_idf(term, df, n) for term in terms]

    if a.explain:
        for term, idf in zip(terms, idfs):
            disp = ' | '.join(' '.join(ph) for ph in term)
            print(f'[explain] term "{disp}" idf={idf:.3f}', file=sys.stderr)

    # Domain gate (design §6): explicit adjacency restriction when the router
    # table is confident, soft DOMAIN_BONUS when it is not.
    weights = router_weights(t)
    sw = sorted(weights.items(), key=lambda x: (-x[1], x[0]))
    d1 = sw[0][1] if sw else 0
    d2 = sw[1][1] if len(sw) > 1 else 0
    gate_fired = d1 >= GATE_T1 and (d1 - d2) >= GATE_T2
    primary_rt = primary[:-3]
    if a.domain == 'all':
        gate_fired = False
    allowed = None
    if gate_fired:
        allowed = {primary_rt} | load_adjacency().get(primary_rt, set())
    if a.explain:
        print(f'[explain] gate: d1={d1} ({sw[0][0] if sw else "-"}) '
              f'd2={d2} ({sw[1][0] if len(sw) > 1 else "-"}) '
              f'fired={gate_fired} domain={a.domain} allowed={sorted(allowed) if allowed else "ALL"}',
              file=sys.stderr)

    avg_lens = rank['avg_field_len']
    scored = []
    with open(idx, encoding='utf-8') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            rt = row['router'][:-3] if row['router'].endswith('.md') else row['router']
            if allowed is not None and rt not in allowed:
                continue
            fields = build_rank.row_fields(row)
            ftoks = {fld: build_rank.tokenize(txt, domain_tokens)
                     for fld, txt in fields.items()}
            lens = rank['field_len'].get(row['collection_dir'])
            if lens is None:  # row added after build -> tokenize-count fallback
                lens = {fld: len(tk) for fld, tk in ftoks.items()}
            expl = [] if a.explain else None
            score = score_row(ftoks, lens, avg_lens, terms, idfs, expl)
            if score <= 0:
                continue
            if not gate_fired and a.domain != 'all' and rt == primary_rt:
                score *= DOMAIN_BONUS
            scored.append((score, TIER_RANK.get(row['tier'], 4),
                           -int(row['total']), row['collection_dir'], row, expl))

    # score_ideal: a document whose NAME field contains every query term that
    # exists in the corpus; norm in [0,1] is comparable across hints, so
    # T_MIN is portable (§5).
    ideal = sum(idf * FIELD_WEIGHTS['name'] for term, idf in zip(terms, idfs)
                if term_in_corpus(term, df))
    for entry in scored:
        entry[4]['_norm'] = (entry[0] / ideal) if ideal > 0 else 0.0
    scored.sort(key=lambda x: (-x[4]['_norm'], x[1], x[2], x[3]))

    shown, pruned, prev_norm = [], [], None
    for entry in scored:
        norm = entry[4]['_norm']
        ok = norm >= T_MIN and len(shown) < a.top
        if ok and prev_norm is not None and norm < CLIFF_RATIO * prev_norm:
            ok = False  # score cliff: do not pad TOP_K with a random tail
        (shown if ok else pruned).append(entry)
        if ok:
            prev_norm = norm

    print('LIBRARY CANDIDATES:')
    if not shown:
        print(f'NO CONFIDENT CANDIDATES (ranker {RANKER_VERSION}): '
              'see library/INDEX.md or grep library/INDEX.tsv')
    for score, _, _, cdir, row, expl in shown:
        print(f"  library/{cdir}  ({row['tier']}, {row['total']}/30)")

    if a.explain:
        for label, group in (('shown', shown), ('pruned', pruned[:5])):
            for score, _, _, cdir, row, expl in group:
                print(f"[explain] {label} {cdir} norm={row['_norm']:.3f} "
                      f"score={score:.3f}", file=sys.stderr)
                for fld, term, idf, tf_sat, contrib in (expl or []):
                    print(f'[explain]    {fld}: term={term} idf={idf} '
                          f'tf_sat={tf_sat} contrib={contrib}', file=sys.stderr)


if __name__ == '__main__':
    main()
