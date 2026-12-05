#!/usr/bin/env python3
"""Download public upstream license texts and record their provenance.

This is a maintenance audit, not a legal determination. Review custom or missing
licenses before public redistribution. No credentials or private data are sent.
"""
import csv
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
LIBRARY = Path(ROOT) / 'library'
OUT_DIR = LIBRARY / 'upstream-licenses'
MANIFEST = LIBRARY / 'MANIFEST.tsv'
REPORT = LIBRARY / 'LICENSES.tsv'
EXTRA_REPOS = ('0rangec3t/Black-cat', 'zhaoxuya520/reverse-skill')
CANDIDATES = ('LICENSE', 'LICENSE.md', 'LICENSE.txt', 'LICENSE.rst',
              'LICENCE', 'LICENCE.md', 'COPYING', 'COPYING.md')


def detect_license(text):
    low = text.lower()
    checks = (
        ('AGPL-3.0', 'gnu affero general public license'),
        ('LGPL-3.0', 'gnu lesser general public license'),
        ('LGPL-2.1', 'gnu library general public license'),
        ('Apache-2.0', 'apache license'),
        ('MIT', 'permission is hereby granted, free of charge'),
        ('BSD-3-Clause', 'neither the name of the copyright holder'),
        ('BSD-2-Clause', 'redistribution and use in source and binary forms'),
        ('ISC', 'permission to use, copy, modify, and/or distribute this software'),
        ('MPL-2.0', 'mozilla public license'),
        ('Unlicense', 'this is free and unencumbered software released into the public domain'),
        ('MulanPSL-2.0', 'mulan permissive software license'),
        ('PolyForm-Noncommercial-1.0', 'polyform noncommercial license'),
        ('CC0-1.0', 'cc0 1.0 universal'),
        ('CC-BY-SA-4.0', 'creative commons attribution-sharealike 4.0'),
        ('CC-BY-4.0', 'creative commons attribution 4.0'),
        ('GPL-3.0', 'gnu general public license'),
    )
    for name, marker in checks:
        if marker in low:
            if name == 'BSD-2-Clause' and 'neither the name' in low:
                continue
            return name
    return 'custom-or-unrecognized'


def fetch(url):
    request = urllib.request.Request(url, headers={'User-Agent': 'redcat-license-audit'})
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            data = response.read(2_000_001)
            if len(data) > 2_000_000:
                return None
            return data.decode('utf-8', errors='replace')
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def api_license(repo):
    """Use GitHub's license endpoint for unresolved repositories."""
    request = urllib.request.Request(f'https://api.github.com/repos/{repo}/license',
                                     headers={'Accept': 'application/vnd.github+json',
                                              'User-Agent': 'redcat-license-audit'})
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            payload = json.loads(response.read().decode('utf-8'))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
        return None
    spdx = payload.get('license', {}).get('spdx_id') or ''
    download_url = payload.get('download_url') or ''
    text = fetch(download_url) if download_url else ''
    return spdx, download_url, text


def audit(repo):
    try:
        env = os.environ.copy()
        env['GIT_TERMINAL_PROMPT'] = '0'
        result = subprocess.run(
            ['git', 'ls-remote', '--symref', f'https://github.com/{repo}.git', 'HEAD'],
            capture_output=True, text=True, timeout=30, check=True, env=env)
        match = re.search(r'ref:\s+refs/heads/([^\s]+)\s+HEAD', result.stdout)
        if not match:
            raise ValueError('default branch not found')
        branch = match.group(1)
    except (subprocess.SubprocessError, ValueError) as exc:
        api = api_license(repo)
        if api:
            spdx, url, text = api
            local = OUT_DIR / f'{repo.replace("/", "__")}.txt'
            if text:
                local.write_text(text, encoding='utf-8')
            return {'repo': repo, 'default_branch': '', 'source_url': url,
                    'local_file': str(local.relative_to(LIBRARY)) if text else '',
                    'detected_license': spdx, 'status': 'found'}
        return {'repo': repo, 'default_branch': '', 'source_url': '', 'local_file': '',
                'detected_license': '', 'status': f'repository-error: {exc}'}
    for filename in CANDIDATES:
        url = f'https://raw.githubusercontent.com/{repo}/{branch}/{filename}'
        text = fetch(url)
        if text and text.strip():
            local = OUT_DIR / f'{repo.replace("/", "__")}.txt'
            local.write_text(text, encoding='utf-8')
            return {'repo': repo, 'default_branch': branch, 'source_url': url,
                    'local_file': str(local.relative_to(LIBRARY)),
                    'detected_license': detect_license(text), 'status': 'found'}
    api = api_license(repo)
    if api:
        spdx, url, text = api
        local = OUT_DIR / f'{repo.replace("/", "__")}.txt'
        if text:
            local.write_text(text, encoding='utf-8')
        return {'repo': repo, 'default_branch': branch, 'source_url': url,
                'local_file': str(local.relative_to(LIBRARY)) if text else '',
                'detected_license': spdx, 'status': 'found'}
    return {'repo': repo, 'default_branch': branch, 'source_url': '', 'local_file': '',
            'detected_license': '', 'status': 'no-license-file'}


def main():
    with MANIFEST.open(encoding='utf-8', newline='') as handle:
        repos = sorted({row['repo'] for row in csv.DictReader(handle, delimiter='\t')})
    repos = sorted(set(repos).union(EXTRA_REPOS))
    OUT_DIR.mkdir(exist_ok=True)
    with ThreadPoolExecutor(max_workers=8) as pool:
        rows = list(pool.map(audit, repos))
    fields = ('repo', 'default_branch', 'source_url', 'local_file', 'detected_license', 'status')
    with REPORT.open('w', encoding='utf-8', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, delimiter='\t', lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(f"{row['repo']}\t{row['detected_license'] or '-'}\t{row['status']}")
    missing = sum(row['status'] != 'found' for row in rows)
    custom = sum(row['detected_license'] == 'custom-or-unrecognized' for row in rows)
    print(f'Audited {len(rows)} repositories: {len(rows) - missing} found, '
          f'{missing} missing/errors, {custom} custom/unrecognized.')
    return 1 if missing or custom else 0


if __name__ == '__main__':
    sys.exit(main())
