"""TASK 14 - fetch MalwareBazaar METADATA through the official API (protocol task14-v1.2; runs in the VM, online phase).

Replaces the full.csv.zip dump, which could not be downloaded. Stdlib only, Python 3.12. Metadata only: this
script never downloads a sample (no get_file query exists here).

API (https://bazaar.abuse.ch/api/, checked 2026-12-13): POST form data to https://mb-api.abuse.ch/api/v1/ with
header `Auth-Key`. Queries used:
  * get_file_type  (file_type=exe|dll, limit)   -> newest entries of that type
  * get_siginfo    (signature, limit)           -> newest entries of that signature (family)
limit default 100, max 1000. Entry fields used: first_seen ("YYYY-MM-DD HH:MM:SS" UTC), sha256_hash, md5_hash,
sha1_hash, reporter, file_name, file_type, file_type_mime, signature, imphash, ssdeep, tlsh, intelligence.clamav.

Family-list rule (frozen in PROTOCOL.md section 4a BEFORE any result is seen, fully deterministic):
  (a) every non-empty, non-'n/a' `signature` in the get_file_type exe and dll responses (limit 1000 each),
  (b) plus every such signature in the existing recent.csv (MalwareBazaar recent dump, --recent-csv),
  deduplicated and sorted (Python str order); then get_siginfo(signature, limit=1000) for each.
The output CSV holds ONLY the get_siginfo rows, every row as returned (duplicates / conflicts are left to
select_samples.py, which counts them). Columns = the MalwareBazaar dump layout select_samples.py parses.

The key is read from env MB_AUTH_KEY and is never written to disk, report or log.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import importlib.util
import io
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

SCRIPT_VERSION = 'task14-fetch-metadata-v1'
PROTOCOL_ID = 'task14-v1.2'
API_URL = 'https://mb-api.abuse.ch/api/v1/'
API_DOCS_CHECKED = '2026-12-13 https://bazaar.abuse.ch/api/'
LIMIT = 1000
FILE_TYPES = ('exe', 'dll')
USER_AGENT = 'dacn-task14-fetch-metadata/1'
MIN_INTERVAL_S = 1.0
RETRIES = 4
BACKOFF_S = (2.0, 4.0, 8.0, 16.0)
TIMEOUT_S = 120
# query_status that only mean "nothing for this query": recorded, run continues.
EMPTY_STATUSES = frozenset(('no_results', 'signature_not_found', 'illegal_signature'))
COLUMNS = ('first_seen_utc', 'sha256_hash', 'md5_hash', 'sha1_hash', 'reporter', 'file_name', 'file_type_guess',
           'mime_type', 'signature', 'clamav', 'vtpercent', 'imphash', 'ssdeep', 'tlsh')


class FetchError(Exception):
    pass


def _load_select_samples():
    # -I (isolated) does not put the script folder on sys.path: load the sibling by file path.
    spec = importlib.util.spec_from_file_location('task14_select_samples', Path(__file__).with_name('select_samples.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def usable_signature(value) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return None if value == '' or value.lower() == 'n/a' else value


def recent_signatures(path: Path) -> list[str]:
    """Signatures in recent.csv, parsed exactly like select_samples.py parses the dump (all rows, any type)."""
    ss = _load_select_samples()
    out = set()
    for row in ss.iter_bazaar_rows(path):
        if row is not None and (sig := usable_signature(row.get('signature'))):
            out.add(sig)
    return sorted(out)


def _cell(value) -> str:
    if value is None:
        return 'n/a'
    if isinstance(value, list):
        value = ','.join(str(v) for v in value)
    # select_samples reads line by line: an embedded newline would split the row (only file_name can have one)
    return str(value).replace('\r', ' ').replace('\n', ' ')


def entry_to_row(entry: dict) -> list[str]:
    intel = entry.get('intelligence') if isinstance(entry.get('intelligence'), dict) else {}
    return [_cell(entry.get('first_seen')), _cell(entry.get('sha256_hash')), _cell(entry.get('md5_hash')),
            _cell(entry.get('sha1_hash')), _cell(entry.get('reporter')), _cell(entry.get('file_name')),
            _cell(entry.get('file_type')), _cell(entry.get('file_type_mime')), _cell(entry.get('signature')),
            _cell(intel.get('clamav')), 'n/a', _cell(entry.get('imphash')), _cell(entry.get('ssdeep')),
            _cell(entry.get('tlsh'))]


class Client:
    """One POST per call, >= MIN_INTERVAL_S apart, bounded retries with backoff. Never logs the key."""

    def __init__(self, key: str, opener=None, sleep=time.sleep, clock=time.monotonic):
        if not key or not key.strip():
            raise FetchError('MB_AUTH_KEY_MISSING')
        self._key = key.strip()
        self._open = opener or urllib.request.urlopen
        self._sleep, self._clock = sleep, clock
        self._last = None
        self.http_attempts = 0

    def _throttle(self):
        if self._last is not None:
            wait = MIN_INTERVAL_S - (self._clock() - self._last)
            if wait > 0:
                self._sleep(wait)
        self._last = self._clock()

    def post(self, form: dict) -> bytes:
        body = urllib.parse.urlencode(form).encode('ascii')
        last_error = None
        for attempt in range(RETRIES + 1):
            if attempt:
                self._sleep(BACKOFF_S[min(attempt - 1, len(BACKOFF_S) - 1)])
            self._throttle()
            self.http_attempts += 1
            req = urllib.request.Request(API_URL, data=body, method='POST', headers={
                'Auth-Key': self._key, 'User-Agent': USER_AGENT,
                'Content-Type': 'application/x-www-form-urlencoded'})
            try:
                with self._open(req, timeout=TIMEOUT_S) as resp:
                    return resp.read()
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403):
                    raise FetchError(f'HTTP_{exc.code}: check MB_AUTH_KEY') from None
                if exc.code != 429 and exc.code < 500:
                    raise FetchError(f'HTTP_{exc.code}') from None
                last_error = f'HTTP_{exc.code}'
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = type(exc).__name__
        raise FetchError(f'RETRIES_EXHAUSTED ({last_error})')


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_query(client: Client, raw_dir: Path, index: int, kind: str, form: dict, log: list) -> list:
    raw = client.post(form)
    name = f'{index:04d}_{kind}.json'   # index-based name: a signature never becomes part of a path
    (raw_dir / name).write_bytes(raw)
    try:
        doc = json.loads(raw)
        status = doc.get('query_status')
    except (ValueError, AttributeError):
        raise FetchError(f'BAD_JSON in raw/{name}') from None
    data = doc.get('data') if status == 'ok' else None
    if status == 'ok' and not isinstance(data, list):
        raise FetchError(f'BAD_DATA in raw/{name}')
    if status != 'ok' and status not in EMPTY_STATUSES:
        raise FetchError(f'QUERY_STATUS_{status} in raw/{name}')   # no_api_key, user_blacklisted, ...
    data = data or []
    entries = [e for e in data if isinstance(e, dict)]
    log.append({'index': index, 'query': form['query'], 'params': {k: v for k, v in form.items() if k != 'query'},
                'query_status': status, 'entries': len(entries), 'non_object_entries': len(data) - len(entries),
                'raw_file': f'raw/{name}', 'raw_sha256': sha256_bytes(raw),
                'at_utc': dt.datetime.now(dt.timezone.utc).isoformat()})
    return entries


def fetch(args, client: Client | None = None) -> dict:
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        raise FetchError('OUT_DIR_EXISTS')
    recent = Path(args.recent_csv)
    if not recent.is_file():
        raise FetchError('RECENT_CSV_MISSING')
    client = client or Client(os.environ.get('MB_AUTH_KEY', ''))
    raw_dir = out_dir / 'raw'
    raw_dir.mkdir(parents=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    log: list = []
    index = 0

    # (a) signatures from the newest exe / dll entries
    from_types: set = set()
    for ft in FILE_TYPES:
        index += 1
        for e in run_query(client, raw_dir, index, f'file_type_{ft}', {'query': 'get_file_type', 'file_type': ft,
                                                                         'limit': str(LIMIT)}, log):
            if sig := usable_signature(e.get('signature')):
                from_types.add(sig)
    # (b) signatures already in recent.csv
    from_recent = set(recent_signatures(recent))
    signatures = sorted(from_types | from_recent)

    csv_path = out_dir / 'bazaar_api.csv'
    rows = 0
    with csv_path.open('x', encoding='utf-8', newline='') as handle:
        handle.write(f'# MalwareBazaar API metadata ({SCRIPT_VERSION}, protocol {PROTOCOL_ID}); get_siginfo rows only\n')
        header = io.StringIO()
        csv.writer(header, quoting=csv.QUOTE_ALL, lineterminator='').writerow(COLUMNS)
        handle.write('# ' + header.getvalue() + '\n')
        writer = csv.writer(handle, quoting=csv.QUOTE_ALL, lineterminator='\n')
        for sig in signatures:
            index += 1
            for e in run_query(client, raw_dir, index, 'siginfo', {'query': 'get_siginfo', 'signature': sig,
                                                                   'limit': str(LIMIT)}, log):
                writer.writerow(entry_to_row(e))
                rows += 1

    siginfo = [q for q in log if q['query'] == 'get_siginfo']
    report = {
        'script_version': SCRIPT_VERSION, 'protocol_id': PROTOCOL_ID, 'api_url': API_URL,
        'api_docs_checked': API_DOCS_CHECKED, 'limit': LIMIT, 'file_types': list(FILE_TYPES),
        'started_utc': started, 'finished_utc': dt.datetime.now(dt.timezone.utc).isoformat(),
        'recent_csv_sha256': sha256_file(recent),
        'signatures': {'from_file_type': sorted(from_types), 'from_recent_csv': sorted(from_recent),
                       'queried': signatures, 'count': len(signatures)},
        'queries': log, 'http_attempts': client.http_attempts,
        'counts': {'csv_rows': rows, 'siginfo_queries': len(siginfo),
                   'siginfo_at_limit': sum(1 for q in siginfo if q['entries'] >= LIMIT),
                   'siginfo_empty': sum(1 for q in siginfo if q['entries'] == 0)},
        'output_csv': csv_path.name, 'output_csv_sha256': sha256_file(csv_path),
        'note': 'Metadata only; no sample downloaded. Not the full MalwareBazaar dump: only families reachable '
                'by the frozen rule, at most 1000 newest entries per family. UNATTRIBUTED (n/a) samples are '
                'not reachable by get_siginfo.',
    }
    with (out_dir / 'fetch_report.json').open('x', encoding='utf-8') as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2, sort_keys=True)
    return report


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--recent-csv', required=True, help='existing MalwareBazaar recent.csv (rule b)')
    ap.add_argument('--out-dir', required=True, help='new folder; refused if it exists')
    args = ap.parse_args(argv)
    try:
        report = fetch(args)
    except FetchError as exc:
        print(f'fetch_metadata error: {exc}', file=sys.stderr)
        return 2
    print(json.dumps({'signatures': report['signatures']['count'], 'csv_rows': report['counts']['csv_rows'],
                      'siginfo_at_limit': report['counts']['siginfo_at_limit'],
                      'output_csv': str(Path(args.out_dir) / report['output_csv'])}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
