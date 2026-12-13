"""TASK 14 v1.2 - fetch_metadata.py with a mocked MalwareBazaar API (no network, synthetic metadata only)."""
from __future__ import annotations

import importlib.util
import io
import json
import urllib.error
import urllib.parse
from argparse import Namespace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1] / 'evaluation' / 'task14_detector_eval'


def _load(name):
    spec = importlib.util.spec_from_file_location(f'task14f_{name}', ROOT / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fm = _load('fetch_metadata')
ss = _load('select_samples')
KEY = 'SECRET-KEY-should-never-be-written-0123456789'


def entry(n, sig, ftype='exe', day='2025-03-0{}'):
    return {'sha256_hash': f'{n:064x}', 'md5_hash': 'm', 'sha1_hash': 's', 'first_seen': day.format(n % 9 + 1) + ' 05:57:01',
            'reporter': 'r', 'file_name': f'f{n},\n"q".exe', 'file_type': ftype, 'file_type_mime': 'application/x-dosexec',
            'signature': sig, 'imphash': 'i', 'ssdeep': 'x', 'tlsh': 't', 'intelligence': {'clamav': ['A', 'B']}}


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeApi:
    def __init__(self, fail_first=0, status_for=None):
        self.calls, self.fail_first, self.status_for = [], fail_first, status_for or {}

    def __call__(self, req, timeout):
        assert req.full_url == fm.API_URL and req.get_method() == 'POST'
        assert req.get_header('Auth-key') == KEY
        form = dict(urllib.parse.parse_qsl(req.data.decode()))
        self.calls.append(form)
        if self.fail_first:
            self.fail_first -= 1
            raise urllib.error.HTTPError(fm.API_URL, 503, 'busy', {}, None)
        if form['query'] == 'get_file_type':
            assert form['limit'] == '1000'
            data = [entry(1, 'AgentTesla'), entry(2, 'n/a'), entry(3, None)] if form['file_type'] == 'exe' \
                else [entry(4, 'Lumma', 'dll')]
            return FakeResp(json.dumps({'query_status': 'ok', 'data': data}).encode())
        assert form['query'] == 'get_siginfo' and form['limit'] == '1000'
        sig = form['signature']
        if sig in self.status_for:
            return FakeResp(json.dumps({'query_status': self.status_for[sig]}).encode())
        base = {'AgentTesla': 10, 'Lumma': 20, 'Remcos': 30}[sig]
        return FakeResp(json.dumps({'query_status': 'ok', 'data': [entry(base + i, sig) for i in range(3)]}).encode())


def recent_csv(tmp_path):
    p = tmp_path / 'recent.csv'
    p.write_text('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
                 '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n'
                 f'"2025-02-01 00:00:00","{"a" * 64}","m","s","r","x.exe","exe","m","Remcos","n/a","n/a","i","x","t"\n'
                 f'"2025-02-01 00:00:00","{"b" * 64}","m","s","r","x.exe","exe","m","n/a","n/a","n/a","i","x","t"\n'
                 f'"2025-02-01 00:00:00","{"c" * 64}","m","s","r","x.exe","exe","m","Lumma","n/a","n/a","i","x","t"\n',
                 encoding='utf-8')
    return p


def client(api, sleeps=None):
    clock = iter(range(0, 10_000, 3))   # each call 3 s later: throttle never needs to wait
    return fm.Client(KEY, opener=api, sleep=(sleeps.append if sleeps is not None else lambda s: None),
                     clock=lambda: next(clock))


def test_family_rule_csv_and_report(tmp_path):
    api = FakeApi()
    out = tmp_path / 'meta'
    rep = fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(out)), client(api))
    # rule: exe+dll signatures (n/a / null dropped) + recent.csv signatures, deduped, sorted
    assert rep['signatures']['queried'] == ['AgentTesla', 'Lumma', 'Remcos']
    assert [c.get('signature') for c in api.calls if c['query'] == 'get_siginfo'] == ['AgentTesla', 'Lumma', 'Remcos']
    assert [c['file_type'] for c in api.calls if c['query'] == 'get_file_type'] == ['exe', 'dll']
    assert rep['counts']['csv_rows'] == 9 and rep['counts']['siginfo_queries'] == 3
    # raw responses kept, hashed, named by index (never by signature)
    for q in rep['queries']:
        assert fm.sha256_file(out / q['raw_file']) == q['raw_sha256'] and q['raw_file'].startswith('raw/0')
    assert fm.sha256_file(out / 'bazaar_api.csv') == rep['output_csv_sha256']
    # the key is nowhere on disk
    for p in out.rglob('*'):
        if p.is_file():
            assert KEY.encode() not in p.read_bytes()
    # select_samples parses the CSV unchanged: same columns, newline in file_name does not break rows
    rows = [ss.normalize_bazaar_row(r) for r in ss.iter_bazaar_rows(out / 'bazaar_api.csv')]
    assert len(rows) == 9 and all(r is not None for r in rows)
    assert {r[1] for r in rows} == {'AgentTesla', 'Lumma', 'Remcos'} and {r[3] for r in rows} == {'exe'}
    assert rows[0][2] == '2025-03-02'


def test_select_samples_runs_on_fetched_csv(tmp_path):
    out = tmp_path / 'meta'
    fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(out)), client(FakeApi()))
    rep = ss.select(Namespace(bazaar_csv=[str(out / 'bazaar_api.csv')], out_dir=str(tmp_path / 'plan_002'),
                              min_first_seen='2025-01-01', per_family=10, max_total=600))
    assert (tmp_path / 'plan_002' / 'to_download.txt').read_text().count('\n') == 9


def test_retry_backoff_and_throttle(tmp_path):
    sleeps = []
    api = FakeApi(fail_first=2)
    fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'm')), client(api, sleeps))
    assert sleeps[:2] == [2.0, 4.0]
    c = fm.Client(KEY, opener=FakeApi(), sleep=sleeps.append, clock=lambda: 0.0)   # zero elapsed time
    sleeps.clear()
    c.post({'query': 'get_file_type', 'file_type': 'exe', 'limit': '1000'})
    c.post({'query': 'get_file_type', 'file_type': 'exe', 'limit': '1000'})
    assert sleeps == [1.0]                                         # >= 1 s between requests


def test_retries_exhausted_and_auth_errors_fail_closed(tmp_path):
    with pytest.raises(fm.FetchError, match='RETRIES_EXHAUSTED'):
        fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'a')), client(FakeApi(fail_first=99)))

    def forbidden(req, timeout):
        raise urllib.error.HTTPError(fm.API_URL, 401, 'no', {}, None)
    with pytest.raises(fm.FetchError, match='HTTP_401'):
        fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'b')), client(forbidden))
    with pytest.raises(fm.FetchError, match='QUERY_STATUS_user_blacklisted'):
        fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'c')),
                 client(FakeApi(status_for={'Lumma': 'user_blacklisted'})))
    with pytest.raises(fm.FetchError, match='MB_AUTH_KEY_MISSING'):
        fm.Client('  ')
    with pytest.raises(fm.FetchError, match='OUT_DIR_EXISTS'):
        fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'c')), client(FakeApi()))


def test_empty_statuses_are_recorded_and_run_continues(tmp_path):
    rep = fm.fetch(Namespace(recent_csv=str(recent_csv(tmp_path)), out_dir=str(tmp_path / 'm')),
                   client(FakeApi(status_for={'Remcos': 'signature_not_found'})))
    q = [x for x in rep['queries'] if x['params'].get('signature') == 'Remcos'][0]
    assert q['query_status'] == 'signature_not_found' and q['entries'] == 0
    assert rep['counts']['csv_rows'] == 6 and rep['counts']['siginfo_empty'] == 1


def test_script_is_stdlib_and_never_downloads():
    import ast
    import sys
    tree = ast.parse((ROOT / 'fetch_metadata.py').read_text(encoding='utf-8'))
    mods = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names} | \
           {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert mods <= set(sys.stdlib_module_names) | {'__future__'}
    text = (ROOT / 'fetch_metadata.py').read_text(encoding='utf-8')
    assert "'get_file'" not in text and 'get_file&' not in text
