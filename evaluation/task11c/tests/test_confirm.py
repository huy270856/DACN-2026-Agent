"""Confirmatory driver. The rehearsal runs the real driver and arms on DEV with a mock HTTP server (MOCK_LLM, no Ollama).

It shows that the machinery works; it is no evidence of model behaviour. Needs the DEV files and capa on D: or is skipped.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(DIR))
import confirm  # noqa: E402
import make_freeze  # noqa: E402

DEV = Path('D:/dacn_task11c/dev')
CONFIG = confirm.read(DIR / 'arms' / 'config.json')


class Mock(BaseHTTPRequestHandler):
    fail_next = 0
    calls = 0

    def send(self, value, code=200):
        data = json.dumps(value).encode()
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send({'version': CONFIG['pins']['ollama_version']} if self.path.endswith('version')
                  else {'models': [{'name': CONFIG['slm']['model'], 'digest': CONFIG['slm']['digest']}]})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        Mock.calls += 1
        if Mock.fail_next:
            Mock.fail_next -= 1
            return self.send({'error': 'mock failure'}, 500)
        p = body['format']['properties']
        if 'action' in p:
            handle = p['candidates']['items']['properties']['function']['enum'][0]
            answer = {'work': '', 'candidates': [{'function': handle, 'why': ''}], 'action': p['action']['enum'][0]}
        else:
            answer = {'body': '', 'delivers': '', 'own_work': 'FOLDED_VALUE (CHECKSUM)', 'own_work_2': 'NOTHING_OF_THIS (NONE)', 'own_lines': [1], 'own_lines_2': [],
                      'imports': [{'name': n, 'label': 'NONE', 'lines': []} for n in p['imports']['items']['properties']['name']['enum'] if n != 'none']}
        self.send({'message': {'content': json.dumps(answer)}, 'done': True, 'done_reason': 'stop', 'prompt_eval_count': 5000, 'eval_count': 50})

    def log_message(self, *a):
        pass


@pytest.fixture
def rehearsal(tmp_path):
    if not DEV.exists() or not Path(CONFIG['capa']['python']).exists():
        pytest.skip('needs the DEV files and the capa environment on D:')
    server = HTTPServer(('127.0.0.1', 0), Mock)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    s = confirm.Setup(split='DEV', data=DEV, out=tmp_path / 'out', results=tmp_path / 'results', freeze=tmp_path / 'FREEZE.json',
                      counts={'1a': 20, '1b': 8}, mock_host='http://127.0.0.1:%d' % server.server_port)
    confirm.write_new(s.freeze, make_freeze.build(DEV, 'FROZEN'))
    yield s
    server.shutdown()


def test_dev_rehearsal_end_to_end(rehearsal):
    s = rehearsal
    for step in (lambda: confirm.seal(s, '1a'), lambda: confirm.score(s, '1a'), lambda: confirm.run(s, '1b')):
        with pytest.raises(SystemExit):                                  # nothing works out of order
            step()
    Mock.fail_next = 4                                                   # 3 starts allowed per run, so A2 must stop the batch
    with pytest.raises(SystemExit, match='A2 stopped'):
        confirm.run(s, '1a')
    assert not (s.out / '1a/A3').exists()
    with pytest.raises(SystemExit, match='A2 stopped'):                  # the limit is not reset by starting again
        confirm.run(s, '1a')
    with pytest.raises(SystemExit, match='no result file'):
        confirm.seal(s, '1a')

    s.out = s.out.parent / 'second'                                      # a fresh rehearsal with one recoverable failure
    Mock.fail_next = 1
    confirm.run(s, '1a')
    given = confirm.read(s.out / '1a/items.json')
    assert len(given) == 20 and all(set(i) == {'id', 'program', 'address'} for i in given)
    calls = Mock.calls
    confirm.run(s, '1a')                                                 # finished arms are not run again
    assert Mock.calls == calls
    with pytest.raises(SystemExit, match='not sealed'):
        confirm.score(s, '1a')
    confirm.seal(s, '1a')
    sealed = confirm.read(s.out / '1a/SEAL.json')
    assert sealed['llm'] == 'MOCK_LLM' and {a: v['runs'] for a, v in sealed['arms'].items()} == {'A0': 20, 'A1': 24, 'A2': 40, 'A3': 40}   # A1: 4 capa runs + 20 items
    assert sealed['arms']['A2']['infrastructure_aborts'] == 1 and sealed['arms']['A2']['starts'] == 41
    for step in (confirm.run, confirm.seal):
        with pytest.raises(SystemExit):
            step(s, '1a')

    trace = next((s.out / '1a/A3/runs').iterdir())
    raw = trace.read_bytes()
    trace.write_bytes(raw + b' ')
    with pytest.raises(SystemExit, match='differs from its seal'):
        confirm.score(s, '1a')
    trace.write_bytes(raw)
    confirm.score(s, '1a')
    with pytest.raises(SystemExit, match='already scored'):
        confirm.score(s, '1a')
    record = confirm.read(s.results / '1a/SCORE.json')
    assert record['score']['decision'] == 'FAIL' and record['score']['arms']['A3']['n'] == 20
    assert {a: (f['failed'], f['of']) for a, f in record['failures'].items()} == {'A0': (0, 20), 'A1': (0, 20), 'A2': (0, 40), 'A3': (0, 40)}
    assert len(record['capa_programs']) == 4 and all(r['status'] == 'OK' for r in record['capa_programs'].values())
    assert record['secondary_without_failed_capa_programs'] == {'excluded_programs': [], 'A3_minus_A1': record['score']['A3_minus']['A1']}
    assert len(confirm.read(s.results / '1a/log_A2.json')['aborts']) == 1
    with pytest.raises(SystemExit, match='1A decision is FAIL'):
        confirm.run(s, '1b')

    path = s.out / '1a/SCORE.json'                                       # only to exercise the 1B machinery
    for decision in ('CONDITIONAL', 'PASS'):
        record['score']['decision'] = decision
        path.write_text(json.dumps(record), encoding='utf-8')
        if decision == 'CONDITIONAL':
            with pytest.raises(SystemExit, match='CONDITIONAL'):
                confirm.run(s, '1b')
    confirm.run(s, '1b')
    assert all(set(i) == {'id', 'program', 'question'} for i in confirm.read(s.out / '1b/items.json'))
    confirm.seal(s, '1b')
    confirm.score(s, '1b')
    out = confirm.read(s.results / '1b/SCORE.json')['score']
    assert out['decision'] in ('SLM_KEEPS_STEP_CHOICE', 'INCONCLUSIVE', 'CODE_CHOOSES') and len(out['N2']['success']) == 8


def test_failed_units_are_expected_and_reported(tmp_path, monkeypatch):
    given = [{'id': 'a', 'program': 'p1'}, {'id': 'b', 'program': 'p2'}]
    monkeypatch.setattr(confirm, 'items', lambda s, stage: given)
    s = confirm.Setup(out=tmp_path)
    for path, status in (('1a/A1/runs/capa_p1', 'FAILED'), ('1a/A1/runs/capa_p2', 'OK'), ('1b/N2/runs/a_map', 'OK'), ('1b/N2/runs/b_map', 'FAILED')):
        confirm.write_new(tmp_path / (path + '.json'), {'status': status})
    assert confirm.expected_runs(s, '1a', 'A1') == {'capa_p1.json', 'capa_p2.json', 'b.json'}
    assert confirm.expected_runs(s, '1b', 'N2') == {'a_map.json', 'b_map.json', 'a_42.json', 'a_7.json'}
    assert confirm.expected_runs(s, '1a', 'A0') == {'a.json', 'b.json'}
    good = {'status': 'OK', 'labels': []}
    f = confirm.failure_summary({'A1': {'a': {'all': {'status': 'TIMEOUT', 'labels': [], 'reason': 'CAPA_TIMEOUT'}}, 'b': {'all': good}},
                                 'A3': {'a': {'42': {'status': 'INVALID_OUTPUT', 'labels': []}, '7': good}}, 'N1': {'a': [['FAILED', 'FAILED']], 'b': [['x', 'y']]}})
    assert f['A1'] == {'failed': 1, 'of': 2, 'reasons': {'CAPA_TIMEOUT': 1}, 'items': ['a']}
    assert f['A3']['reasons'] == {'INVALID_OUTPUT': 1} and (f['N1']['failed'], f['N1']['of']) == (1, 2)
    out = {'arms': {'A3': {'correct': {'a': 1, 'b': 0}}, 'A1': {'correct': {'a': 0, 'b': 0}}}}
    r = confirm.without_failed_capa(out, {'a': {'program': 'p1'}, 'b': {'program': 'p2'}}, {'p1': {'status': 'FAILED'}, 'p2': {'status': 'OK'}})
    assert r['excluded_programs'] == ['p1'] and (r['A3_minus_A1']['difference'], r['A3_minus_A1']['n']) == (0, 1)


def test_changed_input_stops_the_preflight(rehearsal):
    s = rehearsal
    assert confirm.preflight_errors(s) == []
    frozen = confirm.read(s.freeze)
    frozen['repo']['arms/nav.py'] = frozen['data'][next(iter(frozen['data']))] = '0' * 64
    frozen['status'] = 'DRAFT'
    s.freeze.write_text(json.dumps(frozen), encoding='utf-8')
    errors = '\n'.join(confirm.preflight_errors(s))
    assert 'repo differs: arms/nav.py' in errors and 'data differs: export/' in errors and 'DRAFT' in errors
    with pytest.raises(SystemExit):
        confirm.run(s, '1a')


def test_arms_are_the_authors_files():
    frozen = confirm.read(DIR / 'arms_freeze.json')
    assert {p.relative_to(DIR / 'arms').as_posix() for p in (DIR / 'arms').rglob('*') if p.is_file() and '__pycache__' not in p.parts} == set(frozen)
    assert all(make_freeze.sha256(DIR / 'arms' / k) == v for k, v in frozen.items())


def test_frozen_status_means_matching_files():
    path = DIR / 'FREEZE.json'
    if not path.exists() or confirm.read(path)['status'] != 'FROZEN':
        pytest.skip('protocol is not frozen yet')
    assert confirm.read(path)['repo'] == make_freeze.repo_files()


def test_simulation_is_synthetic_and_strict():
    import simulate_api_condition as sim
    sizes = sim.program_sizes()
    assert sum(sizes) == 60
    assert sim.worse_rate(sizes, 0, 0, 5) == 0 and sim.worse_rate(sizes, 0, 20, 20) == 1


def test_nothing_is_overwritten(tmp_path):
    confirm.write_new(tmp_path / 'a.json', {})
    with pytest.raises(SystemExit):
        confirm.write_new(tmp_path / 'a.json', {'x': 1})
