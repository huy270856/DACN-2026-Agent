"""MOCK_LLM tests of the SLM arms, navigation, capa attribution and the runner. Not evidence of model behaviour."""
import io
import json
import sys
import urllib.error
from pathlib import Path

import pytest

ARMS = Path(__file__).parents[1] / 'arms'
sys.path.insert(0, str(ARMS))
import a1_capa  # noqa: E402
import llm  # noqa: E402
import nav  # noqa: E402
import run  # noqa: E402
import slm  # noqa: E402
from common import LABELS, Program, call_arguments, load_items, read_json, write_json  # noqa: E402

CONFIG = read_json(ARMS / 'config.json')
SLM, NAV = CONFIG['slm'], {**CONFIG['slm'], **CONFIG['nav']}
MD = 'LABEL TEXT'


def fn(address, code='', apis=(), strings=(), callers=(), callees=(), size=100):
    return {'address': address, 'size': size, 'decompiled': True, 'decompile_error': '', 'apis': list(apis), 'strings': list(strings),
            'callers': list(callers), 'callees': list(callees), 'pseudocode': '\nvoid FUN_%s(void)\n\n{\n  %s\n  return;\n}\n' % (address[2:], code)}


@pytest.fixture
def export(tmp_path):
    functions = [
        fn('0x401000', 'FUN_00401100();\n  FUN_00401200();', callees=['0x401100', '0x401200', '0x401300']),
        fn('0x401100', 'recv(s,b,1,0);', ['recv'], ['received data'], ['0x401000'], ['0x401300']),
        fn('0x401200', 'send(s,b,1,0);', ['send'], ['ready'], ['0x401000']),
        fn('0x401300', 'x = 1;', callers=['0x401000', '0x401100']),
        fn('0x401400', 'x = 2;'), fn('0x401500', 'x = 3;'), fn('0x401600', 'x = 4;'),
        fn('0x402000', '_set_app_type(1);', ['_set_app_type']), fn('0x402100', 'y = 1;', callers=['0x402000'])]
    write_json(tmp_path / 'export' / 'p1.json', {'binary_sha256': 'x', 'functions': functions})
    return tmp_path


def reply(content, prompt=2000, out=50, **more):
    return json.dumps({'message': {'role': 'assistant', 'content': content if isinstance(content, str) else json.dumps(content)}, 'done': True,
                       'done_reason': 'stop', 'prompt_eval_count': prompt, 'eval_count': out, **more}).encode()


class Fake:
    def __init__(self, *answers):
        self.answers, self.requests = list(answers), []

    def __call__(self, path, body, timeout):
        self.requests.append(body)
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return a


def view(export):
    return Program(export / 'export/p1.json').view('0x401100')


# ---- fairness of A2 / A3 ----

def test_a2_and_a3_differ_only_by_the_code(export):
    v = view(export)
    a2, a3 = slm.messages(v, False, MD), slm.messages(v, True, MD)
    assert a2[0] == a3[0] and MD in a2[0]['content']
    text = a3[1]['content'].replace(slm.IMPORT_LINE, '').replace(slm.OWN_LINE, '').splitlines()
    assert [l for l in text if not l.startswith('Decompiled body') and not (l[:1].isdigit() and ': ' in l[:5])] == a2[1]['content'].splitlines()
    assert 'recv(s,b,1,0);' in a3[1]['content'] and 'recv(s,b,1,0);' not in a2[1]['content']
    s2, s3 = slm.schema(v, False)['properties'], slm.schema(v, True)['properties']
    assert set(s3) - set(s2) == {'own_lines', 'own_lines_2'} and s2['own_work'] == s3['own_work']


def test_prompt_has_no_hint_that_a_label_exists():
    assert 'NONE in every place is a correct answer' in slm.TASK and 'at least one' not in (slm.SYSTEM + slm.TASK).lower()


def test_items_lose_every_answer_field(tmp_path):
    write_json(tmp_path / 'f.json', [{'id': 'f1', 'program': 'p1', 'address': '0x1', 'labels': ['NETWORK'], 'function': 'secret', 'justification': 'x'}])
    assert load_items(tmp_path / 'f.json') == [{'id': 'f1', 'program': 'p1', 'address': '0x1'}]


# ---- validation ----

NOTHING, FOLDED = 'NOTHING_OF_THIS (NONE)', 'FOLDED_VALUE (CHECKSUM)'


def answer(label='NONE', lines=(), own=NOTHING, own_lines=(), name='recv'):
    return {'body': 'b', 'delivers': 'd', 'imports': [{'name': name, 'label': label, 'lines': list(lines)}], 'own_work': own, 'own_work_2': NOTHING,
            'own_lines': list(own_lines), 'own_lines_2': []}


def test_valid_answers_including_the_empty_one(export):
    v = view(export)
    r = slm.run(v, True, MD, SLM, 42, opener=Fake(reply(answer('NETWORK', [4], FOLDED, [4, 5]))))
    assert r['labels'] == ['NETWORK', 'CHECKSUM'] and r['cited'][0] == {'label': 'NETWORK', 'line': 4, 'text': '  recv(s,b,1,0);'}
    assert slm.to_result(r, v['code']) == {'status': 'OK', 'labels': ['NETWORK', 'CHECKSUM'], 'seconds': r['seconds'], 'citations': [True] * 3}
    r = slm.run(v, False, MD, SLM, 42, opener=Fake(reply(answer())))
    assert r['status'] == 'OK' and r['labels'] == []


def test_an_implausible_label_passes(export):
    r = slm.run(view(export), True, MD, SLM, 7, opener=Fake(reply(answer('REGISTRY', [1]))))
    assert r['labels'] == ['REGISTRY'] and len(r['calls']) == 1


@pytest.mark.parametrize('bad', ['{"body": "x', answer('MALWARE', [1]), answer('NETWORK', [99]), answer('NETWORK', []), answer(own=FOLDED), answer(own='CHECKSUMS')])
def test_one_repair_then_failure(export, bad):
    fake = Fake(reply(bad), reply(answer()))
    assert slm.run(view(export), True, MD, SLM, 42, opener=fake)['status'] == 'OK'
    assert 'format error' in fake.requests[1]['messages'][-1]['content']
    r = slm.run(view(export), True, MD, SLM, 42, opener=Fake(reply(bad), reply(bad)))
    assert (r['status'], r['reason'], len(r['calls'])) == ('FAILED', 'INVALID_OUTPUT', 2)
    assert slm.to_result(r, '')['status'] == 'INVALID_OUTPUT'


def test_cut_off_answer_is_not_accepted_and_repair_options_apply(export):
    cut = reply(answer(), done_reason='length')
    assert slm.run(view(export), True, MD, SLM, 42, opener=Fake(cut, cut))['reason'] == 'INVALID_OUTPUT'
    fake = Fake(cut, reply(answer()))
    assert slm.run(view(export), True, MD, {**SLM, 'think': True, 'repair_options': {'think': False}}, 42, opener=fake)['status'] == 'OK'
    assert [r['think'] for r in fake.requests] == [True, False]


@pytest.mark.parametrize('answer', [reply({'findings': []}, prompt=SLM['num_ctx']), reply({'findings': []}, prompt=3),
                                    urllib.error.HTTPError('u', 400, 'x', {}, io.BytesIO(b'input length exceeds the context length'))])
def test_context_overflow(export, answer):
    assert slm.run(view(export), True, MD, SLM, 42, opener=Fake(answer))['reason'] == 'CONTEXT_OVERFLOW'


def test_timeout_is_an_slm_failure_and_connection_error_is_not(export):
    assert slm.run(view(export), True, MD, SLM, 42, opener=Fake(TimeoutError()))['reason'] == 'TIMEOUT'
    assert slm.run(view(export), True, MD, SLM, 42, opener=Fake(urllib.error.URLError(TimeoutError())))['reason'] == 'TIMEOUT'
    for e in (ConnectionRefusedError(), urllib.error.HTTPError('u', 500, 'x', {}, io.BytesIO(b'boom')), b'not json'):
        with pytest.raises(llm.InfrastructureError):
            slm.run(view(export), True, MD, SLM, 42, opener=Fake(e))


# ---- navigation ----

Q = 'How are arriving bytes received from a client, and how are waiting bytes sent?'


def test_map_mandatory_and_n0(export):
    m = nav.Map(Program(export / 'export/p1.json'), Q)
    assert set(m.mandatory()) == {'0x401100', '0x401200'} and {'0x402000', '0x402100'} == m.runtime
    opened = nav.run_n0(m)
    assert opened[:2] == m.mandatory() and len(opened) == 6 == len(set(opened)) and not set(opened) & m.runtime


def test_n1_draws_are_reproducible_and_in_budget(export):
    m = nav.Map(Program(export / 'export/p1.json'), Q)
    a, b = nav.draws_n1(m, NAV, 20, 7, 'q1'), nav.draws_n1(m, NAV, 20, 7, 'q1')
    assert a == b and len({tuple(x) for x in a}) > 1
    assert all(len(x) == 6 == len(set(x)) and x[:2] == m.mandatory() for x in a)


def step(action):
    return reply({'missing': 'm', 'action': action})


def test_n2_only_valid_handles_and_shared_budget(export):
    m = nav.Map(Program(export / 'export/p1.json'), Q)
    fake = Fake(step('OPEN_FUNCTION(C4)'), step('SHOW_CALLERS(C2)'), step('QUERY_STRINGS'), step('OPEN_FUNCTION(C1)'))
    r = nav.run_n2(m, NAV, 42, opener=fake)
    assert r['status'] == 'OK' and r['opened'] == m.mandatory() + ['0x401300', '0x401000']        # lookups use a step
    for request in fake.requests:
        valid = request['format']['properties']['action']['enum']
        assert 'ANSWER' in valid and all(not a.startswith('OPEN') or a[14:-1] in m.address for a in valid)
    assert 'OPEN_FUNCTION(C4)' not in fake.requests[1]['format']['properties']['action']['enum']


def test_n2_free_address_is_refused_and_stop_is_allowed(export):
    m = nav.Map(Program(export / 'export/p1.json'), Q)
    r = nav.run_n2(m, NAV, 42, opener=Fake(step('OPEN_FUNCTION(0x401300)'), step('OPEN_FUNCTION(0x401300)')))
    assert nav.to_result(r) == {'status': 'INVALID_OUTPUT', 'opened': m.mandatory()}
    assert nav.to_result(nav.run_n2(m, NAV, 42, opener=Fake(step('ANSWER')))) == {'status': 'OK', 'opened': m.mandatory()}


def test_menu_stays_bounded_for_1100_functions(tmp_path):
    write_json(tmp_path / 'p.json', {'binary_sha256': 'x', 'functions': [
        fn(hex(0x401000 + 64 * i), 'x = %d;' % i, callers=['0x401000'] if i else [], callees=[hex(0x401000 + 64 * j) for j in range(1, 300)] if not i else [],
           strings=['text %d' % i]) for i in range(1100)]})
    m = nav.Map(Program(tmp_path / 'p.json'), Q)
    menu = nav.Menu(m, NAV['menu_size'], NAV['menu_near'], NAV['lookup_size'])
    opened = ['0x401000', m.order[0]]
    options = menu.functions(opened, [])
    assert len(options) <= NAV['menu_size']
    assert sum(len(x['content']) for x in nav.messages_n2(m, options, opened, [], 0, NAV)) < 24000


# ---- capa attribution ----

def test_capa_matches_go_to_their_function():
    rule = lambda scope, *where: {'meta': {'scopes': {'static': scope}}, 'matches': [[{'type': 'absolute', 'value': w} if w else {'type': 'no address'}, {}] for w in where]}
    capa = {'meta': {'analysis': {'feature_counts': {'functions': [{'address': {'value': 0x401000}}, {'address': {'value': 0x401100}}]},
                                  'layout': {'functions': [{'address': {'value': 0x401000}, 'matched_basic_blocks': [{'address': {'value': 0x401010}}]}]}}},
            'rules': {'R1': rule('function', 0x401000), 'R2': rule('basic block', 0x401010), 'R3': rule('instruction', 0x401105), 'R4': rule('file', None)}}
    functions = [{'address': '0x401000', 'size': 0x80}, {'address': '0x401100', 'size': 0x40}]
    mapping = {'rules': {'R1': {'labels': ['NETWORK']}, 'R2': {'labels': ['FILE_READ']}, 'R3': {'labels': []}, 'R4': {'labels': ['CHECKSUM']}}}
    items = [{'id': 'a', 'address': '0x401000'}, {'id': 'b', 'address': '0x401100'}, {'id': 'c', 'address': '0x401200'}]
    got = a1_capa.classify(items, {'status': 'OK', 'capa': capa}, functions, mapping)
    assert got['a']['labels'] == ['FILE_READ', 'NETWORK'] and got['b']['labels'] == [] and got['c']['note'] == 'FUNCTION_NOT_FOUND_BY_CAPA'


def test_mapping_covers_the_whole_rule_set_with_known_labels():
    m = read_json(ARMS / 'capa_mapping.json')
    assert m['rules_total'] == len(m['rules']) > 1000 and all(set(r['labels']) <= set(LABELS) for r in m['rules'].values())


# ---- runner ----

class Server:
    """Fake clock, and a server that is down during the given periods of it."""

    def __init__(self, monkeypatch, *down, digest_ok=True, version=CONFIG['pins']['ollama_version']):
        self.now, self.down, self.digest_ok, self.version, self.checks = 0.0, list(down), digest_ok, version, 0
        monkeypatch.setattr(run.llm, 'server_identity', self.identity)
        monkeypatch.setattr(run.time, 'sleep', self.sleep)
        monkeypatch.setattr(run.time, 'monotonic', lambda: self.now)

    def sleep(self, seconds):
        self.now += seconds

    def up(self):
        return not any(a <= self.now < b for a, b in self.down)

    def identity(self, model, digest):
        self.checks += 1
        if not self.up():
            raise llm.InfrastructureError('server check: refused') from ConnectionRefusedError()
        if not self.digest_ok:
            raise llm.InfrastructureError('model digest is other')
        return self.version


def lines(path):
    return [json.loads(l) for l in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def dying(server, seconds, after=None):
    """An SLM run during which the server dies for `seconds`; later calls succeed unless `after` says otherwise."""
    calls = []

    def function():
        calls.append(server.now)
        if len(calls) <= (after or 1):
            server.down.append((server.now, server.now + seconds))
            raise llm.InfrastructureError('connection reset')
        return {'status': 'OK', 'n': len(calls)}
    function.calls = calls
    return function


def test_server_dies_and_returns_within_the_wait(tmp_path, monkeypatch):
    s = Server(monkeypatch)
    f = dying(s, 95)
    assert run.one_run(tmp_path, 'f1_42', 3, f, config=CONFIG) == {'status': 'OK', 'n': 2} and f.calls == [0, 100]
    assert [(a['cause'], a['start']) for a in lines(tmp_path / 'aborts.jsonl')] == [('OUTAGE', 1)]
    assert len(lines(tmp_path / 'attempts.jsonl')) == 2                                  # waiting logged no start


def test_server_stays_away_and_the_same_command_continues_later(tmp_path, monkeypatch):
    s = Server(monkeypatch)
    f = dying(s, 5000)
    with pytest.raises(SystemExit, match='continues later'):
        run.one_run(tmp_path, 'f1_42', 3, f, config=CONFIG)
    assert s.now == 600 and len(f.calls) == 1
    with pytest.raises(SystemExit, match='continues later'):                             # still down: no start is used
        run.one_run(tmp_path, 'f1_42', 3, f, config=CONFIG)
    assert len(lines(tmp_path / 'attempts.jsonl')) == 1
    s.now = 6000
    assert run.one_run(tmp_path, 'f1_42', 3, f, config=CONFIG)['status'] == 'OK'


def test_many_outages_never_block(tmp_path, monkeypatch):
    f = dying(Server(monkeypatch), 30, after=7)
    assert run.one_run(tmp_path, 'f1_42', 3, f, config=CONFIG) == {'status': 'OK', 'n': 8} and run.uncounted(tmp_path, 'f1_42') == 7
    assert run.uncounted(tmp_path, 'f1_4') == 0


def test_three_failures_with_a_healthy_server_are_final(tmp_path, monkeypatch):
    s, calls = Server(monkeypatch), []

    def error_500():
        calls.append(1)
        raise llm.InfrastructureError('HTTP 500')
    for _ in range(2):                                                                   # the second command does not continue
        with pytest.raises(SystemExit, match='BLOCKED'):
            run.one_run(tmp_path, 'f1_42', 3, error_500, config=CONFIG)
        assert len(calls) == 3 and s.now == 0
    assert [a['cause'] for a in lines(tmp_path / 'aborts.jsonl')] == ['SERVER_HEALTHY'] * 3 and not (tmp_path / 'runs/f1_42.json').exists()


def test_outages_and_healthy_failures_are_counted_apart(tmp_path, monkeypatch):
    s, calls = Server(monkeypatch), []

    def mixed():
        calls.append(1)
        if len(calls) in (1, 3):
            s.down.append((s.now, s.now + 20))
        raise llm.InfrastructureError('x')
    with pytest.raises(SystemExit, match='BLOCKED'):
        run.one_run(tmp_path, 'f1_42', 3, mixed, config=CONFIG)
    assert len(calls) == 5


@pytest.mark.parametrize('wrong', [{'digest_ok': False}, {'version': '0.0.1'}])
def test_wrong_server_stops_at_once(tmp_path, monkeypatch, wrong):
    s = Server(monkeypatch, **wrong)
    with pytest.raises(run.WrongServer):                                                 # before the first start
        run.one_run(tmp_path, 'f1_42', 3, broken, config=CONFIG)
    assert s.checks == 1 and s.now == 0 and not (tmp_path / 'attempts.jsonl').exists()
    s = Server(monkeypatch)

    def replaced():
        s.digest_ok, s.version = wrong.get('digest_ok', True), wrong.get('version', s.version)
        raise llm.InfrastructureError('reset')
    with pytest.raises(run.WrongServer):                                                 # after an abort
        run.one_run(tmp_path, 'f1_42', 3, replaced, config=CONFIG)
    assert [a['cause'] for a in lines(tmp_path / 'aborts.jsonl')] == ['WRONG_SERVER'] and run.uncounted(tmp_path, 'f1_42') == 1


def test_killed_slm_starts_count(tmp_path, monkeypatch):
    Server(monkeypatch)
    (tmp_path / 'attempts.jsonl').write_text(''.join(json.dumps({'run': 'f1_42', 'start': i}) + '\n' for i in (1, 2, 3)), encoding='utf-8')
    with pytest.raises(SystemExit, match='BLOCKED'):
        run.one_run(tmp_path, 'f1_42', 3, lambda: {'status': 'OK'}, config=CONFIG)


def test_real_client_error_for_a_dead_server_is_an_outage(monkeypatch):
    def refused(*a, **k):
        raise urllib.error.URLError(ConnectionRefusedError())
    monkeypatch.setattr(llm, '_open', refused)
    assert 'server check' in run.server_error(CONFIG)
    answers = {'/api/version': {'version': CONFIG['pins']['ollama_version']}, '/api/tags': {'models': [{'name': SLM['model'], 'digest': 'other'}]}}
    monkeypatch.setattr(llm, '_open', lambda path, *a, **k: json.dumps(answers[path]).encode())
    with pytest.raises(run.WrongServer):
        run.server_error(CONFIG)


def test_one_attempt_resume_and_infrastructure_restart(tmp_path, monkeypatch):
    Server(monkeypatch)
    calls = []

    def flaky():
        calls.append(1)
        if len(calls) == 1:
            raise llm.InfrastructureError('refused')
        return {'status': 'FAILED', 'reason': 'TIMEOUT'}
    assert run.one_run(tmp_path, 'f1_42', 3, flaky, config=CONFIG)['reason'] == 'TIMEOUT'
    assert run.one_run(tmp_path, 'f1_42', 3, flaky, config=CONFIG)['reason'] == 'TIMEOUT' and len(calls) == 2        # an SLM failure is final
    assert len((tmp_path / 'attempts.jsonl').read_text().splitlines()) == 2 and (tmp_path / 'aborts.jsonl').exists()

    def down():
        raise llm.InfrastructureError('refused')
    with pytest.raises(SystemExit):
        run.one_run(tmp_path, 'f2_42', 3, down, config=CONFIG)
    assert not (tmp_path / 'runs/f2_42.json').exists()


def broken(*_a, **_k):
    raise RuntimeError('boom')


def test_deterministic_unit_three_starts_then_terminal_failure(tmp_path, monkeypatch):
    Server(monkeypatch)
    calls = []

    def second_time():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError('once')
        return {'status': 'OK'}
    assert run.one_run(tmp_path, 'a', 3, second_time, True) == {'status': 'OK'} and run.starts_of(tmp_path, 'a') == 2
    r = run.one_run(tmp_path, 'b', 3, broken, True)
    assert (r['status'], r['reason'], r['error'], r['starts']) == ('FAILED', 'ARM_EXCEPTION', 'RuntimeError: boom', 3)
    assert run.one_run(tmp_path, 'b', 3, second_time, True) == r                     # terminal, not started again
    assert len((tmp_path / 'aborts.jsonl').read_text().splitlines()) == 4            # every abort is logged
    with pytest.raises(RuntimeError):                                                # an SLM run still stops on a program error
        run.one_run(tmp_path, 'c', 3, broken, config=CONFIG)


@pytest.mark.parametrize('killed, ends', [(1, 'OK'), (2, 'OK'), (3, 'FAILED')])
def test_killed_process_does_not_block_a_unit(tmp_path, killed, ends):
    (tmp_path / 'attempts.jsonl').write_text(''.join(json.dumps({'run': 'f1', 'start': i + 1}) + '\n' for i in range(killed)), encoding='utf-8')
    assert run.one_run(tmp_path, 'f1', 3, lambda: {'status': 'OK'}, True)['status'] == ends


def scorer():
    import importlib.util
    spec = importlib.util.spec_from_file_location('scorer', Path(__file__).parents[2] / 'handout/scorer.py')
    module = importlib.util.module_from_spec(spec)
    keep, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    spec.loader.exec_module(module)
    sys.dont_write_bytecode = keep
    return module


def arguments(export, arm, what):
    import types
    write_json(export / 'items.json', [{'id': 'x1', 'program': 'p1', 'address': '0x401100', 'question': Q}])
    (export / 'labels.md').write_text(MD, encoding='utf-8')
    return types.SimpleNamespace(arm=arm, what=what, items=export / 'items.json', export=export / 'export', stripped=export, labels_md=export / 'labels.md', out=export / 'out')


def test_a0_failure_is_wrong_and_claims_nothing(export, monkeypatch):
    monkeypatch.setattr(run.a0_rules, 'classify', broken)
    run.run_1a(arguments(export, 'A0', '1a'), CONFIG)
    got = read_json(export / 'out/results_A0.json')
    assert got['x1']['all'] == {'status': 'INVALID_OUTPUT', 'labels': [], 'reason': 'ARM_EXCEPTION', 'error': 'RuntimeError: boom'}
    s = scorer().score_arm(got, {'x1': {'program': 'p1', 'labels': ['NETWORK']}}, True)
    assert (s['n'], s['n_correct'], s['per_seed']['42']['failures'], s['false_claims']) == (1, 0, 1, 0)


def test_navigation_failure_is_wrong_in_every_arm(export, monkeypatch):
    monkeypatch.setattr(run.nav, 'Map', broken)
    monkeypatch.setattr(run, 'server', lambda *a: None)
    got = {}
    for arm in ('N0', 'N1', 'N2'):
        a = arguments(export, arm, '1b')
        a.out = export / arm
        run.run_1b(a, CONFIG)
        got[arm] = read_json(a.out / ('results_%s.json' % arm))
    s = scorer().score_1b(got['N0'], got['N1'], got['N2'], {'x1': {'program': 'p1', 'targets': ['0x401100', '0x401200']}})
    assert s['N0']['success'] == s['N2']['success'] == {'x1': 0} and s['N1_rate'] == 0 and s['N0']['per_seed']['42']['failures'] == 1


CAPA_JSON = {'meta': {'analysis': {'feature_counts': {'functions': [{'address': {'value': 0x401100}}]}, 'layout': {'functions': []}}}, 'rules': {}}


@pytest.mark.parametrize('outcomes, status, starts', [(['crash', 'ok'], 'OK', 2), (['crash'] * 3, 'CAPA_FAILED', 3), (['timeout'] * 3, 'CAPA_TIMEOUT', 3), (['no json'] * 3, 'CAPA_FAILED', 3)])
def test_capa_failure_is_restarted_and_differs_from_no_match(export, monkeypatch, outcomes, status, starts):
    (export / 'p1.exe').write_bytes(b'x')
    left = list(outcomes)

    def fake(command, capture_output, timeout):
        o = left.pop(0)
        if o == 'timeout':
            raise a1_capa.subprocess.TimeoutExpired(command, timeout)
        return a1_capa.subprocess.CompletedProcess(command, 1 if o == 'crash' else 0, json.dumps(CAPA_JSON).encode() if o == 'ok' else b'?', b'trace')
    program = Program(export / 'export/p1.json')
    a = arguments(export, 'A1', '1a')
    a.out.mkdir()
    monkeypatch.setattr(a1_capa.subprocess, 'run', fake)
    results, report = run.a1_program(a, CONFIG, 'p1', program, load_items(a.items), {'rules': {}})
    assert report['starts'] == starts and not left
    if status == 'OK':
        assert results['x1']['all'] == {'status': 'OK', 'labels': []} and report['items_without_rule'] == ['x1']
    else:
        assert report['reason'] == results['x1']['all']['reason'] == status
        assert results['x1']['all']['status'] == ('TIMEOUT' if status == 'CAPA_TIMEOUT' else 'INVALID_OUTPUT')


def test_folder_refuses_other_inputs(tmp_path):
    run.claim_folder(tmp_path, {'a': 1})
    run.claim_folder(tmp_path, {'a': 1})
    with pytest.raises(SystemExit):
        run.claim_folder(tmp_path, {'a': 2})


def test_call_arguments():
    assert call_arguments('x = ReadFile(h,(LPVOID)(p + 1),f(a,b),"a,)",0);', 'ReadFile') == [['h', '(LPVOID)(p + 1)', 'f(a,b)', '"a,)"', '0']]
    assert call_arguments('p = ReadFile;', 'ReadFile') == []


# ---- functions that Ghidra could not decompile ----

DEV = Path(__file__).parents[2] / 'handout'
QUESTIONS = load_items(DEV / 'dev_view/questions.json', ('id', 'program', 'question'))


def nulled(tmp_path, program, address, **more):
    data = read_json(DEV / 'export' / (program + '.json'))
    f = next(f for f in data['functions'] if f['address'] == address)
    f.update(pseudocode=None, decompiled=False, decompile_error='timeout', **more)
    write_json(tmp_path / 'null' / (program + '.json'), data)
    return tmp_path / 'null' / (program + '.json')


@pytest.mark.parametrize('more', [{}, {'callers': []}, {'callers': [], 'callees': []}, {'apis': [], 'strings': [], 'size': 0}, {'apis': [], 'strings': [], 'callers': [], 'callees': [], 'size': 0}])
@pytest.mark.parametrize('question', QUESTIONS, ids=lambda q: q['id'])
def test_null_pseudocode_in_every_arm(tmp_path, question, more):
    plain = nav.Map(Program(DEV / 'export' / (question['program'] + '.json')), question['question'])
    for address in {plain.mandatory()[0], plain.order[2], plain.order[-1]}:
        path = nulled(tmp_path, question['program'], address, **more)
        p = Program(path)
        assert address not in p.runtime and len(p.functions) == len(plain.program.functions)
        v = p.view(address)
        assert v['code'] == '' and v['decompiled'] is False and set(run.a0_rules.classify(v)['labels']) <= set(LABELS)
        for f in p.functions:                                                            # the other functions look the same as before
            # (a nulled runtime wrapper may lose its C name, so callers of the function itself are left out)
            if address not in f['callees'] and f['address'] != address:
                assert p.view(f['address']) == plain.program.view(f['address'])
        for with_code in (False, True):
            r = slm.run(v, with_code, MD, SLM, 42, opener=lambda path, body, timeout: reply(
                {'body': '', 'delivers': '', 'imports': [{'name': a, 'label': 'NONE', 'lines': []} for a in v['apis']], 'own_work': NOTHING, 'own_work_2': NOTHING}))
            assert r['status'] == 'OK' and slm.to_result(r, v['code'])['labels'] == []
        m = nav.Map(p, question['question'])
        n0 = nav.run_n0(m)
        assert len(set(n0)) == 6 and all(2 <= len(o) <= 6 for o in nav.draws_n1(m, NAV, 20, 7, 'q'))
        handle, seen = m.handle[address], []

        def choose(_path, body, _timeout):
            valid = body['format']['properties']['action']['enum']
            seen.append(body['messages'][1]['content'])
            return step(next((x for x in valid if x.endswith('(%s)' % handle)), valid[0]))
        r = nav.run_n2(m, NAV, 42, opener=choose)
        assert r['status'] == 'OK' and len(seen) == 4 and 2 <= len(r['opened']) <= 6
        assert nav.messages_n2(m, [], [address], [], 0, NAV) and m.line(address).startswith(handle)


def test_null_function_with_one_crt_api_is_not_taken_for_printf(tmp_path):
    crt = ['__acrt_iob_func', '__stdio_common_vfprintf']
    wrapper = {**fn('0x401100', 'x = __acrt_iob_func(1);', crt, callers=['0x401000'], size=80)}
    caller = fn('0x401000', 'FUN_00401100("a");', callees=['0x401100'])
    for apis, name in ((crt, 'printf'), (crt[1:], 'fprintf')):
        for code, expected in ((wrapper['pseudocode'], name), (None, None)):
            write_json(tmp_path / 'p.json', {'binary_sha256': 'x', 'functions': [caller, {**wrapper, 'apis': apis, 'pseudocode': code, 'decompiled': code is not None}]})
            p = Program(tmp_path / 'p.json')
            assert p.runtime.get('0x401100') == expected
            assert p.view('0x401000')['apis'] == ([expected] if expected else []) and ('FUN_00401100' in p.view('0x401000')['code']) == (expected is None)
    v = p.view('0x401100')
    assert (v['code'], v['decompiled'], v['apis']) == ('', False, crt[1:])


def test_null_pseudocode_through_the_runner(tmp_path, monkeypatch):
    import types
    monkeypatch.setattr(run, 'server', lambda *a: None)
    Server(monkeypatch)
    monkeypatch.setattr(run.slm, 'run', lambda view, *a: {'status': 'OK', 'labels': [], 'seconds': 0.0})
    monkeypatch.setattr(run.nav, 'run_n2', lambda m, *a: {'status': 'OK', 'opened': m.mandatory()})
    monkeypatch.setattr(run.a1_capa, 'run_capa', lambda *a: {'status': 'OK', 'seconds': 0, 'capa': CAPA_JSON})
    nulled(tmp_path, 'p003', '0x4026b0')
    write_json(tmp_path / 'i.json', [{'id': 'f', 'program': 'p003', 'address': '0x4026b0'}, {'id': 'g', 'program': 'p003', 'address': '0x403220'}])
    write_json(tmp_path / 'q.json', [{'id': 'q', 'program': 'p003', 'question': Q}])
    for what, arms in (('1a', ('A0', 'A1', 'A2', 'A3')), ('1b', ('N0', 'N1', 'N2'))):
        for arm in arms:
            a = types.SimpleNamespace(arm=arm, items=tmp_path / ('i.json' if what == '1a' else 'q.json'), export=tmp_path / 'null', stripped=DEV / 'stripped',
                                      labels_md=DEV / 'LABELS.md', out=tmp_path / arm)
            (run.run_1a if what == '1a' else run.run_1b)(a, {**CONFIG, 'n1_draws': 5})
            assert (a.out / ('results_%s.json' % arm)).exists() and 'FAILED' not in (a.out / ('results_%s.json' % arm)).read_text()
            assert not (a.out / 'aborts.jsonl').exists()
