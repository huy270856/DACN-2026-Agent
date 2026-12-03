"""TASK 11C step 1: scorer rules (hand-computed), corpus checks, frozen manifest. Needs no Zig, Ghidra, model or D: drive."""
import collections
import json
import sys
from pathlib import Path

import pytest

DIR = Path(__file__).resolve().parents[1] / 'evaluation' / 'task11c'


@pytest.fixture(scope='module', autouse=True)
def modules():
    """Import by path without leaving generic names such as `build` behind for other tests."""
    names = ('pe', 'csource', 'build', 'corpus', 'scorer')
    saved = {n: sys.modules.pop(n, None) for n in names}
    sys.path.insert(0, str(DIR))
    try:
        import corpus
        import csource
        import scorer
        globals().update(S=scorer, C=corpus, src=csource)
        yield
    finally:
        sys.path.remove(str(DIR))
        for n in names:
            sys.modules.pop(n, None)
            if saved[n] is not None:
                sys.modules[n] = saved[n]


def answers(n_programs=4, per=4):
    """Half API (FILE_READ), half not (CHECKSUM), in every program."""
    out = {}
    for p in range(n_programs):
        for k in range(per):
            api = k % 2 == 0
            out['f%02d_%d' % (p, k)] = {'program': 'p%d' % p, 'origin': 'self' if p % 2 else 'oss',
                                       'labels': ['FILE_READ' if api else 'CHECKSUM'],
                                       'stratum': 'API_EXPOSED' if api else 'NOT_API_EXPOSED'}
    return out


def ok(labels):
    return {'status': 'OK', 'labels': list(labels)}


def slm(table, right, seeds=('42', '7')):
    return {i: {s: ok(a['labels'] if right(i) else []) for s in seeds} for i, a in table.items()}


def det(table, right):
    return {i: {'all': ok(a['labels'] if right(i) else [])} for i, a in table.items()}


def test_correct_needs_exact_set_in_both_seeds():
    t = {k: {'program': 'p', 'labels': ['FILE_READ', 'CHECKSUM']} for k in 'abcde'}
    full, missing, extra = ok(['CHECKSUM', 'FILE_READ']), ok(['FILE_READ']), ok(['FILE_READ', 'CHECKSUM', 'NETWORK'])
    r = S.score_arm({'a': {'42': full, '7': full}, 'b': {'42': full, '7': missing}, 'c': {'42': extra, '7': extra},
                     'd': {'42': full, '7': {'status': 'TIMEOUT'}}, 'e': {'42': ok([]), '7': ok([])}}, t)
    assert r['correct'] == {'a': 1, 'b': 0, 'c': 0, 'd': 0, 'e': 0}
    assert r['per_seed']['7']['failure_rate'] == 0.2
    assert (r['n'], r['per_seed']['42']['correct'], r['per_seed']['7']['correct']) == (5, 3, 1)
    assert r['per_seed']['7']['failures'] == 1
    assert r['same_answer_in_both_seeds'] == 3                       # a, c, e


def test_false_claims_use_worse_seed_and_failures_are_not_claims():
    t = {k: {'program': 'p', 'labels': ['NETWORK']} for k in 'abcd'}
    bad, good, fail = ok(['NETWORK', 'CHECKSUM']), ok(['NETWORK']), {'status': 'INVALID_OUTPUT'}
    r = S.score_arm({'a': {'42': bad, '7': bad}, 'b': {'42': good, '7': ok(['REGISTRY'])}, 'c': {'42': fail, '7': good},
                     'd': {'42': good, '7': ok([])}}, t)
    assert r['per_seed']['42']['false_claim_rate'] == 0.25
    assert (r['worse_seed'], r['false_claims']) == ('7', 2)


def test_per_label_f1_by_hand():
    t = {'a': {'program': 'p', 'labels': ['NETWORK']}, 'b': {'program': 'p', 'labels': ['NETWORK']}, 'c': {'program': 'q', 'labels': ['CHECKSUM']}}
    r = S.score_arm({'a': {'all': ok(['NETWORK'])}, 'b': {'all': ok([])}, 'c': {'all': ok(['NETWORK', 'CHECKSUM'])}}, t, True)
    f = r['per_seed']['42']['per_label']
    assert f['NETWORK'] == {'tp': 1, 'fp': 1, 'fn': 1, 'f1': 0.5}
    assert f['CHECKSUM']['f1'] == 1.0 and f['REGISTRY']['f1'] is None


def test_bootstrap_resamples_programs_not_functions():
    # two programs, means 1 and 0: a resample mean is 0, 1/2 or 1, each extreme with probability 1/4 > 2.5%
    assert S.bootstrap_ci([1] * 50 + [0] * 50, ['a'] * 50 + ['b'] * 50) == (0.0, 1.0)
    # unequal sizes: drawing one of each gives 30/40, not the mean of the two program means
    values, programs = [1] * 30 + [0] * 10, ['a'] * 30 + ['b'] * 10
    assert S.compare(dict(enumerate(values)), dict.fromkeys(range(40), 0), {i: {'program': p} for i, p in enumerate(programs)})['difference'] == 0.75
    assert S.bootstrap_ci([0.5, 0.5], ['a', 'b']) == (0.5, 0.5)
    assert S.bootstrap_ci(values, programs) == S.bootstrap_ci(values, programs)          # fixed seed


def test_better_and_worse_are_strict_at_zero():
    items = {'a': {'program': 'p'}, 'b': {'program': 'q'}}
    same = S.compare({'a': 1, 'b': 1}, {'a': 1, 'b': 1}, items)
    assert same['ci95'] == [0, 0] and not same['better'] and not same['worse']
    touch = S.compare({'a': 1, 'b': 1}, {'a': 0, 'b': 1}, items)                          # lower bound is exactly 0
    assert touch['ci95'] == [0, 1] and not touch['better']
    touch = S.compare({'a': 0, 'b': 1}, {'a': 1, 'b': 1}, items)                          # upper bound is exactly 0
    assert touch['ci95'] == [-1, 0] and not touch['worse']
    assert S.compare({'a': 1, 'b': 1}, {'a': 0, 'b': 0}, items)['better']
    assert S.compare({'a': 0, 'b': 0}, {'a': 1, 'b': 1}, items)['worse']


@pytest.mark.parametrize('false,expected', [(0, 'PASS'), (6, 'PASS'), (7, 'CONDITIONAL'), (12, 'CONDITIONAL'), (13, 'FAIL')])
def test_thresholds_on_120_functions(false, expected):
    assert S.decide_1a(True, True, True, false, 120) == expected
    assert S.decide_1a(True, False, True, false, 120) == 'FAIL'
    assert S.decide_1a(False, True, True, false, 120) == 'FAIL'
    assert S.decide_1a(True, True, False, false, 120) == 'FAIL'


def test_score_1a_end_to_end():
    t = answers()
    none = lambda i: False
    r = S.score_1a({'A0': det(t, none), 'A1': det(t, none), 'A2': slm(t, none), 'A3': slm(t, lambda i: True)}, t)
    assert r['decision'] == 'PASS' and r['A3_minus']['A0'] == {'difference': 1.0, 'ci95': [1.0, 1.0], 'better': True, 'worse': False, 'n': 16}
    assert r['parts']['API_EXPOSED']['n'] == 8 and r['parts']['oss']['n_correct']['A3'] == 8
    arms = {'A0': det(t, none), 'A1': det(t, none), 'A2': slm(t, none), 'A3': slm(t, lambda i: True)}
    arms['A3']['f00_0']['7'] = {'status': 'TIMEOUT'}                                      # 1 of 16 = 6.25% if it counted as a false claim
    r = S.score_1a(arms, t)
    assert (r['decision'], r['decision_if_failures_are_false_claims']) == ('PASS', 'CONDITIONAL')
    # only as good as one baseline: not enough
    r = S.score_1a({'A0': det(t, lambda i: True), 'A1': det(t, none), 'A2': slm(t, none), 'A3': slm(t, lambda i: True)}, t)
    assert r['decision'] == 'FAIL' and not r['A3_minus']['A0']['better'] and r['A3_minus']['A1']['better']


def test_api_loss_blocks_and_literal_reading_is_reported():
    # 10 programs with 2 API and 18 other functions. Baselines: all API right, the rest wrong. A3: the reverse.
    t = {}
    for p in range(10):
        for k in range(20):
            t['p%d_%02d' % (p, k)] = {'program': 'p%d' % p, 'origin': 'self', 'labels': ['FILE_READ' if k < 2 else 'CHECKSUM'],
                                     'stratum': 'API_EXPOSED' if k < 2 else 'NOT_API_EXPOSED'}
    api = lambda i: t[i]['stratum'] == 'API_EXPOSED'
    arms = {'A0': det(t, api), 'A1': det(t, api), 'A2': slm(t, api), 'A3': slm(t, lambda i: not api(i))}
    r = S.score_1a(arms, t)
    assert r['A3_minus']['A0']['difference'] == pytest.approx(0.8)
    assert not r['api_stratum_not_worse'] and r['decision'] == r['decision_if_conditional_ignores_api'] == 'FAIL'
    for i in [i for i in sorted(t) if api(i)][:14]:                                       # 14 of 200 = 7% false claims
        arms['A3'][i]['7'] = ok(['NETWORK'])
    r = S.score_1a(arms, t)
    assert r['decision'] == 'FAIL' and r['decision_if_conditional_ignores_api'] == 'CONDITIONAL'


def test_incomplete_or_infrastructure_results_are_refused():
    t = {'a': {'program': 'p', 'labels': ['NETWORK']}, 'b': {'program': 'p', 'labels': ['NETWORK']}}
    good = {'42': ok(['NETWORK']), '7': ok(['NETWORK'])}
    for bad in ({'a': good}, {'a': good, 'b': good, 'c': good}, {'a': good, 'b': {'42': ok([])}},
                {'a': good, 'b': {'42': ok([]), '7': {'status': 'OLLAMA_DOWN'}}}, {'a': good, 'b': {'42': ok([]), '7': ok(['MALWARE'])}}):
        with pytest.raises(ValueError):
            S.score_arm(bad, t)


def test_navigation_rules():
    q = {k: {'program': k, 'targets': ['x', 'y']} for k in 'abcd'}
    run = lambda *o, status='OK': {'status': status, 'opened': list(o)}
    hit, miss = run('x', 'm', 'y'), run('x', 'm', 'n', 'o', 'p', 'r')
    n2 = {'a': {'42': hit, '7': run('m', 'n', 'o', 'p', 'y', 'x')}, 'b': {'42': hit, '7': miss},
          'c': {'42': run('x', 'y'), '7': run('y', 'x')}, 'd': {'42': hit, '7': run('x', 'y', 'm', status='TIMEOUT')}}
    r = S.score_nav(n2, q)
    assert r['success'] == {'a': 1, 'b': 0, 'c': 1, 'd': 0}
    assert (r['per_seed']['42']['success'], r['per_seed']['7']['success']) == (4, 2)
    assert r['per_seed']['7']['failures'] == 1 and r['per_seed']['7']['stopped_early'] == 1
    for opened in (('x',), tuple('mnoprxy')):
        with pytest.raises(ValueError):
            S.score_nav({'a': {'all': run(*opened)}}, {'a': q['a']}, True)
    draws = {k: [['x', 'y']] * 250 + [['x', 'm']] * 750 for k in q}
    assert S.score_random(draws, q) == dict.fromkeys(q, 0.25)
    with pytest.raises(ValueError):
        S.score_random({k: d[:999] for k, d in draws.items()}, q)
    r = S.score_1b({k: {'all': miss} for k in q}, draws, {k: {'42': hit, '7': hit} for k in q}, q)
    assert r['decision'] == 'SLM_KEEPS_STEP_CHOICE' and r['N2_minus_N1']['difference'] == 0.75


def test_navigation_decision():
    assert [S.decide_1b(c) for c in ([0.01, 0.3], [0, 0.3], [-0.2, 0.2], [-0.3, 0], [-0.3, -0.01])] == \
        ['SLM_KEEPS_STEP_CHOICE', 'INCONCLUSIVE', 'INCONCLUSIVE', 'INCONCLUSIVE', 'CODE_CHOOSES']


def test_citation():
    code = 'void f(void)\n{\n  iVar1 = recv(s, buf,4,0);\n}'
    assert S.citation_ok('iVar1 = recv(s,buf,4,0);', code)
    assert not S.citation_ok('recv(s, buf,4,0)', code) and not S.citation_ok(' ', code)


# ---------------------------------------------------------------- corpus checks

def test_source_lookup_ignores_calls_comments_and_split_braces():
    text = ('/* f(1) { */\nint g(void) { return f(1); }\n\nstatic int\nf(int a)\n{\n#ifdef X\n  if (a) {\n#else\n  if (!a) {\n#endif\n'
            '    return 1; }\n  return 0;\n}\nint h(void) { return 2; }\n')
    (first, last, body), = src.find_all(text, 'f')
    assert (first, last) == (4, 14) and 'int h' not in body


def test_source_lookup_skips_braces_in_literals_with_escapes():
    text = r"""int f(char *s)
{
  if (*s == '\n' || *s == '}' || *s == '\'') s++;
  puts("\"}\\");
  return 1;
}
int g(void) { return 2; }
"""
    assert [h[:2] for h in src.find_all(text, 'f')] == [(1, 6)]
    assert src.blank(r"""x = '\n'; y = "a\"}\n";""").split() == ['x', '=', ';', 'y', '=', ';']


def record(*symbols):
    return {'image_base': 0x1000, 'symbols': [{'object': o, 'symbol': s, 'rva': r, 'size': 64} for o, s, r in symbols]}


def test_missing_merged_and_ambiguous_functions_are_detected():
    rec = record(('u00_a.o', 'kept', 0), ('u00_a.o', 'same1', 64), ('u01_b.o', 'same2', 64), ('u00_a.o', 'twice', 128), ('u01_b.o', 'twice', 192),
                 ('crt.o', 'runtime', 256))
    status = lambda f, s='a.c': C.locate(rec, {'function': f, 'source': s})[0]
    assert status('kept') == 'OK' and status('gone') == status('runtime') == 'NOT_IN_BINARY'
    assert status('same1') == 'MERGED_WITH:same2'
    assert status('twice') == 'OK' and status('twice', 'c.c') == 'NOT_IN_BINARY'


def test_function_checks():
    fn = {'decompiled': True, 'size': 60, 'pseudocode': 'x', 'apis': [], 'strings': []}
    run = lambda labels, **kw: C.check_function({'labels': labels}, {**fn, **kw}, {'size': 64})
    assert run(['CHECKSUM']) == [] and run(['FILE_READ'], apis=['ReadFile'], strings=['reading the file']) == []
    assert C.check_function({'labels': ['CHECKSUM']}, None, {'size': 64}) == ['NO_GHIDRA_FUNCTION_AT_ADDRESS']
    assert run(['CHECKSUM'], decompiled=False) == ['DECOMPILE_FAILED']
    assert run(['CHECKSUM'], size=20) == ['BODY_SIZE_20_OF_64']
    assert run(['FILE_READ'])[0].startswith('API_LABEL_MISMATCH_FILE_READ')               # labelled, but no such call
    assert run(['CHECKSUM'], apis=['WriteFile'])[0].startswith('API_LABEL_MISMATCH_FILE_WRITE')   # call without its label
    assert run(['CONFIG_PARSE'], apis=['strtol']) == ['REVEALING_IMPORT_strtol']
    assert any('STRING_IN_NONAPI' in p for p in run(['CHECKSUM'], strings=['bad crc']))
    assert not any('REGISTRY' in p for p in run(['CHECKSUM'], apis=['RegCloseKey']))


def test_renamed_copy_is_similar():
    a = 'int f(int n){int s=0;for(int i=0;i<n;i++){s+=i*3;}return s;}'
    b = 'int total(int count){int acc=0;for(int k=0;k<count;k++){acc+=k*7;}return acc;}'
    c = 'int f(char *p){while(*p && *p!=32)p++;return *p?1:0;}'
    assert C.jaccard(C.shingles(a), C.shingles(b)) == 1 and C.jaccard(C.shingles(a), C.shingles(c)) < 0.3


# ---------------------------------------------------------------- frozen manifest

def load(name):
    return json.loads((DIR / name).read_text(encoding='utf-8'))


def test_manifest_counts_and_separation():
    visible, full = load('inputs/functions.json'), {a['id']: a for a in load('EVALUATOR_ONLY/functions.json')}
    core = {i: a for i, a in full.items() if a['use'] == 'CORE'}
    assert {f['id'] for f in visible} == set(core)
    assert collections.Counter((a['split'], a['stratum']) for a in core.values()) == {
        ('DEV', 'API_EXPOSED'): 10, ('DEV', 'NOT_API_EXPOSED'): 10, ('TEST', 'API_EXPOSED'): 60, ('TEST', 'NOT_API_EXPOSED'): 60}
    programs = {s: {a['program'] for a in full.values() if a['split'] == s} for s in ('DEV', 'TEST')}
    assert len({a['program'] for a in core.values() if a['split'] == 'TEST'}) >= 12 and not programs['DEV'] & programs['TEST']
    assert all(a['labels'] and set(a['labels']) <= set(S.LABELS) and a['stratum'] == C.stratum(a['labels']) for a in full.values())
    assert tuple(C.LABELS) == S.LABELS and all(a['justification'] and a['lines'][0] <= a['lines'][1] for a in full.values())
    assert all(set(f) == {'id', 'split', 'program', 'address'} for f in visible)
    questions, key = load('inputs/questions.json'), {q['id']: q for q in load('EVALUATOR_ONLY/questions.json')}
    assert collections.Counter(q['split'] for q in questions) == {'DEV': 8, 'TEST': 48}
    assert all(set(q) == {'id', 'split', 'program', 'question'} for q in questions)
    assert all(2 <= len(set(key[q['id']]['targets'])) <= S.MANDATORY + S.EXTRA for q in questions)
    sha = {p['id']: p['binary_sha256'] for p in load('inputs/programs.json')}
    assert sha == {p['opaque_id']: p['binary_sha256'] for p in load('EVALUATOR_ONLY/build_manifest.json')['programs']}


def test_visible_files_name_nothing():
    text = ''.join((DIR / 'inputs' / n).read_text(encoding='utf-8') for n in ('programs.json', 'functions.json', 'questions.json'))
    for a in load('EVALUATOR_ONLY/functions.json'):
        assert a['source'] not in text and ('_' not in a['function'] or a['function'] not in text)
    assert not any(label in text for label in S.LABELS)


def test_self_written_sources_match_the_build():
    for p in load('EVALUATOR_ONLY/build_manifest.json')['programs']:
        assert p['address_proof']['text_identical'] and not p['address_proof']['stripped_has_symbols']
        for name, digest in p['sources'].items():
            if not name.startswith('@'):
                assert C.hashlib.sha256((DIR / 'EVALUATOR_ONLY' / 'src' / name).read_bytes().replace(b'\r\n', b'\n')).hexdigest() == digest, name


def test_labels_shown_to_arms_are_the_evaluator_definitions_and_nothing_else():
    text = (DIR / 'inputs' / 'LABELS.md').read_text(encoding='utf-8')
    assert text.replace('
', '
') == C.visible_labels() and all('| %s |' % l in text for l in S.LABELS)
    assert not any('_' in a['function'] and a['function'] in text for a in load('EVALUATOR_ONLY/functions.json'))


def test_dev_view_is_exactly_the_dev_part():
    for name in ('functions.json', 'questions.json'):
        view, full = load('dev_view/' + name), load('EVALUATOR_ONLY/' + name)
        assert [{k: v for k, v in r.items() if k != 'source_copy'} for r in view] == [r for r in full if r['split'] == 'DEV']
    text = ''.join(p.read_text(encoding='utf-8') for p in (DIR / 'dev_view').iterdir())
    assert 'EVALUATOR_ONLY' not in text and 'TEST' not in text
    assert not any('"%s"' % p['program'] in text for p in load('EVALUATOR_ONLY/functions.json') if p['split'] == 'TEST')


def test_question_target_with_a_compiler_clone_is_refused():
    rec = record(('u00_a.o', 'scan', 0), ('u00_a.o', 'scan.specialized.1', 64), ('u00_a.o', 'top', 128))
    exp = {'functions': [{'address': a, 'callees': ['0x1000'], 'strings': []} for a in ('0x1000', '0x1040', '0x1080')]}
    q = {'question': 'How is it done?', 'targets': ['top', 'scan'], 'edges': [['top', 'scan']]}
    assert C.check_question(q, rec, exp) == ['TARGET_HAS_CLONE_scan.specialized.1']


def test_no_binaries_in_repo():
    assert not [p for p in DIR.rglob('*') if p.is_file() and p.suffix not in ('.py', '.java', '.json', '.md', '.txt', '.c', '.h', '.pyc') and p.name != '.gitattributes']
