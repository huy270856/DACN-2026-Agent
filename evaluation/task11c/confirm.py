"""Confirmatory driver of TASK 11C. Runs the frozen arms once on TEST, seals the raw traces, then scores.

  python confirm.py preflight [--offline]   every hash, version and pin; --offline leaves Ollama out and allows no run
  python confirm.py run-1a                  A0, A1, A2, A3
  python confirm.py seal 1a
  python confirm.py score-1a                the first step that reads EVALUATOR_ONLY
  python confirm.py run-1b                  N0, N1, N2; refused unless the sealed 1A decision is PASS
  python confirm.py seal 1b
  python confirm.py score-1b

One attempt. Nothing is overwritten. If a run stops for infrastructure reasons, the same command continues it: finished
(function, seed) results stay, and the arm runner applies its own rule (arms/run.py) to the rest. Every start and end of
an arm is logged in driver.jsonl. The arms get a file with id, program and address or question, and nothing else.
"""
import argparse
import json
import platform
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

import make_freeze
from make_freeze import HERE, sha256

ARMS = {'1a': ('A0', 'A1', 'A2', 'A3'), '1b': ('N0', 'N1', 'N2')}
SLM_ARMS = ('A2', 'A3', 'N2')
ITEMS = {'1a': ('functions.json', ('id', 'program', 'address')), '1b': ('questions.json', ('id', 'program', 'question'))}


@dataclass
class Setup:
    """The defaults are the confirmatory run. Tests use other folders, the DEV split and a mock server."""
    split: str = 'TEST'
    data: Path = make_freeze.DATA
    out: Path = Path('D:/dacn_task11c/confirmatory')
    results: Path = HERE / 'results'
    freeze: Path = HERE / 'FREEZE.json'
    counts: dict = field(default_factory=lambda: {'1a': 120, '1b': 48})
    mock_host: str = ''          # only for rehearsals; recorded in every seal


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_new(path, value):
    """Exclusive creation: an existing file is an error."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, 'x', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(value, indent=1, ensure_ascii=False) + '\n')
    except FileExistsError:
        raise SystemExit('refusing to overwrite %s' % path)


def log(s, **event):
    s.out.mkdir(parents=True, exist_ok=True)
    with open(s.out / 'driver.jsonl', 'a', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps({'time': time.strftime('%Y-%m-%dT%H:%M:%S'), **event}) + '\n')


def git(*args):
    return subprocess.check_output(['git', '-C', str(HERE), *args], text=True).strip()


# ---------------------------------------------------------------- preflight

def preflight_errors(s, offline=False):
    if not s.freeze.exists():
        return ['%s is missing' % s.freeze]
    frozen, config, out = read(s.freeze), read(HERE / 'arms' / 'config.json'), []
    if frozen['status'] != 'FROZEN':
        out.append('the protocol is %s, not FROZEN' % frozen['status'])
    now = make_freeze.build(s.data, frozen['status'])
    for part in ('repo', 'data'):
        out += ['%s differs: %s' % (part, k) for k in sorted(set(now[part]) | set(frozen[part])) if now[part].get(k) != frozen[part].get(k)]
    out += ['%s differs' % k for k in ('capa_environment', 'pins', 'slm') if now[k] != frozen[k]]
    if not s.mock_host:
        if git('status', '--porcelain', '--ignored=no', '--', *[str(HERE / f) for f in frozen['repo']], str(s.freeze)):
            out.append('frozen files have uncommitted changes')
        missing = {*frozen['repo'], 'FREEZE.json'} - set(git('ls-files', '--', '.').splitlines())
        out += ['not in Git: ' + m for m in sorted(missing)]
    arms = read(HERE / 'arms_freeze.json')
    out += ['arms file differs from the author\'s freeze: ' + k for k, v in arms.items() if sha256(HERE / 'arms' / k) != v]
    capa, pins = now['capa_environment'], config['pins']
    wanted = sorted(make_freeze.normal(l) for l in (HERE / 'arms' / 'capa_requirements.txt').read_text().split())
    if capa['packages'] != wanted:
        out.append('capa packages differ from capa_requirements.txt')
    if (capa['rules_commit'], capa['sigs_commit']) != (pins['capa_rules_commit'], pins['capa_sigs_commit']) or not (capa['rules_clean'] and capa['sigs_clean']):
        out.append('capa rules or signatures are not the clean pinned commit')
    if platform.python_version() != pins['python']:
        out.append('Python is %s, pinned %s' % (platform.python_version(), pins['python']))
    programs = {p['id']: p for p in read(HERE / 'inputs' / 'programs.json') if p['split'] == s.split}
    for kind, suffix, key in (('export', '.json', 'export_sha256'), ('stripped', '.exe', 'binary_sha256')):
        if {k: v for k, v in frozen['data'].items() if k.startswith(kind)} != {'%s/%s%s' % (kind, p, suffix): v[key] for p, v in programs.items()}:
            out.append('%s files are not exactly those of inputs/programs.json' % kind)
    for p, v in programs.items():
        head = read(s.data / 'export' / (p + '.json'))
        known = {f['address'] for f in head['functions']}
        if head['binary_sha256'] != v['binary_sha256'] or head['schema'] != pins['export_schema']:
            out.append('export %s: wrong binary or schema' % p)
        out += ['%s: %s is not in the export' % (i['id'], i['address']) for i in items(s, '1a') if i['program'] == p and i['address'] not in known]
    for stage, n in s.counts.items():
        got = items(s, stage)
        if len(got) != n or len({i['id'] for i in got}) != n or any(i['program'] not in programs for i in got):
            out.append('%s: not exactly %d well-formed items' % (stage, n))
    if not offline and not s.mock_host:
        sys.path.insert(0, str(HERE / 'arms'))
        import llm
        try:
            version = llm.server_identity(config['slm']['model'], config['slm']['digest'])
            if version != pins['ollama_version']:
                out.append('Ollama is %s, pinned %s' % (version, pins['ollama_version']))
        except llm.InfrastructureError as e:
            out.append('Ollama: %s' % e)
    return out


def require(s, offline=False):
    errors = preflight_errors(s, offline)
    if errors:
        raise SystemExit('preflight failed:\n ' + '\n '.join(errors))


# ---------------------------------------------------------------- run

def items(s, stage):
    name, keys = ITEMS[stage]
    return [{k: r[k] for k in keys} for r in read(HERE / 'inputs' / name) if r['split'] == s.split]


def command(s, stage, arm):
    d = s.out / stage
    args = [stage, '--arm', arm, '--items', d / 'items.json', '--export', s.data / 'export', '--out', d / arm]
    if stage == '1a':
        args += ['--stripped', s.data / 'stripped', '--labels-md', HERE / 'inputs' / 'LABELS.md']
    args = [str(a) for a in args]
    if not s.mock_host:
        return [sys.executable, '-B', str(HERE / 'arms' / 'run.py'), *args]
    start = 'import sys; sys.path.insert(0, %r); import llm; llm.HOST = %r; import run; sys.argv = ["run.py"] + sys.argv[1:]; run.main()'
    return [sys.executable, '-B', '-c', start % (str(HERE / 'arms'), s.mock_host), *args]


def run(s, stage):
    require(s)
    d = s.out / stage
    if (d / 'SEAL.json').exists():
        raise SystemExit('%s is sealed; there is one attempt' % stage)
    if stage == '1b':
        decision = checked_score(s, '1a')['score']['decision']
        if decision != 'PASS':
            raise SystemExit('1B is not run: the sealed 1A decision is %s' % decision)
    if (d / 'items.json').exists():
        if read(d / 'items.json') != items(s, stage):
            raise SystemExit('items.json of the earlier start differs')
    else:
        write_new(d / 'items.json', items(s, stage))
    for arm in ARMS[stage]:
        if (d / arm / ('results_%s.json' % arm)).exists():
            continue
        log(s, stage=stage, arm=arm, event='start', head=git('rev-parse', 'HEAD'), freeze=sha256(s.freeze))
        started = time.time()
        p = subprocess.run(command(s, stage, arm))
        log(s, stage=stage, arm=arm, event='end', returncode=p.returncode, seconds=round(time.time() - started, 1))
        if p.returncode:
            raise SystemExit('%s stopped with code %d. Nothing is scored. Read aborts.jsonl, remove the cause, start the same command again.' % (arm, p.returncode))
        print(arm, 'finished')


# ---------------------------------------------------------------- seal

def expected_runs(s, stage, arm):
    seeds = ['_%s' % x for x in read(HERE / 'arms' / 'config.json')['seeds']] if arm in SLM_ARMS else ['']
    return {i['id'] + x + '.json' for i in items(s, stage) for x in seeds}


def files(d):
    return {p.relative_to(d).as_posix(): sha256(p) for p in sorted(d.rglob('*')) if p.is_file() and p.name not in ('SEAL.json', 'SCORE.json')}


def lines(path):
    return [json.loads(l) for l in path.read_text(encoding='utf-8').splitlines()] if path.exists() else []


def seal(s, stage):
    require(s, offline=True)
    d, arms = s.out / stage, {}
    if not (d / 'items.json').exists():
        raise SystemExit('%s was not run' % stage)
    for arm in ARMS[stage]:
        a = d / arm
        if not (a / ('results_%s.json' % arm)).exists():
            raise SystemExit('%s has no result file; the stage is not complete' % arm)
        runs = {p.name for p in (a / 'runs').iterdir()}
        if runs != expected_runs(s, stage, arm):
            raise SystemExit('%s: the run files are not exactly the expected ones' % arm)
        if set(read(a / ('results_%s.json' % arm))) != {i['id'] for i in items(s, stage)}:
            raise SystemExit('%s: the result file does not cover the items' % arm)
        if read(a / 'manifest.json')['code'] != read(HERE / 'arms_freeze.json'):
            raise SystemExit('%s was run with other code than the frozen arms' % arm)
        arms[arm] = {'runs': len(runs), 'starts': len(lines(a / 'attempts.jsonl')), 'infrastructure_aborts': len(lines(a / 'aborts.jsonl'))}
    write_new(d / 'SEAL.json', {'schema': 'task11c.seal/1', 'stage': stage, 'split': s.split, 'time': time.strftime('%Y-%m-%dT%H:%M:%S'),
                                'llm': 'MOCK_LLM' if s.mock_host else 'OLLAMA', 'freeze_sha256': sha256(s.freeze), 'git_head': git('rev-parse', 'HEAD'),
                                'arms': arms, 'files': files(d)})
    log(s, stage=stage, event='sealed', seal=sha256(d / 'SEAL.json'))
    print('sealed', stage, sha256(d / 'SEAL.json'))


def checked_seal(s, stage):
    d = s.out / stage
    if not (d / 'SEAL.json').exists():
        raise SystemExit('%s is not sealed' % stage)
    value = read(d / 'SEAL.json')
    if value['files'] != files(d) or value['freeze_sha256'] != sha256(s.freeze) or value['split'] != s.split:
        raise SystemExit('%s differs from its seal' % stage)
    return value


# ---------------------------------------------------------------- score

def score(s, stage):
    """The only step that opens EVALUATOR_ONLY, and only after the seal was checked."""
    require(s, offline=True)
    value = checked_seal(s, stage)
    if (s.out / stage / 'SCORE.json').exists() or (s.results / stage).exists():
        raise SystemExit('%s is already scored; nothing is overwritten' % stage)
    import scorer
    d = s.out / stage
    results = {a: read(d / a / ('results_%s.json' % a)) for a in ARMS[stage]}
    ids = {i['id'] for i in items(s, stage)}
    answers = {r['id']: r for r in read(HERE / 'EVALUATOR_ONLY' / ITEMS[stage][0]) if r['id'] in ids}
    out = scorer.score_1a(results, answers) if stage == '1a' else scorer.score_1b(results['N0'], results['N1'], results['N2'], answers)
    record = {'schema': 'task11c.score/1', 'stage': stage, 'split': s.split, 'llm': value['llm'], 'seal_sha256': sha256(d / 'SEAL.json'), 'score': out}
    write_new(d / 'SCORE.json', record)
    log(s, stage=stage, event='scored', score=sha256(d / 'SCORE.json'))
    for name in ('SEAL.json', 'SCORE.json'):
        write_new(s.results / stage / name, read(d / name))
    for a, r in results.items():
        write_new(s.results / stage / ('results_%s.json' % a), r)
        write_new(s.results / stage / ('log_%s.json' % a), {n: lines(d / a / (n + '.jsonl')) for n in ('attempts', 'aborts')})
    print(stage, out['decision'])


def checked_score(s, stage):
    checked_seal(s, stage)
    path = s.out / stage / 'SCORE.json'
    if not path.exists():
        raise SystemExit('%s is not scored' % stage)
    value = read(path)
    if value['seal_sha256'] != sha256(s.out / stage / 'SEAL.json') or value['split'] != s.split:
        raise SystemExit('the score of %s does not belong to its seal' % stage)
    return value


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='what', required=True)
    sub.add_parser('preflight').add_argument('--offline', action='store_true')
    for name in ('run-1a', 'score-1a', 'run-1b', 'score-1b'):
        sub.add_parser(name)
    sub.add_parser('seal').add_argument('stage', choices=('1a', '1b'))
    a, s = ap.parse_args(), Setup()
    if a.what == 'preflight':
        require(s, a.offline)
        print('preflight OK' + (' (Ollama NOT checked)' if a.offline else ''))
    elif a.what == 'seal':
        seal(s, a.stage)
    else:
        what, stage = a.what.split('-')
        (run if what == 'run' else score)(s, stage)


if __name__ == '__main__':
    main()
