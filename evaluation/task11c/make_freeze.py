"""Write FREEZE_2.json: SHA-256 of everything confirmatory run 2 depends on (see ADDENDUM_1.md). FREEZE.json is never written again.

  python make_freeze.py            status DRAFT, the confirmatory driver refuses to run with it
  python make_freeze.py --final    status FROZEN, once the owner/reviewer has approved PROTOCOL.md; never overwrites a FROZEN file
"""
import argparse
import hashlib
import importlib.metadata
import json
import re
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = Path('D:/dacn_task11c/test')
FREEZE = HERE / 'FREEZE_2.json'
FIRST_FREEZE, FIRST_FREEZE_SHA256 = HERE / 'FREEZE.json', 'a35637be1081f068c779fd5006890707ec57d2a6f90c72e3ccae29067c785410'
# the only files of the first freeze that ADDENDUM_1.md allows to differ
CHANGED_BY_ADDENDUM_1 = {'arms/common.py', 'confirm.py', 'make_freeze.py', 'DEV_RESULTS.md', 'tests/test_arms.py', 'tests/test_confirm.py', 'tests/conftest.py'}
NOT_FROZEN = ('FREEZE.json', 'FREEZE_2.json', 'results', '__pycache__', '.pytest_cache', 'REPORT.md')


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def repo_files():
    """Corpus inputs, answers, sources, arms, prompts, mapping, config, tests, scorer, driver and protocol."""
    return {p.relative_to(HERE).as_posix(): sha256(p) for p in sorted(HERE.rglob('*'))
            if p.is_file() and not set(p.relative_to(HERE).parts) & set(NOT_FROZEN)}


def data_files(data):
    return {p.relative_to(data).as_posix(): sha256(p) for d in ('export', 'stripped') for p in sorted((Path(data) / d).iterdir())}


def normal(name_version):
    name, _, version = name_version.strip().partition('==')
    return re.sub(r'[-_.]+', '-', name).lower() + '==' + version


def capa_environment(config):
    """Read from the installed files; capa itself is not started."""
    code = "import importlib.metadata as m,sys;print(sys.version.split()[0]);[print(d.metadata['Name']+'=='+d.version) for d in m.distributions()]"
    lines = subprocess.check_output([config['capa']['python'], '-I', '-c', code], text=True).split()
    out = {'python': lines[0], 'packages': sorted(normal(l) for l in lines[1:] if not l.startswith('pip=='))}
    for key in ('rules', 'sigs'):
        git = ['git', '-C', config['capa'][key]]
        out[key + '_commit'] = subprocess.check_output(git + ['rev-parse', 'HEAD'], text=True).strip()
        out[key + '_clean'] = not subprocess.check_output(git + ['status', '--porcelain'])
    return out


def first_freeze_errors():
    """FREEZE.json is untouched, and so is everything it pins (PROTOCOL.md first of all) except the files named above."""
    if sha256(FIRST_FREEZE) != FIRST_FREEZE_SHA256:
        return ['FREEZE.json was changed']
    old, now = json.loads(FIRST_FREEZE.read_text(encoding='utf-8'))['repo'], repo_files()
    return ['changed since the first freeze: ' + k for k, v in old.items() if now.get(k) != v and k not in CHANGED_BY_ADDENDUM_1]


def build(data=DATA, status='DRAFT'):
    config = json.loads((HERE / 'arms' / 'config.json').read_text(encoding='utf-8'))
    return {'schema': 'task11c.freeze/1', 'status': status, 'first_freeze_sha256': sha256(FIRST_FREEZE), 'addendum_1_sha256': sha256(HERE / 'ADDENDUM_1.md'),
            'repo': repo_files(), 'data': data_files(data),
            'numpy': importlib.metadata.version('numpy'), 'capa_environment': capa_environment(config), 'pins': config['pins'], 'slm': {k: config['slm'][k] for k in ('model', 'digest')}}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--final', action='store_true')
    a = ap.parse_args()
    path = FREEZE
    if path.exists() and json.loads(path.read_text(encoding='utf-8'))['status'] == 'FROZEN':
        raise SystemExit('FREEZE_2.json is FROZEN and is not overwritten')
    if first_freeze_errors():
        raise SystemExit('\n'.join(first_freeze_errors()))
    value = build(status='FROZEN' if a.final else 'DRAFT')
    path.write_text(json.dumps(value, indent=1) + '\n', encoding='utf-8', newline='\n')
    print(value['status'], len(value['repo']), 'repository files,', len(value['data']), 'data files')
