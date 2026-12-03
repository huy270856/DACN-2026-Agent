"""Write FREEZE.json: SHA-256 of everything the confirmatory run depends on.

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
NOT_FROZEN = ('FREEZE.json', 'results', '__pycache__', '.pytest_cache', 'REPORT.md')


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


def build(data=DATA, status='DRAFT'):
    config = json.loads((HERE / 'arms' / 'config.json').read_text(encoding='utf-8'))
    return {'schema': 'task11c.freeze/1', 'status': status, 'repo': repo_files(), 'data': data_files(data),
            'numpy': importlib.metadata.version('numpy'), 'capa_environment': capa_environment(config), 'pins': config['pins'], 'slm': {k: config['slm'][k] for k in ('model', 'digest')}}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--final', action='store_true')
    a = ap.parse_args()
    path = HERE / 'FREEZE.json'
    if path.exists() and json.loads(path.read_text(encoding='utf-8'))['status'] == 'FROZEN':
        raise SystemExit('FREEZE.json is FROZEN and is not overwritten')
    value = build(status='FROZEN' if a.final else 'DRAFT')
    path.write_text(json.dumps(value, indent=1) + '\n', encoding='utf-8', newline='\n')
    print(value['status'], len(value['repo']), 'repository files,', len(value['data']), 'data files')
