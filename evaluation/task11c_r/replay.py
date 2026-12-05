"""TASK 11C-R: does replayed emulation data (BEHAVIOR_REPLAY) separate true alerts from false alarms of the detector? See PROTOCOL.md.

  python replay.py freeze --final   SHA-256 of protocol, code and tests; every later step refuses to run without it
  python replay.py vectors          download the pinned EMBER vectors and hash lists (no PE, no reports)
  python replay.py gate             score them with the locked detector, count the alerts, stop on INSUFFICIENT_DATA
  python replay.py reports          download the emulation reports of the selected alerts
  python replay.py run              train on January 2022, measure once on April 2022

No LLM, no PE, no emulator. Nothing is overwritten. Data and intermediate files stay in D:/dacn_task11c_r, results/ has numbers only.
"""
import argparse
import collections
import concurrent.futures
import hashlib
import importlib.metadata
import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
DATA = Path('D:/dacn_task11c_r')
MODEL_DIR = ROOT / 'research' / 'independent_static_ml' / 'artifacts'
EMBER_SHA = Path('D:/datasets/ember2018-cache/train_sha.npy')
FROZEN = ('PROTOCOL.md', 'replay.py', 'tests/test_replay.py')
REVISION = {'quovadis-ember': 'a1e41df1676638677b7264ffd0ce9e74e1ba15d1', 'quovadis-speakeasy': 'fc2e98fac0b4d43a5557ccab70c877af6cce9f4d'}
FAMILIES = ('backdoor', 'coinminer', 'dropper', 'keylogger', 'ransomware', 'rat', 'trojan')
SPLITS = ('train', 'test')
MIN_FALSE_ALARMS, MAX_MALICIOUS, MAX_MISSING = 30, 5000, 0.05
API_MIN_SHARE, GRID, FOLDS, BOOTSTRAP, SEED = 0.01, (0.01, 0.1, 1.0), 5, 10000, 42


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else Path(data).read_bytes()).hexdigest()


def write_new(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, 'x', encoding='utf-8', newline='\n') as f:
        f.write(json.dumps(value, indent=1, ensure_ascii=False) + '\n')


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def frozen():
    return {n: sha256(HERE / n) for n in FROZEN}


def require_freeze():
    path = HERE / 'FREEZE.json'
    if not path.exists() or read(path) != {'status': 'FROZEN', 'files': frozen(), 'revisions': REVISION}:
        raise SystemExit('FREEZE.json is missing or does not match the files')


# ---------------------------------------------------------------- download

def get(url, tries=8):
    for n in range(tries):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'python-urllib'}), timeout=120) as r:
                return r.read(), r.headers.get('Link') or ''
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or n == tries - 1:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if n == tries - 1:
                raise
        time.sleep(min(60, 5 * 2 ** n))


def tree(name, folder):
    url, out = 'https://huggingface.co/api/datasets/dtrizna/%s/tree/%s/%s?recursive=true&limit=1000' % (name, REVISION[name], folder), []
    while url:
        body, link = get(url)
        out += [f for f in json.loads(body) if f['type'] == 'file']
        url = link.split('<')[1].split('>')[0] if 'rel="next"' in link else None
    return out


def matches(data, entry):
    if 'lfs' in entry:
        return sha256(data) == entry['lfs']['oid']
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() == entry['oid']


def fetch(name, entry, target):
    """Only .npy, .txt, .log and .json are ever requested; the bytes must match the hash of the pinned revision."""
    if Path(entry['path']).suffix not in ('.npy', '.txt', '.log', '.json'):
        raise ValueError('not an allowed file type: ' + entry['path'])
    if target.exists() and matches(target.read_bytes(), entry):
        return
    data = get('https://huggingface.co/datasets/dtrizna/%s/resolve/%s/%s' % (name, REVISION[name], entry['path']))[0]
    if not matches(data, entry):
        raise ValueError('hash mismatch: ' + entry['path'])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)


def vectors():
    for split in SPLITS:
        for entry in tree('quovadis-ember', split):
            fetch('quovadis-ember', entry, DATA / 'ember' / entry['path'])
            print(entry['path'], flush=True)


# ---------------------------------------------------------------- gate

def rows(hash_lines):
    """hashes.txt holds 'row,sha256' of the rows that were extracted; the rows of errors.log are zero vectors or were deleted."""
    pairs = [l.strip().split(',') for l in hash_lines if l.strip()]
    return [(int(i), h.lower()) for i, h in pairs]


def aligned(pairs, n_vectors, X):
    """Row numbers count the failed files. If the failed rows were deleted from the array, the k-th line is the k-th row."""
    if n_vectors == len(pairs):
        index = np.arange(len(pairs))
    else:
        index = np.array([i for i, _ in pairs])
        gone = np.setdiff1d(np.arange(n_vectors), index)
        if index.max() >= n_vectors or np.any(X[gone]):
            raise ValueError('hash list and vectors do not fit together')
    if len(set(index.tolist())) != len(index) or not np.all(np.any(X[index], axis=1)):
        raise ValueError('duplicate rows or zero vectors among the extracted files')
    return index


def load_split(split):
    out, seen = [], {}
    for label, folders in ((0, ('benign',)), (1, FAMILIES)):
        for folder in folders:
            d = DATA / 'ember' / split / folder
            X, pairs = np.load(d / 'features.npy', allow_pickle=False), rows((d / 'hashes.txt').read_text().splitlines())
            for row, (_, h) in zip(aligned(pairs, len(X), X), pairs):
                out.append((h, label, folder, X[row]))
                seen.setdefault(h, set()).add(label)
    conflict = {h for h, l in seen.items() if len(l) > 1}
    unique, done = [], set()
    for r in out:
        if r[0] not in conflict and r[0] not in done:
            done.add(r[0])
            unique.append(r)
    return unique, {'rows': len(out), 'label_conflicts': len(conflict), 'duplicates': len(out) - len(unique)}


def select(alerts):
    """All false alarms, and at most MAX_MALICIOUS true alerts: the lowest SHA-256 first."""
    keep = set(sorted(a['sha256'] for a in alerts if a['label'] == 1)[:MAX_MALICIOUS])
    return [a for a in alerts if a['label'] == 0 or a['sha256'] in keep]


def gate():
    import lightgbm
    manifest = read(MODEL_DIR / 'model_manifest.json')
    model = MODEL_DIR / manifest['model_file']
    if sha256(model) != manifest['model_sha256']:
        raise SystemExit('the detector differs from its manifest')
    booster, threshold = lightgbm.Booster(model_file=str(model)), manifest['threshold_selection']['primary_threshold']
    ember = set(np.load(EMBER_SHA).tolist())
    summary, selected, earlier = {'threshold': threshold, 'model_sha256': manifest['model_sha256']}, {}, set()
    for split in SPLITS:
        data, info = load_split(split)
        in_ember = {r[0] for r in data if r[0] in ember}
        in_train = {r[0] for r in data if r[0] in earlier}
        data = [r for r in data if r[0] not in in_ember and r[0] not in in_train]
        earlier |= {r[0] for r in data} | in_ember
        scores = booster.predict(np.stack([r[3] for r in data]))
        alerts = [{'sha256': h, 'label': l, 'folder': f, 'score': float(s)} for (h, l, f, _), s in zip(data, scores) if s >= threshold]
        count = collections.Counter(a['label'] for a in alerts)
        total = collections.Counter(r[1] for r in data)
        summary[split] = {**info, 'overlap_ember_training': len(in_ember), 'overlap_quovadis_train': len(in_train), 'benign': total[0], 'malicious': total[1],
                          'false_alarms': count[0], 'true_alerts': count[1]}
        selected[split] = select(alerts)
        summary[split]['selected_true_alerts'] = sum(a['label'] for a in selected[split])
    enough = all(summary[s]['false_alarms'] >= MIN_FALSE_ALARMS for s in SPLITS)
    summary['status'] = 'CONTINUE' if enough else 'INSUFFICIENT_DATA'
    write_new(DATA / 'selected.json', selected)
    summary['selected_sha256'] = sha256(DATA / 'selected.json')
    write_new(HERE / 'results' / 'gate.json', summary)
    print(json.dumps(summary, indent=1))


def require_gate():
    g = read(HERE / 'results' / 'gate.json')
    if g['status'] != 'CONTINUE' or sha256(DATA / 'selected.json') != g['selected_sha256']:
        raise SystemExit('the gate did not allow this step: ' + g['status'])
    return read(DATA / 'selected.json')


# ---------------------------------------------------------------- reports

def reports():
    selected, summary = require_gate(), {}
    for split in SPLITS:
        folder = {'benign': 'clean'}
        index = {}
        for entry in tree('quovadis-speakeasy', 'windows_emulation_%sset' % split):
            p = entry['path'].split('/')
            index[p[1].removeprefix('report_'), p[-1].split('.')[0].lower()] = entry
        jobs = [(index.get((folder.get(a['folder'], a['folder']), a['sha256'])), a) for a in selected[split]]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            done = [pool.submit(fetch, 'quovadis-speakeasy', e, DATA / 'reports' / split / (a['sha256'] + '.json')) for e, a in jobs if e]
            for n, f in enumerate(concurrent.futures.as_completed(done), 1):
                f.result()
                if n % 500 == 0:
                    print(split, n, 'of', len(done), flush=True)
        summary[split] = {'wanted': len(jobs), 'without_report': sum(e is None for e, _ in jobs)}
    write_new(DATA / 'reports.json', summary)
    print(summary)


# ---------------------------------------------------------------- features and models

def describe(report, size):
    """The shortcut features (length and errors) and the API names. A report is a list of entry points, or a dict that holds it."""
    points = report['entry_points'] if isinstance(report, dict) else report
    apis = [c['api_name'].lower() for p in points for c in p.get('apis') or []]
    errors = [str((p.get('error') or {}).get('type')) for p in points if p.get('error')]
    return {'numbers': [np.log1p(size), np.log1p(len(points)), np.log1p(len(apis)), np.log1p(len(set(apis))), np.log1p(len(errors)), float(not apis)],
            'errors': set(errors), 'apis': set(apis)}


def vocabulary(descriptions, key):
    """Names in at least API_MIN_SHARE of the training reports."""
    count = collections.Counter(x for d in descriptions for x in d[key])
    return sorted(x for x, n in count.items() if n >= API_MIN_SHARE * len(descriptions))


def matrices(data, errors, apis):
    score = np.array([[np.log(a['score'] / (1 - a['score']))] for a, _ in data])
    shape = np.array([d['numbers'] + [float(e in d['errors']) for e in errors] for _, d in data])
    names = np.array([[float(x in d['apis']) for x in apis] for _, d in data]).reshape(len(data), len(apis))
    return {'R0': score, 'R1': np.hstack([score, shape]), 'R2': np.hstack([score, shape, names])}


def fit(X, y):
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import GridSearchCV, StratifiedKFold
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler
    pipe = make_pipeline(StandardScaler(), LogisticRegression(class_weight='balanced', max_iter=5000))
    folds = StratifiedKFold(FOLDS, shuffle=True, random_state=SEED)
    return GridSearchCV(pipe, {'logisticregression__C': list(GRID)}, scoring='roc_auc', cv=folds).fit(X, y)


def auc(y, s):
    """Mann-Whitney AUC with mid-ranks for ties."""
    _, inverse, counts = np.unique(s, return_inverse=True, return_counts=True)
    ranks = (np.cumsum(counts) - (counts - 1) / 2)[inverse]
    n1 = int(y.sum())
    n0 = len(y) - n1
    return float((ranks[y == 1].sum() - n1 * (n1 + 1) / 2) / (n1 * n0))


def bootstrap(y, scores, pairs, n=BOOTSTRAP):
    """Paired over files, drawn with replacement within each class."""
    rng, zero, one = np.random.default_rng(SEED), np.flatnonzero(y == 0), np.flatnonzero(y == 1)
    draws = {k: [] for k in [*scores, *pairs]}
    for _ in range(n):
        i = np.concatenate([rng.choice(zero, len(zero)), rng.choice(one, len(one))])
        a = {k: auc(y[i], s[i]) for k, s in scores.items()}
        for k in scores:
            draws[k].append(a[k])
        for p in pairs:
            draws[p].append(a[p[0]] - a[p[1]])
    return {k: [float(x) for x in np.percentile(v, [2.5, 97.5])] for k, v in draws.items()}


def decide(ci):
    return 'PASS' if ci['R2', 'R0'][0] > 0 and ci['R2', 'R1'][0] > 0 else 'FAIL'


def load_reports(split, selected):
    out, bad = [], collections.Counter()
    for a in selected:
        path = DATA / 'reports' / split / (a['sha256'] + '.json')
        if not path.exists():
            bad['missing'] += 1
            continue
        raw = path.read_bytes()
        try:
            out.append((a, describe(json.loads(raw), len(raw))))
        except (ValueError, KeyError, TypeError, AttributeError):
            bad['unreadable'] += 1
    return out, dict(bad)


def run():
    if not (DATA / 'reports.json').exists():
        raise SystemExit('the reports are not downloaded')
    if (HERE / 'results' / 'result.json').exists():
        raise SystemExit('there is one measurement; nothing is overwritten')
    selected, data, out = require_gate(), {}, {'schema': 'task11c_r.result/1', 'evidence': 'BEHAVIOR_REPLAY', 'freeze_sha256': sha256(HERE / 'FREEZE.json')}
    for split in SPLITS:
        data[split], bad = load_reports(split, selected[split])
        labels = collections.Counter(a['label'] for a, _ in data[split])
        wanted = collections.Counter(a['label'] for a in selected[split])
        out[split] = {'false_alarms': labels[0], 'true_alerts': labels[1], 'excluded': bad}
        if any(wanted[l] - labels[l] > MAX_MISSING * wanted[l] for l in (0, 1)):
            out['status'] = 'BLOCKED'
        elif labels[0] < MIN_FALSE_ALARMS:
            out.setdefault('status', 'INSUFFICIENT_DATA')
    if 'status' not in out:
        train = [d for _, d in data['train']]
        errors, apis = vocabulary(train, 'errors'), vocabulary(train, 'apis')
        X, y = {s: matrices(data[s], errors, apis) for s in SPLITS}, {s: np.array([a['label'] for a, _ in data[s]]) for s in SPLITS}
        models = {r: fit(X['train'][r], y['train']) for r in ('R0', 'R1', 'R2')}
        scores = {r: m.decision_function(X['test'][r]) for r, m in models.items()}
        pairs = [('R2', 'R0'), ('R2', 'R1'), ('R1', 'R0')]
        ci = bootstrap(y['test'], scores, pairs)
        value = {r: auc(y['test'], s) for r, s in scores.items()}
        out.update(status=decide(ci), raw_score_auc_descriptive=auc(y['test'], np.array([a['score'] for a, _ in data['test']])),
                   versions={n: importlib.metadata.version(n) for n in ('numpy', 'scipy', 'scikit-learn', 'lightgbm')}, features={r: X['train'][r].shape[1] for r in models}, C={r: m.best_params_['logisticregression__C'] for r, m in models.items()},
                   cv_auc={r: float(m.best_score_) for r, m in models.items()}, test_auc={r: {'auc': value[r], 'ci95': ci[r]} for r in models},
                   differences={'%s-%s' % p: {'difference': value[p[0]] - value[p[1]], 'ci95': ci[p]} for p in pairs})
    write_new(HERE / 'results' / 'result.json', out)
    print(json.dumps(out, indent=1))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('step', choices=('freeze', 'vectors', 'gate', 'reports', 'run'))
    ap.add_argument('--final', action='store_true')
    a = ap.parse_args()
    if a.step == 'freeze':
        if not a.final:
            raise SystemExit('freeze needs --final')
        write_new(HERE / 'FREEZE.json', {'status': 'FROZEN', 'files': frozen(), 'revisions': REVISION})
        return
    require_freeze()
    {'vectors': vectors, 'gate': gate, 'reports': reports, 'run': run}[a.step]()


if __name__ == '__main__':
    main()
