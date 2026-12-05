import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import replay


def test_rows_of_failed_files_are_not_used():
    X = np.ones((4, 3), np.float32)
    X[1] = 0
    pairs = replay.rows(['0,AA', '2,bb', '3,cc'])
    assert pairs == [(0, 'aa'), (2, 'bb'), (3, 'cc')]
    assert replay.aligned(pairs, 4, X).tolist() == [0, 2, 3]          # zero row kept in the array
    assert replay.aligned(pairs, 3, np.ones((3, 3))).tolist() == [0, 1, 2]          # zero row deleted from the array


def test_misaligned_vectors_are_refused():
    with pytest.raises(ValueError):
        replay.aligned([(0, 'a'), (2, 'b')], 3, np.ones((3, 2)))          # row 1 is not a zero vector
    with pytest.raises(ValueError):
        replay.aligned([(0, 'a'), (1, 'b')], 2, np.zeros((2, 2)))


def test_selection_keeps_every_false_alarm(monkeypatch):
    monkeypatch.setattr(replay, 'MAX_MALICIOUS', 2)
    alerts = [{'sha256': h, 'label': l} for h, l in (('d', 1), ('a', 1), ('c', 0), ('b', 1), ('e', 0))]
    assert [a['sha256'] for a in replay.select(alerts)] == ['a', 'c', 'b', 'e']


def test_describe_reads_both_layouts():
    points = [{'ep_type': 'module_entry', 'apis': [{'api_name': 'KERNEL32.Sleep'}, {'api_name': 'kernel32.sleep'}], 'error': {'type': 'invalid_read'}}, {'apis': [], 'error': {}}]
    a, b = replay.describe(points, 10), replay.describe({'entry_points': points}, 10)
    assert a == b and a['apis'] == {'kernel32.sleep'} and a['errors'] == {'invalid_read'}
    assert a['numbers'][1] == np.log1p(2) and a['numbers'][2] == np.log1p(2) and a['numbers'][5] == 0.0
    assert replay.describe([], 2)['numbers'][5] == 1.0


def test_auc_matches_sklearn_with_ties():
    from sklearn.metrics import roc_auc_score
    rng = np.random.default_rng(0)
    y, s = rng.integers(0, 2, 200), rng.integers(0, 20, 200).astype(float)
    assert replay.auc(y, s) == pytest.approx(roc_auc_score(y, s))


def synthetic(signal, n=200):
    rng, out = np.random.default_rng(1), []
    for i in range(n):
        label = i % 2
        apis = {'noise%d' % rng.integers(5)} | ({'tell'} if signal and rng.random() < (0.9 if label else 0.1) else set())
        out.append(({'score': 0.85 + 0.1 * rng.random(), 'label': label}, {'numbers': list(rng.random(6)), 'errors': set(), 'apis': apis}))
    return out


@pytest.mark.parametrize('signal,expected', [(True, 'PASS'), (False, 'FAIL')])
def test_pipeline_on_synthetic_data(signal, expected):
    train, test = synthetic(signal), synthetic(signal)[::-1]
    apis = replay.vocabulary([d for _, d in train], 'apis')
    y = np.array([a['label'] for a, _ in test])
    X, T = replay.matrices(train, [], apis), replay.matrices(test, [], apis)
    if not signal:          # an independent test set, so that the noise cannot be memorised
        T = {r: np.random.default_rng(5).random(v.shape) for r, v in T.items()}
    scores = {r: replay.fit(X[r], np.array([a['label'] for a, _ in train])).decision_function(T[r]) for r in X}
    assert replay.decide(replay.bootstrap(y, scores, [('R2', 'R0'), ('R2', 'R1')], 300)) == expected


def test_no_step_without_the_freeze(monkeypatch, tmp_path):
    monkeypatch.setattr(replay, 'HERE', tmp_path)
    for n in replay.FROZEN:
        (tmp_path / n).parent.mkdir(exist_ok=True)
        (tmp_path / n).write_text(n)
    with pytest.raises(SystemExit):
        replay.require_freeze()
    replay.write_new(tmp_path / 'FREEZE.json', {'status': 'FROZEN', 'files': replay.frozen(), 'revisions': replay.REVISION})
    replay.require_freeze()
    (tmp_path / 'PROTOCOL.md').write_text('changed')
    with pytest.raises(SystemExit):
        replay.require_freeze()


def test_only_data_files_are_fetched(tmp_path):
    with pytest.raises(ValueError):
        replay.fetch('quovadis-ember', {'path': 'x/evil.exe'}, tmp_path / 'x')
