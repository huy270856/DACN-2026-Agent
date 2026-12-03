"""How strict is "A3 is not significantly worse on the API stratum"? SYNTHETIC outcomes only; no arm was run for this.

Assumptions: 60 API functions in programs of the same sizes as in TEST; the wrong functions of the baseline and of A3 are
placed at random and independently; the interval is the one of scorer.py (same resamples). Prints how often A3 counts as
worse (upper bound below 0), so that 1A fails whatever the other 60 functions show.
"""
import collections
import json
import sys
from pathlib import Path

import numpy as np

import scorer

HERE = Path(__file__).resolve().parent
PLACEMENTS = 2000


def program_sizes():
    rows = json.loads((HERE / 'EVALUATOR_ONLY' / 'functions.json').read_text(encoding='utf-8'))
    count = collections.Counter(r['program'] for r in rows if r['use'] == 'CORE' and r['split'] == 'TEST' and r['stratum'] == 'API_EXPOSED')
    return [count[p] for p in sorted(count)]


def worse_rate(sizes, baseline_wrong, a3_wrong, placements=PLACEMENTS, seed=1):
    rng, k, n = np.random.default_rng(seed), len(sizes), sum(sizes)
    owner = np.repeat(np.arange(k), sizes)
    pick = np.random.default_rng(scorer.BOOTSTRAP_SEED).integers(0, k, (scorer.RESAMPLES, k))
    drawn = np.stack([(pick == i).sum(1) for i in range(k)], 1).astype(float)
    weight = drawn / (drawn @ np.array(sizes, float))[:, None]
    worse = 0
    for _ in range(placements):
        d = np.zeros(n)
        d[rng.choice(n, baseline_wrong, replace=False)] += 1
        d[rng.choice(n, a3_wrong, replace=False)] -= 1
        worse += np.percentile(weight @ np.bincount(owner, d, k), 97.5) < 0
    return worse / placements


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')
    sizes = program_sizes()
    print('API functions per program:', sorted(sizes, reverse=True))
    print('| Baseline đúng | ' + ' | '.join('A3 sai %d' % e for e in (4, 5, 6, 8)) + ' |\n|---|---|---|---|---|')
    for wrong in (0, 2, 6):
        print('| %d/60 | ' % (60 - wrong) + ' | '.join('%.0f%%' % (100 * worse_rate(sizes, wrong, e)) for e in (4, 5, 6, 8)) + ' |')
