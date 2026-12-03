"""Scorer for TASK 11C: section 6 of the approved plan, for check 1A (labels) and check 1B (navigation). No model, no I/O.

Interpretations where the plan leaves room (to be confirmed at protocol freeze):
 I1  5% and 10% are inclusive: exactly 5% is still PASS, exactly 10% is still CONDITIONAL.
 I2  CONDITIONAL also requires "not significantly worse on the API stratum". Row 2 of the table does not repeat that
     condition, but without it 7% false claims would be judged more kindly than 4%. The outcome under the literal
     reading is always reported next to it as `decision_if_conditional_ignores_api`.
 I3  The CI is the plain percentile interval (2.5%, 97.5%, linear interpolation) of the resampled paired difference.
     A resample draws as many programs as there are, with replacement; the difference is total/total over the
     functions of the drawn programs, so programs weigh by their number of functions. A stratum is resampled over
     the programs that have functions in it.
 I4  "Better" and "not worse" are strict at 0 as written: lower bound 0 is not better; upper bound 0 is not worse.
 I5  An SLM failure is wrong and stays in every denominator. It asserts nothing, so it is not a false claim;
     the failure rate is reported beside the false-claim rate so that failing cannot hide, and
     `decision_if_failures_are_false_claims` (secondary) gives the outcome if every failure were a false claim.
 I6  "Worse seed" is the seed with the higher point estimate; on a tie the one listed first.
 I7  An empty answer (no label) is a valid but wrong answer, because every function of the corpus has a label.
 I8  1B: the two mandatory opens count towards the targets and towards the 6 opens; opening a function again uses a
     step. Stopping early is allowed; a run that ended in an SLM failure fails its question.
 I9  1B: random choice (N1) scores each question by the share of its draws that succeed; it has no seeds.
"""
from fractions import Fraction

import numpy as np

LABELS = ('FILE_READ', 'FILE_WRITE', 'REGISTRY', 'NETWORK', 'PROCESS_CREATE',
          'DATA_DECODE', 'CHECKSUM', 'CONFIG_PARSE', 'PATTERN_MATCH')
SEEDS = ('42', '7')
SLM_FAILURES = ('INVALID_OUTPUT', 'TIMEOUT', 'CONTEXT_OVERFLOW')
RESAMPLES, BOOTSTRAP_SEED = 10000, 110342
MANDATORY, EXTRA, RANDOM_DRAWS = 2, 4, 1000
PASS_MAX, CONDITIONAL_MAX = Fraction(5, 100), Fraction(10, 100)


def bootstrap_ci(values, programs, resamples=RESAMPLES, seed=BOOTSTRAP_SEED):
    """95% CI of the mean of `values`, resampling whole programs."""
    names = sorted(set(programs))
    total = np.array([sum(v for v, p in zip(values, programs) if p == n) for n in names], float)
    count = np.array([sum(p == n for p in programs) for n in names], float)
    pick = np.random.default_rng(seed).integers(0, len(names), (resamples, len(names)))
    means = total[pick].sum(1) / count[pick].sum(1)
    low, high = np.percentile(means, [2.5, 97.5])
    return float(low), float(high)


def compare(a, b, items):
    """Paired difference a - b. a, b: id -> number; items: id -> {'program': ...}."""
    ids = sorted(items)
    d = [a[i] - b[i] for i in ids]
    low, high = bootstrap_ci(d, [items[i]['program'] for i in ids])
    return {'difference': float(sum(d)) / len(d), 'ci95': [low, high], 'better': low > 0, 'worse': high < 0, 'n': len(d)}


def _both_seeds(result, deterministic):
    if set(result) != ({'all'} if deterministic else set(SEEDS)):
        raise ValueError('wrong seeds: %s' % sorted(result))
    return {s: result['all'] for s in SEEDS} if deterministic else result


def _checked(results, items, deterministic, payload):
    if set(results) != set(items):
        raise ValueError('results do not cover exactly the frozen set (missing %d, unknown %d)'
                         % (len(set(items) - set(results)), len(set(results) - set(items))))
    out = {i: _both_seeds(r, deterministic) for i, r in results.items()}
    for r in out.values():
        for run in r.values():
            if run['status'] != 'OK' and run['status'] not in SLM_FAILURES:
                raise ValueError('status %r: infrastructure failures must be re-run, not scored' % run['status'])
            if run['status'] == 'OK':
                payload(run)
    return out


def _labels_ok(run):
    if set(run['labels']) - set(LABELS):
        raise ValueError('label outside the closed set: %s' % run['labels'])


def score_arm(results, answers, deterministic=False):
    """1A. results: id -> {seed or 'all': {'status', 'labels', optional 'citations': [bool], 'seconds'}}."""
    runs = _checked(results, answers, deterministic, _labels_ok)
    ids, prog = sorted(answers), [answers[i]['program'] for i in sorted(answers)]
    said = {(i, s): set(runs[i][s]['labels']) if runs[i][s]['status'] == 'OK' else None for i in ids for s in SEEDS}
    truth = {i: set(answers[i]['labels']) for i in ids}
    correct = {i: int(all(said[i, s] == truth[i] for s in SEEDS)) for i in ids}
    per_seed = {}
    for s in SEEDS:
        false = [int(bool((said[i, s] or set()) - truth[i])) for i in ids]
        f1 = {}
        for l in LABELS:
            tp = sum(l in truth[i] and l in (said[i, s] or ()) for i in ids)
            fp = sum(l not in truth[i] and l in (said[i, s] or ()) for i in ids)
            fn = sum(l in truth[i] and l not in (said[i, s] or ()) for i in ids)
            f1[l] = {'tp': tp, 'fp': fp, 'fn': fn, 'f1': 2 * tp / (2 * tp + fp + fn) if tp + fp + fn else None}
        cites = [c for i in ids for c in runs[i][s].get('citations', ())]
        times = [runs[i][s]['seconds'] for i in ids if 'seconds' in runs[i][s]]
        per_seed[s] = {
            'correct': sum(said[i, s] == truth[i] for i in ids), 'failures': sum(said[i, s] is None for i in ids),
            'failure_rate': sum(said[i, s] is None for i in ids) / len(ids),
            'false_claims': sum(false), 'false_claim_rate': sum(false) / len(ids),
            'false_claim_ci95': list(bootstrap_ci(false, prog)), 'per_label': f1,
            'citations': {'correct': sum(cites), 'total': len(cites)}, 'mean_seconds': sum(times) / len(times) if times else None}
    worst = max(SEEDS, key=lambda s: per_seed[s]['false_claims'])
    same = [said[i, SEEDS[0]] == said[i, SEEDS[1]] for i in ids]
    return {'n': len(ids), 'correct': correct, 'n_correct': sum(correct.values()), 'per_seed': per_seed,
            'worse_seed': worst, 'false_claims': per_seed[worst]['false_claims'], 'same_answer_in_both_seeds': sum(same)}


def subset(table, key, value):
    return {i: a for i, a in table.items() if a[key] == value}


def decide_1a(better_a0, better_a1, api_not_worse, false_claims, n):
    if not (better_a0 and better_a1):
        return 'FAIL'
    rate = Fraction(false_claims, n)
    if not api_not_worse or rate > CONDITIONAL_MAX:
        return 'FAIL'
    return 'PASS' if rate <= PASS_MAX else 'CONDITIONAL'


def score_1a(arms, answers):
    """arms: {'A0': results, 'A1': results, 'A2': results, 'A3': results}. answers: id -> {program, labels, stratum, origin}."""
    s = {a: score_arm(arms[a], answers, deterministic=a in ('A0', 'A1')) for a in ('A0', 'A1', 'A2', 'A3')}
    diff = lambda b, items: compare(s['A3']['correct'], s[b]['correct'], items)
    overall = {b: diff(b, answers) for b in ('A0', 'A1', 'A2')}
    parts = {}
    for key in ('stratum', 'origin'):
        for value in sorted({a[key] for a in answers.values()}):
            items = subset(answers, key, value)
            parts[value] = {'n': len(items), 'n_correct': {a: sum(s[a]['correct'][i] for i in items) for a in s},
                            'A3_minus': {b: diff(b, items) for b in ('A0', 'A1', 'A2')}}
    api_ok = all(not parts['API_EXPOSED']['A3_minus'][b]['worse'] for b in ('A0', 'A1'))
    args = (overall['A0']['better'], overall['A1']['better'])
    false, n = s['A3']['false_claims'], len(answers)
    worst_with_failures = max(s['A3']['per_seed'][k]['false_claims'] + s['A3']['per_seed'][k]['failures'] for k in SEEDS)
    literal = decide_1a(*args, True if PASS_MAX < Fraction(false, n) <= CONDITIONAL_MAX else api_ok, false, n)
    return {'decision': decide_1a(*args, api_ok, false, n), 'decision_if_conditional_ignores_api': literal,
            'decision_if_failures_are_false_claims': decide_1a(*args, api_ok, worst_with_failures, n),
            'api_stratum_not_worse': api_ok, 'arms': s, 'A3_minus': overall, 'parts': parts}


def score_nav(results, questions, deterministic=False):
    """1B. results: id -> {seed or 'all': {'status', 'opened': [address, ...] in order, mandatory first}}."""
    def opened_ok(run):
        if not MANDATORY <= len(run['opened']) <= MANDATORY + EXTRA:
            raise ValueError('%d opens: outside the budget' % len(run['opened']))
    runs = _checked(results, questions, deterministic, opened_ok)
    done = lambda i, s: runs[i][s]['status'] == 'OK' and set(questions[i]['targets']) <= set(runs[i][s]['opened'])
    return {'success': {i: int(all(done(i, s) for s in SEEDS)) for i in questions},
            'per_seed': {s: {'success': sum(done(i, s) for i in questions),
                             'failures': sum(runs[i][s]['status'] != 'OK' for i in questions),
                             'stopped_early': sum(runs[i][s]['status'] == 'OK' and len(runs[i][s]['opened']) < MANDATORY + EXTRA for i in questions),
                             'opens': sum(len(runs[i][s].get('opened', ())) for i in questions)} for s in SEEDS}}


def score_random(draws, questions):
    """N1. draws: id -> RANDOM_DRAWS lists of opened addresses."""
    if set(draws) != set(questions) or any(len(d) != RANDOM_DRAWS for d in draws.values()):
        raise ValueError('N1 needs %d draws for every question' % RANDOM_DRAWS)
    if any(not MANDATORY <= len(o) <= MANDATORY + EXTRA for d in draws.values() for o in d):
        raise ValueError('opens outside the budget')
    return {i: sum(set(questions[i]['targets']) <= set(o) for o in draws[i]) / RANDOM_DRAWS for i in questions}


def decide_1b(ci):
    return 'SLM_KEEPS_STEP_CHOICE' if ci[0] > 0 else 'CODE_CHOOSES' if ci[1] < 0 else 'INCONCLUSIVE'


def score_1b(n0, n1_draws, n2, questions):
    a, b, r = score_nav(n0, questions, True), score_nav(n2, questions), score_random(n1_draws, questions)
    main = compare(b['success'], a['success'], questions)
    return {'decision': decide_1b(main['ci95']), 'N2_minus_N0': main, 'N2_minus_N1': compare(b['success'], r, questions),
            'N0': a, 'N1_rate': sum(r.values()) / len(r), 'N2': b}


def citation_ok(quote, pseudocode):
    """A quoted line counts when it equals one line of the shown pseudocode, ignoring white space."""
    flat = lambda t: ''.join(t.split())
    return bool(flat(quote)) and flat(quote) in {flat(l) for l in pseudocode.splitlines()}
