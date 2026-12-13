"""TASK 14 - host-side metrics for the paired EMBER2018 / EMBER2024 static run.

Runs on the host with the project .venv (numpy, scikit-learn). Inputs are data only (no paths):
  --results           safe_export_*.zip (verify it FIRST with the kit's trusted export.py)
  --labels            labels_export.csv          (build_corpus.py)
  --selection-report  selection_report.json      (build_corpus.py)
  --plan              selection_plan.csv         (select_samples.py)
  --plan-report       plan_report.json           (select_samples.py)
Rules are frozen in PROTOCOL.md (protocol task14-v1.1). Evidence class: RAW_PE_E2E static,
MalwareBazaar labels not independently verified, DEV - not confirmatory.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import math
import sys
import zipfile
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

SCRIPT_VERSION = 'task14-analyze-v1.1'
PROTOCOL_ID = 'task14-v1.1'
# Model identities pinned by the kit's export.py (MODELS).
EXPECTED_MODELS = {'ember2018': '5db192ec1bda850d0e1873af705b57d05aad414aa35e8520c8315ece1c509609',
                   'ember2024': '4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99'}
DUAL_USE_FAMILIES = ['ConnectWise', 'ScreenConnect', 'AnyDesk', 'TeamViewer', 'NetSupport', 'Atera',
                     'AteraAgent', 'SimpleHelp', 'RemoteUtilities', 'CoinMiner', 'XMRig', 'NiceHash']
PROTOCOL_BUILD_PARAMETERS = dict(min_first_seen='2025-01-01', cap=20, max_bytes=67108864,
                                 dual_use_families=DUAL_USE_FAMILIES)
PROTOCOL_PLAN_PARAMETERS = dict(min_first_seen='2025-01-01', per_family=10, max_total=600,
                                dual_use_families=DUAL_USE_FAMILIES, allowed_file_types=['dll', 'exe'])
MAX_ARCHIVE_BYTES = 12 * 1024 * 1024
MAX_MEMBER_BYTES = 5 * 1024 * 1024
MAX_SIDE_FILE_BYTES = 16 * 1024 * 1024
LOCKED_THRESHOLD_2018 = 0.8321860386013389
BOOTSTRAP_REPS = 2000
BOOTSTRAP_SEED = 20261211
FPR_TARGETS_PCT = (1, 5)
Z95 = 1.959963984540054
BIG_FILE_BYTES = 8 * 1024 * 1024
MIN_FAMILY_N = 10
LABEL_FIELDS = ['sample_id', 'sha256', 'label', 'group', 'dual_use', 'is_dotnet', 'machine', 'size_bytes', 'first_seen']
EXPORT_MEMBERS = {'safe_results.json', 'results.csv', 'EXPORT_MANIFEST.json'}
ROW_FIELDS = {'sample_id', 'target_sha256', 'status', 'parser2018', 'parser2024', 'score2018', 'score2024',
              'duration2018_s', 'duration2024_s', 'repeatable', 'reference_equal',
              'worker_duration_s', 'worker_peak_memory_bytes'}


class AnalysisError(Exception):
    """Hard failure: nothing is written."""


# ---------------------------------------------------------------- inputs
def strict_json(raw: bytes):
    def pairs(values):
        out = {}
        for key, value in values:
            if key in out:
                raise AnalysisError('DUPLICATE_JSON_KEY')
            out[key] = value
        return out

    def bad_constant(_):
        raise AnalysisError('NONFINITE_JSON')
    return json.loads(raw.decode('utf-8-sig'), object_pairs_hook=pairs, parse_constant=bad_constant)


def read_bounded(path: Path, limit: int) -> bytes:
    if path.stat().st_size > limit:
        raise AnalysisError('INPUT_TOO_LARGE')
    with path.open('rb') as f:
        raw = f.read(limit + 1)
    if len(raw) > limit:
        raise AnalysisError('INPUT_TOO_LARGE')
    return raw


def load_results(path: Path):
    """Only the 3-member export zip is accepted (no bare JSON)."""
    raw = read_bounded(path, MAX_ARCHIVE_BYTES)
    input_sha = hashlib.sha256(raw).hexdigest()
    if not zipfile.is_zipfile(io.BytesIO(raw)):
        raise AnalysisError('RESULTS_NOT_EXPORT_ZIP')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos = z.infolist()
        if len(infos) != 3 or {i.filename for i in infos} != EXPORT_MEMBERS:
            raise AnalysisError('EXPORT_ARCHIVE_MEMBERS')
        if any(i.file_size > MAX_MEMBER_BYTES or i.compress_size > MAX_MEMBER_BYTES for i in infos):
            raise AnalysisError('EXPORT_MEMBER_TOO_LARGE')
        with z.open('safe_results.json') as f:
            data = f.read(MAX_MEMBER_BYTES + 1)
        with z.open('EXPORT_MANIFEST.json') as f:
            manifest_raw = f.read(MAX_MEMBER_BYTES + 1)
    if len(data) > MAX_MEMBER_BYTES or len(manifest_raw) > MAX_MEMBER_BYTES:
        raise AnalysisError('EXPORT_MEMBER_TOO_LARGE')
    manifest = strict_json(manifest_raw)
    if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), dict) or \
            manifest['files'].get('safe_results.json') != hashlib.sha256(data).hexdigest():
        raise AnalysisError('EXPORT_CHECKSUM')
    obj = strict_json(data)
    if not isinstance(obj, dict) or obj.get('schema_version') != 'ember-static-safe-results-v1':
        raise AnalysisError('RESULTS_SCHEMA')
    if obj.get('models') != EXPECTED_MODELS:
        raise AnalysisError('RESULTS_MODEL_IDENTITY')
    if obj.get('threshold2018') != LOCKED_THRESHOLD_2018 or obj.get('threshold2024') is not None:
        raise AnalysisError('RESULTS_THRESHOLD')
    rows = obj.get('rows')
    if not isinstance(rows, list) or not rows:
        raise AnalysisError('RESULTS_ROWS')
    by_id = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != ROW_FIELDS or row['sample_id'] in by_id:
            raise AnalysisError('RESULTS_ROW_SCHEMA')
        if row['status'] == 'OK':
            for key in ('score2018', 'score2024'):
                v = row[key]
                if type(v) not in (int, float) or not math.isfinite(v) or not 0 <= v <= 1:
                    raise AnalysisError('RESULTS_SCORE')
        by_id[row['sample_id']] = row
    meta = dict(source='zip', input_sha256=input_sha, safe_results_sha256=hashlib.sha256(data).hexdigest(),
                kit_manifest_sha256=obj.get('kit_manifest_sha256'), models=obj.get('models'),
                counts=obj.get('counts'))
    return by_id, meta


def _bool(value: str) -> bool:
    if value not in ('true', 'false'):
        raise AnalysisError('LABELS_BOOL')
    return value == 'true'


def load_labels(path: Path):
    raw = read_bounded(path, MAX_SIDE_FILE_BYTES)
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    if reader.fieldnames != LABEL_FIELDS:
        raise AnalysisError('LABELS_SCHEMA')
    out = {}
    for r in reader:
        if r['sample_id'] in out or r['label'] not in ('MALICIOUS', 'BENIGN'):
            raise AnalysisError('LABELS_ROW')
        out[r['sample_id']] = dict(sha256=r['sha256'].lower(), label=r['label'], group=r['group'],
                                   dual_use=_bool(r['dual_use']), is_dotnet=_bool(r['is_dotnet']),
                                   machine=r['machine'], size_bytes=int(r['size_bytes']), first_seen=r['first_seen'])
    if not out:
        raise AnalysisError('LABELS_EMPTY')
    return out, hashlib.sha256(raw).hexdigest()


def load_plan(path: Path):
    raw = read_bounded(path, MAX_SIDE_FILE_BYTES)
    reader = csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    if reader.fieldnames != ['sha256', 'family', 'first_seen', 'file_type']:
        raise AnalysisError('PLAN_SCHEMA')
    return {r['sha256'].lower(): r['family'] for r in reader}, hashlib.sha256(raw).hexdigest()


def load_report(path: Path, code: str) -> dict:
    obj = strict_json(read_bounded(path, MAX_SIDE_FILE_BYTES))
    if not isinstance(obj, dict) or not isinstance(obj.get('parameters'), dict):
        raise AnalysisError(code)
    return obj


def check_provenance(labels, labels_sha, plan_sha, build_rep, plan_rep):
    """Hard binding between the files the Owner brought back; returns protocol deviations."""
    if build_rep.get('labels_export_sha256') != labels_sha:
        raise AnalysisError('LABELS_NOT_FROM_THIS_BUILD')
    if plan_rep.get('selection_plan_sha256') != plan_sha:
        raise AnalysisError('PLAN_NOT_FROM_THIS_SELECTION')
    totals = build_rep.get('totals', {})
    n_mal = sum(v['label'] == 'MALICIOUS' for v in labels.values())
    if (totals.get('samples'), totals.get('MALICIOUS'), totals.get('BENIGN')) != (len(labels), n_mal, len(labels) - n_mal):
        raise AnalysisError('LABEL_COUNT_MISMATCH')
    deviations = []
    for name, rep, expected in (('build_corpus', build_rep, PROTOCOL_BUILD_PARAMETERS),
                                ('select_samples', plan_rep, PROTOCOL_PLAN_PARAMETERS)):
        if rep.get('protocol') != PROTOCOL_ID:
            deviations.append(f"{name}: protocol={rep.get('protocol')!r}, cần {PROTOCOL_ID!r}")
        for key, value in expected.items():
            if rep['parameters'].get(key) != value:
                deviations.append(f"{name}: {key}={rep['parameters'].get(key)!r}, mặc định {value!r}")
    if build_rep.get('accounting_ok') is not True:
        deviations.append('build_corpus: accounting_ok khác true')
    build_csv = sorted(x.get('sha256') for x in build_rep.get('bazaar_csv_inputs', []))
    plan_csv = sorted(x.get('sha256') for x in plan_rep.get('bazaar_csv_inputs', []))
    if build_csv != plan_csv:
        deviations.append('build_corpus và select_samples không dùng cùng bộ CSV MalwareBazaar')
    return deviations


def join(results: dict, labels: dict) -> list[dict]:
    if set(results) != set(labels):
        raise AnalysisError('SAMPLE_ID_SET_MISMATCH')
    joined = []
    for sid in sorted(labels):
        lab, res = labels[sid], results[sid]
        scored = res['score2018'] is not None or res['score2024'] is not None or res['status'] == 'OK'
        if scored and res['target_sha256'] is None:
            raise AnalysisError('TARGET_SHA256_MISSING')  # export_target_sha256 must be true
        if res['target_sha256'] is not None and res['target_sha256'] != lab['sha256']:
            raise AnalysisError('TARGET_SHA256_MISMATCH')
        joined.append(dict(sample_id=sid, **lab, status=res['status'],
                           score2018=res['score2018'] if res['status'] == 'OK' else None,
                           score2024=res['score2024'] if res['status'] == 'OK' else None))
    return joined


# ---------------------------------------------------------------- statistics
def wilson(x: int, n: int):
    if n == 0:
        return None
    p = x / n
    denom = 1 + Z95 ** 2 / n
    centre = (p + Z95 ** 2 / (2 * n)) / denom
    half = Z95 * math.sqrt(p * (1 - p) / n + Z95 ** 2 / (4 * n * n)) / denom
    return [max(0.0, centre - half), min(1.0, centre + half)]


def rate(x: int, n: int) -> dict:
    return dict(x=x, n=n, rate=(x / n if n else None), wilson95=wilson(x, n))


def fpr_threshold(benign_scores: np.ndarray, pct: int) -> float:
    """Lowest threshold t (alert iff score >= t) with FPR = #(benign >= t)/n <= pct%."""
    n = len(benign_scores)
    allowed = (n * pct) // 100
    ordered = np.sort(benign_scores)[::-1]
    return float(np.nextafter(ordered[allowed], np.inf)) if allowed < n else 0.0


def percentile_ci(values: np.ndarray):
    values = values[np.isfinite(values)]
    if len(values) == 0:
        return None
    return [float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))]


def paired_bootstrap(mal18, mal24, ben18, ben24):
    """Stratified paired bootstrap: same resampled indices for both models in every replicate."""
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    nm, nb = len(mal18), len(ben18)
    y = np.r_[np.ones(nm), np.zeros(nb)]
    auc_diff = np.empty(BOOTSTRAP_REPS)
    tpr_diff = {pct: np.empty(BOOTSTRAP_REPS) for pct in FPR_TARGETS_PCT}
    for b in range(BOOTSTRAP_REPS):
        im = rng.integers(0, nm, nm)
        ib = rng.integers(0, nb, nb)
        m18, m24, b18, b24 = mal18[im], mal24[im], ben18[ib], ben24[ib]
        auc_diff[b] = roc_auc_score(y, np.r_[m24, b24]) - roc_auc_score(y, np.r_[m18, b18])
        for pct in FPR_TARGETS_PCT:
            t18, t24 = fpr_threshold(b18, pct), fpr_threshold(b24, pct)
            tpr_diff[pct][b] = np.mean(m24 >= t24) - np.mean(m18 >= t18)
    return auc_diff, tpr_diff


# ---------------------------------------------------------------- metrics
def status_counts(rows):
    out: dict = {}
    for r in rows:
        out[r['status']] = out.get(r['status'], 0) + 1
    return dict(sorted(out.items()))


def alert18(r) -> bool:
    return r['status'] == 'OK' and r['score2018'] >= LOCKED_THRESHOLD_2018


def describe(rows, thresholds):
    ok = [r for r in rows if r['status'] == 'OK']
    out = dict(n=len(rows), n_ok=len(ok),
               alerts2018_locked_itt=rate(sum(alert18(r) for r in rows), len(rows)),
               alerts2018_locked_ok_only=rate(sum(alert18(r) for r in ok), len(ok)),
               median_score2018=float(np.median([r['score2018'] for r in ok])) if ok else None,
               median_score2024=float(np.median([r['score2024'] for r in ok])) if ok else None)
    for pct, t in thresholds.items():
        if t is None:
            continue
        out[f'alerts2018_fpr{pct}_ok_only'] = rate(sum(r['score2018'] >= t['ember2018'] for r in ok), len(ok))
        out[f'alerts2024_fpr{pct}_ok_only'] = rate(sum(r['score2024'] >= t['ember2024'] for r in ok), len(ok))
    return out


def analyze(rows, plan: dict) -> dict:
    off_plan = [r for r in rows if r['label'] == 'MALICIOUS' and not r['dual_use'] and r['sha256'] not in plan]
    off_ids = {r['sample_id'] for r in off_plan}
    primary = [r for r in rows if r['label'] == 'MALICIOUS' and not r['dual_use'] and r['sample_id'] not in off_ids]
    dual = [r for r in rows if r['label'] == 'MALICIOUS' and r['dual_use'] and r['sample_id'] not in off_ids]
    benign = [r for r in rows if r['label'] == 'BENIGN']

    out: dict = dict(denominators=dict(
        primary_malware=dict(n=len(primary), status=status_counts(primary)),
        dual_use_malware=dict(n=len(dual), status=status_counts(dual)),
        benign=dict(n=len(benign), status=status_counts(benign)),
        off_plan_malware=dict(n=len(off_plan), status=status_counts(off_plan))))

    in_corpus = {r['sha256'] for r in rows if r['label'] == 'MALICIOUS'}
    unavailable = sum(1 for s in plan if s not in in_corpus)
    detected = sum(alert18(r) for r in rows if r['label'] == 'MALICIOUS' and r['sha256'] in plan)
    out['plan'] = dict(planned=len(plan), in_corpus=len(plan) - unavailable, unavailable=unavailable,
                       note='UNAVAILABLE = planned SHA256 not present in corpus (not downloaded or excluded '
                            'by build_corpus); never replaced.',
                       tpr2018_locked_plan_itt=rate(detected, len(plan)))

    # M1 - EMBER2018 at locked threshold.
    p_ok = [r for r in primary if r['status'] == 'OK']
    b_ok = [r for r in benign if r['status'] == 'OK']
    out['M1_ember2018_locked'] = dict(
        threshold=LOCKED_THRESHOLD_2018,
        tpr_itt=rate(sum(alert18(r) for r in primary), len(primary)),
        fpr_itt=rate(sum(alert18(r) for r in benign), len(benign)),
        tpr_ok_only=rate(sum(alert18(r) for r in p_ok), len(p_ok)),
        fpr_ok_only=rate(sum(alert18(r) for r in b_ok), len(b_ok)))

    # M2/M3 - paired, OK in both models (status OK carries both scores).
    thresholds = {pct: None for pct in FPR_TARGETS_PCT}
    if p_ok and b_ok:
        m18 = np.array([r['score2018'] for r in p_ok]); m24 = np.array([r['score2024'] for r in p_ok])
        b18 = np.array([r['score2018'] for r in b_ok]); b24 = np.array([r['score2024'] for r in b_ok])
        y = np.r_[np.ones(len(m18)), np.zeros(len(b18))]
        auc18 = float(roc_auc_score(y, np.r_[m18, b18])); auc24 = float(roc_auc_score(y, np.r_[m24, b24]))
        auc_boot, tpr_boot = paired_bootstrap(m18, m24, b18, b24)
        out['M2_auc'] = dict(n_malware=len(m18), n_benign=len(b18), ember2018=auc18, ember2024=auc24,
                             diff_2024_minus_2018=auc24 - auc18, diff_ci95=percentile_ci(auc_boot),
                             bootstrap=dict(reps=BOOTSTRAP_REPS, seed=BOOTSTRAP_SEED, kind='paired, stratified by label'))
        m3 = {}
        for pct in FPR_TARGETS_PCT:
            t18, t24 = fpr_threshold(b18, pct), fpr_threshold(b24, pct)
            thresholds[pct] = dict(ember2018=t18, ember2024=t24)
            tpr18 = int(np.sum(m18 >= t18)); tpr24 = int(np.sum(m24 >= t24))
            m3[f'fpr_le_{pct}pct'] = dict(
                threshold2018=t18, threshold2024=t24,
                achieved_fpr2018=rate(int(np.sum(b18 >= t18)), len(b18)),
                achieved_fpr2024=rate(int(np.sum(b24 >= t24)), len(b24)),
                tpr2018=rate(tpr18, len(m18)), tpr2024=rate(tpr24, len(m24)),
                tpr_diff_2024_minus_2018=(tpr24 - tpr18) / len(m18), tpr_diff_ci95=percentile_ci(tpr_boot[pct]),
                benign_alerts_allowed=(len(b18) * pct) // 100)
        out['M3_tpr_at_fixed_fpr'] = dict(
            note='Post-hoc thresholds chosen on this benign set for model comparison only; NOT product thresholds.',
            **m3)
    else:
        out['M2_auc'] = out['M3_tpr_at_fixed_fpr'] = 'NOT_COMPUTABLE: need >=1 OK primary malware and >=1 OK benign'

    # Descriptive subgroups.
    sub: dict = {}
    for name, part in (('primary_malware', primary), ('benign', benign)):
        groups = {
            'is_dotnet=true': [r for r in part if r['is_dotnet']],
            'is_dotnet=false': [r for r in part if not r['is_dotnet']],
            'machine=0x14c': [r for r in part if r['machine'] == '0x14c'],
            'machine=0x8664': [r for r in part if r['machine'] == '0x8664'],
            'size>8MiB': [r for r in part if r['size_bytes'] > BIG_FILE_BYTES],
        }
        sub[name] = {k: describe(v, thresholds) for k, v in groups.items() if v}
    sub['primary_malware']['UNATTRIBUTED'] = describe([r for r in primary if r['group'] == 'UNATTRIBUTED'], thresholds)
    families: dict = {}
    for r in primary:
        families.setdefault(r['group'], []).append(r)
    sub['families_n_ge_10'] = {f: describe(v, thresholds) for f, v in sorted(families.items()) if len(v) >= MIN_FAMILY_N}
    sub['dual_use_malware'] = describe(dual, thresholds)
    if off_plan:
        sub['off_plan_malware'] = describe(off_plan, thresholds)
    out['subgroups_descriptive'] = sub
    return out


# ---------------------------------------------------------------- report
def pct(r):
    if not isinstance(r, dict) or r.get('rate') is None:
        return 'n/a'
    lo, hi = r['wilson95']
    return f"{r['x']}/{r['n']} = {100 * r['rate']:.1f}% (Wilson 95%: {100 * lo:.1f}–{100 * hi:.1f}%)"


def ci(v):
    return 'n/a' if v is None else f'[{v[0]:+.4f}, {v[1]:+.4f}]'


def render_md(res: dict) -> str:
    d = res['metrics']['denominators']
    m1 = res['metrics']['M1_ember2018_locked']
    lines = [
        '# TASK 14 — Kết quả EMBER2018 vs EMBER2024 (detector tĩnh)', '',
        '**Lần chạy hoàn chỉnh đầu tiên là kết quả chính; nếu có chạy lại phải báo cả hai.**', '',
        '**Loại bằng chứng:** RAW_PE_E2E, chỉ phân tích tĩnh (không chạy mẫu). Nhãn malware lấy từ MalwareBazaar '
        '(signature/first_seen), **chưa xác minh độc lập**. Nhãn benign = Owner tải từ trang chính thức của hãng. '
        '**DEV/diagnostic, không phải confirmatory.**', '',
        f"Protocol: `{res['protocol']}` · script `{res['script_version']}`", '']
    if res['protocol_deviations']:
        lines += ['## ⚠ LỆCH PROTOCOL', '', '**Kết quả dưới đây KHÔNG theo đúng protocol đã khóa:**', '']
        lines += [f'- **LỆCH PROTOCOL:** {d}' for d in res['protocol_deviations']] + ['']
    else:
        lines += ['Tham số khớp mặc định của protocol (không có LỆCH PROTOCOL).', '']
    inp = res['inputs']
    lines += ['## Tham số và nguồn dữ liệu thực tế', '',
              '| Mục | Giá trị |', '|---|---|',
              f"| build_corpus parameters | `{json.dumps(inp['build_parameters'], ensure_ascii=False)}` |",
              f"| select_samples parameters | `{json.dumps(inp['plan_parameters'], ensure_ascii=False)}` |",
              f"| corpus.json sha256 | `{inp['corpus_sha256']}` |",
              f"| CSV MalwareBazaar (build_corpus) sha256 | {', '.join(f'`{x}`' for x in inp['build_csv_sha256'])} |",
              f"| CSV MalwareBazaar (select_samples) sha256 | {', '.join(f'`{x}`' for x in inp['plan_csv_sha256'])} |",
              f"| export zip sha256 | `{inp['results']['input_sha256']}` |",
              f"| kit_manifest_sha256 | `{inp['results']['kit_manifest_sha256']}` |",
              f"| labels_export.csv sha256 | `{inp['labels_sha256']}` |",
              f"| selection_plan.csv sha256 | `{inp['plan_sha256']}` |",
              f"| selection_report.json sha256 | `{inp['selection_report_sha256']}` |",
              f"| plan_report.json sha256 | `{inp['plan_report_sha256']}` |", '',
        '## Mẫu số (đếm status theo nhãn)', '',
        '| Nhóm | n | Status |', '|---|---|---|']
    for key, title in (('primary_malware', 'Malware nhóm chính (không dual-use)'), ('dual_use_malware', 'Malware dual-use'),
                       ('benign', 'Benign'), ('off_plan_malware', 'Malware ngoài danh sách chọn')):
        lines.append(f"| {title} | {d[key]['n']} | {', '.join(f'{k}={v}' for k, v in d[key]['status'].items()) or '-'} |")
    if 'plan' in res['metrics']:
        p = res['metrics']['plan']
        lines += ['', f"Danh sách chọn trước: {p['planned']} SHA256; có trong corpus {p['in_corpus']}; "
                      f"UNAVAILABLE {p['unavailable']} (không thay mẫu). TPR EMBER2018 tính trên toàn danh sách "
                      f"(UNAVAILABLE = bỏ sót): {pct(p['tpr2018_locked_plan_itt'])}."]
    lines += ['', f"## M1 — EMBER2018 ở ngưỡng khóa {LOCKED_THRESHOLD_2018} (score ≥ ngưỡng = báo malware)", '',
              '| Chỉ số | ITT (chính) | Chỉ mẫu OK |', '|---|---|---|',
              f"| TPR (bắt được malware) | {pct(m1['tpr_itt'])} | {pct(m1['tpr_ok_only'])} |",
              f"| FPR (báo nhầm benign) | {pct(m1['fpr_itt'])} | {pct(m1['fpr_ok_only'])} |", '',
              'ITT: malware không chấm được (status khác OK) tính là bỏ sót; benign không chấm được không tính là báo nhầm.', '']
    m2 = res['metrics']['M2_auc']
    lines += ['## M2 — ROC-AUC (mẫu OK ở cả hai model)', '']
    if isinstance(m2, dict):
        lines += ['| Model | AUC |', '|---|---|', f"| EMBER2018 | {m2['ember2018']:.4f} |", f"| EMBER2024 | {m2['ember2024']:.4f} |",
                  '', f"Hiệu AUC (2024 − 2018) = {m2['diff_2024_minus_2018']:+.4f}, CI 95% paired bootstrap "
                      f"({m2['bootstrap']['reps']} lần, seed {m2['bootstrap']['seed']}): {ci(m2['diff_ci95'])}. "
                      f"n malware = {m2['n_malware']}, n benign = {m2['n_benign']}.", '']
    else:
        lines += [m2, '']
    m3 = res['metrics']['M3_tpr_at_fixed_fpr']
    lines += ['## M3 — TPR ở FPR cố định (ngưỡng hậu nghiệm)', '']
    if isinstance(m3, dict):
        lines += ['**Ngưỡng hậu nghiệm, chỉ để so sánh hai model; không phải ngưỡng sản phẩm.**', '',
                  '| Mục tiêu FPR | Ngưỡng 2018 | TPR 2018 | Ngưỡng 2024 | TPR 2024 | Hiệu TPR (2024−2018), CI 95% |',
                  '|---|---|---|---|---|---|']
        for p_ in FPR_TARGETS_PCT:
            r = m3[f'fpr_le_{p_}pct']
            lines.append(f"| ≤ {p_}% (cho phép {r['benign_alerts_allowed']} báo nhầm) | {r['threshold2018']:.6f} | {pct(r['tpr2018'])} | "
                         f"{r['threshold2024']:.6f} | {pct(r['tpr2024'])} | {r['tpr_diff_2024_minus_2018']:+.4f} {ci(r['tpr_diff_ci95'])} |")
        lines.append('')
    else:
        lines += [m3, '']
    lines += ['## Nhóm con (mô tả, không kiểm định)', '',
              '| Nhóm | n | n OK | 2018 ngưỡng khóa (ITT) | 2018 @FPR≤1% (OK) | 2024 @FPR≤1% (OK) | median 2018 | median 2024 |',
              '|---|---|---|---|---|---|---|---|']
    sub = res['metrics']['subgroups_descriptive']

    def subrow(title, s):
        med = lambda v: 'n/a' if v is None else f'{v:.3f}'
        lines.append(f"| {title} | {s['n']} | {s['n_ok']} | {pct(s['alerts2018_locked_itt'])} | "
                     f"{pct(s.get('alerts2018_fpr1_ok_only'))} | {pct(s.get('alerts2024_fpr1_ok_only'))} | "
                     f"{med(s['median_score2018'])} | {med(s['median_score2024'])} |")
    for part, title in (('primary_malware', 'Malware'), ('benign', 'Benign')):
        for k, s in sub[part].items():
            subrow(f'{title}: {k}', s)
    for fam, s in sub['families_n_ge_10'].items():
        subrow(f'Họ {fam}', s)
    subrow('Malware dual-use', sub['dual_use_malware'])
    if 'off_plan_malware' in sub:
        subrow('Malware ngoài danh sách', sub['off_plan_malware'])
    lines += ['', 'Với benign, cột "ngưỡng khóa"/"@FPR" là tỉ lệ báo nhầm; với malware là tỉ lệ bắt được. '
                  'Score là raw score của LightGBM, không phải xác suất đã hiệu chỉnh.', '']
    return '\n'.join(lines)


def run(args) -> dict:
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        raise AnalysisError('OUT_DIR_EXISTS')
    results, results_meta = load_results(Path(args.results))
    labels, labels_sha = load_labels(Path(args.labels))
    plan, plan_sha = load_plan(Path(args.plan))
    build_rep = load_report(Path(args.selection_report), 'SELECTION_REPORT_SCHEMA')
    plan_rep = load_report(Path(args.plan_report), 'PLAN_REPORT_SCHEMA')
    deviations = check_provenance(labels, labels_sha, plan_sha, build_rep, plan_rep)
    rows = join(results, labels)
    sha_of = lambda path: hashlib.sha256(Path(path).read_bytes()).hexdigest()
    res = dict(script_version=SCRIPT_VERSION, protocol=PROTOCOL_ID,
               evidence=dict(kind='RAW_PE_E2E', mode='static only', label_source='MalwareBazaar signature/first_seen '
                             '(not independently verified); benign = official vendor downloads',
                             status='DEV/diagnostic, not confirmatory',
                             run_rule='first complete run is primary; any rerun must be reported alongside'),
               protocol_deviations=deviations,
               inputs=dict(results=results_meta, labels_sha256=labels_sha, plan_sha256=plan_sha,
                           selection_report_sha256=sha_of(args.selection_report),
                           plan_report_sha256=sha_of(args.plan_report),
                           corpus_sha256=build_rep.get('corpus_sha256'),
                           build_parameters=build_rep['parameters'], plan_parameters=plan_rep['parameters'],
                           build_csv_sha256=[x.get('sha256') for x in build_rep.get('bazaar_csv_inputs', [])],
                           plan_csv_sha256=[x.get('sha256') for x in plan_rep.get('bazaar_csv_inputs', [])],
                           build_excluded=build_rep.get('excluded'), plan_excluded=plan_rep.get('excluded')),
               metrics=analyze(rows, plan))
    out_dir.mkdir(parents=True, exist_ok=False)
    with (out_dir / 'results.json').open('x', encoding='utf-8') as f:
        json.dump(res, f, indent=2, ensure_ascii=True, allow_nan=False)
    with (out_dir / 'RESULTS.md').open('x', encoding='utf-8') as f:
        f.write(render_md(res))
    return res


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description='TASK 14 host-side detector metrics.')
    ap.add_argument('--results', required=True)
    ap.add_argument('--labels', required=True)
    ap.add_argument('--selection-report', required=True)
    ap.add_argument('--plan', required=True)
    ap.add_argument('--plan-report', required=True)
    ap.add_argument('--out-dir', required=True)
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        res = run(args)
    except AnalysisError as exc:
        print(json.dumps(dict(status='FAILED', code=str(exc))))
        return 2
    except Exception as exc:  # never print messages/tracebacks: they can carry paths
        print(json.dumps(dict(status='FAILED', code='UNEXPECTED_' + type(exc).__name__)))
        return 2
    print(json.dumps(dict(status='ANALYZED', protocol_deviations=len(res['protocol_deviations']),
                          denominators=res['metrics']['denominators']), indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
