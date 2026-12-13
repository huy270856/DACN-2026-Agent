"""TASK 14 - pick the fixed list of MalwareBazaar SHA256 the Owner will download (runs in the VM).

Stdlib only, Python 3.12. Reads metadata CSV only; it does NOT download anything and makes no
network call. Selection rules are frozen in PROTOCOL.md (protocol task14-v1.1):
  1. keep rows with file_type_guess in {exe, dll} and first_seen >= --min-first-seen,
     drop dual-use families; signature 'n/a' -> family UNATTRIBUTED (capped like any family);
  2. inside each family: ascending sha256, at most --per-family;
  3. families ordered by sha256(family name, UTF-8), then round-robin one per family per round
     until --max-total or no samples left.
CSV parsing and the dual-use list are kept identical to build_corpus.py (checked by tests).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

SCRIPT_VERSION = 'task14-select-samples-v1.1'
PROTOCOL_ID = 'task14-v1.1'
DUAL_USE_FAMILIES = ('ConnectWise', 'ScreenConnect', 'AnyDesk', 'TeamViewer', 'NetSupport', 'Atera',
                     'AteraAgent', 'SimpleHelp', 'RemoteUtilities', 'CoinMiner', 'XMRig', 'NiceHash')
DUAL_USE_LOWER = frozenset(x.lower() for x in DUAL_USE_FAMILIES)
DEFAULT_COLUMNS = ('first_seen_utc', 'sha256_hash', 'md5_hash', 'sha1_hash', 'reporter', 'file_name',
                   'file_type_guess', 'mime_type', 'signature', 'clamav', 'vtpercent', 'imphash', 'ssdeep', 'tlsh')
ALLOWED_TYPES = frozenset(('exe', 'dll'))


class SelectError(Exception):
    pass


def normalize_family(signature: str) -> str:
    value = (signature or '').strip()
    return 'UNATTRIBUTED' if value == '' or value.lower() == 'n/a' else value


def is_dual_use(family: str) -> bool:
    return family.lower() in DUAL_USE_LOWER


def _parse_line(line: str) -> list[str]:
    return next(csv.reader([line], skipinitialspace=True), [])


def iter_bazaar_rows(path: Path):
    """Yield (row_dict | None) per data line; None = malformed row. Streams the file.

    Comment lines start with '#'. The MalwareBazaar dump puts its header inside a comment
    ('# "first_seen_utc","sha256_hash",...'), so a comment containing sha256_hash is the header.
    """
    header = None
    with path.open('r', encoding='utf-8', errors='replace', newline='') as handle:
        for raw in handle:
            line = raw.strip('\r\n')
            if not line.strip():
                continue
            stripped = line.lstrip()
            if stripped.startswith('#'):
                body = stripped.lstrip('#').strip()
                if 'sha256_hash' in body and 'first_seen_utc' in body:
                    header = [c.strip() for c in _parse_line(body)]
                continue
            fields = _parse_line(line)
            if header is None and 'sha256_hash' in fields and 'first_seen_utc' in fields:
                header = [c.strip() for c in fields]
                continue
            columns = header or list(DEFAULT_COLUMNS)
            if len(fields) != len(columns):
                yield None
                continue
            yield dict(zip(columns, (f.strip() for f in fields)))


def normalize_bazaar_row(row: dict | None):
    """Return (sha256, family, first_seen_date_iso, file_type) or None when malformed."""
    if row is None:
        return None
    sha = row.get('sha256_hash', '').strip().lower()
    if len(sha) != 64 or any(c not in '0123456789abcdef' for c in sha):
        return None
    try:
        first_seen = dt.date.fromisoformat(row.get('first_seen_utc', '').strip()[:10])
    except ValueError:
        return None
    return sha, normalize_family(row.get('signature', '')), first_seen.isoformat(), row.get('file_type_guess', '').strip().lower()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def family_order_key(family: str):
    return hashlib.sha256(family.encode('utf-8')).hexdigest(), family


def select(args) -> dict:
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        raise SelectError('OUT_DIR_EXISTS')
    min_first_seen = dt.date.fromisoformat(args.min_first_seen)
    if args.per_family < 1 or args.max_total < 1:
        raise SelectError('BAD_LIMITS')
    csv_paths = [Path(p) for p in args.bazaar_csv]
    if any(not p.is_file() for p in csv_paths):
        raise SelectError('BAZAAR_CSV_MISSING')

    # Pass 1 (streaming): row-level filters; keep the first record of each eligible sha256 and
    # how many eligible rows carry it. Every row lands in exactly one bucket, so
    # rows_read == sum(excluded) + eligible_unique_sha256 (checked below).
    rows_read = 0
    excluded: dict = {}
    eligible: dict = {}
    eligible_rows: dict = {}
    inputs = []
    for p in csv_paths:
        n = 0
        for raw in iter_bazaar_rows(p):
            n += 1
            rec = normalize_bazaar_row(raw)
            if rec is None:
                reason = 'BAD_ROW'
            elif rec[3] not in ALLOWED_TYPES:
                reason = 'WRONG_TYPE'
            elif dt.date.fromisoformat(rec[2]) < min_first_seen:
                reason = 'TOO_OLD'
            elif is_dual_use(rec[1]):
                reason = 'DUAL_USE'
            else:
                eligible.setdefault(rec[0], rec[1:])
                eligible_rows[rec[0]] = eligible_rows.get(rec[0], 0) + 1
                continue
            excluded[reason] = excluded.get(reason, 0) + 1
        rows_read += n
        inputs.append(dict(sha256=sha256_file(p), data_rows=n))

    # Pass 2 (streaming): any row (eligible or not) of an eligible sha256 with different metadata
    # -> drop that sha256; all its eligible rows count as METADATA_CONFLICT.
    conflicts: set = set()
    for p in csv_paths:
        for raw in iter_bazaar_rows(p):
            rec = normalize_bazaar_row(raw)
            if rec is not None and rec[0] in eligible and eligible[rec[0]] != rec[1:]:
                conflicts.add(rec[0])
    for sha in sorted(conflicts):
        excluded['METADATA_CONFLICT'] = excluded.get('METADATA_CONFLICT', 0) + eligible_rows[sha]
        del eligible[sha]
    duplicates = sum(n - 1 for sha, n in eligible_rows.items() if sha in eligible)
    if duplicates:
        excluded['DUPLICATE_ROW'] = duplicates
    if rows_read != sum(excluded.values()) + len(eligible):
        raise SelectError('INTERNAL_ACCOUNTING_MISMATCH')

    families: dict = {}
    for sha, (family, first_seen, file_type) in eligible.items():
        families.setdefault(family, []).append((sha, first_seen, file_type))
    queues = {f: sorted(v)[:args.per_family] for f, v in families.items()}
    order = sorted(queues, key=family_order_key)

    plan = []
    depth = 0
    while len(plan) < args.max_total and any(depth < len(queues[f]) for f in order):
        for family in order:
            if len(plan) >= args.max_total:
                break
            if depth < len(queues[family]):
                sha, first_seen, file_type = queues[family][depth]
                plan.append(dict(sha256=sha, family=family, first_seen=first_seen, file_type=file_type))
        depth += 1

    def by_month(records):
        out: dict = {}
        for first_seen in records:
            out[first_seen[:7]] = out.get(first_seen[:7], 0) + 1
        return dict(sorted(out.items()))

    per_family_selected: dict = {}
    for r in plan:
        per_family_selected[r['family']] = per_family_selected.get(r['family'], 0) + 1
    report = {
        'script_version': SCRIPT_VERSION,
        'protocol': PROTOCOL_ID,
        'parameters': dict(min_first_seen=min_first_seen.isoformat(), per_family=args.per_family,
                           max_total=args.max_total, dual_use_families=list(DUAL_USE_FAMILIES),
                           allowed_file_types=sorted(ALLOWED_TYPES)),
        'bazaar_csv_inputs': inputs,
        'rows_read': rows_read,
        'excluded': dict(sorted(excluded.items())),
        'metadata_conflict_sha256_count': len(conflicts),
        'accounting': 'rows_read == sum(excluded) + eligible_unique_sha256',
        'eligible_unique_sha256': len(eligible),
        'eligible_families': len(families),
        'selected_total': len(plan),
        'selected_families': len(per_family_selected),
        'selected_unattributed': per_family_selected.get('UNATTRIBUTED', 0),
        'selected_per_family': dict(sorted(per_family_selected.items())),
        'first_seen_by_month_eligible': by_month(v[1] for v in eligible.values()),
        'first_seen_by_month_selected': by_month(r['first_seen'] for r in plan),
    }

    out_dir.mkdir(parents=True, exist_ok=False)
    with (out_dir / 'to_download.txt').open('x', encoding='ascii', newline='') as f:
        f.write(''.join(r['sha256'] + '\n' for r in plan))
    with (out_dir / 'selection_plan.csv').open('x', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['sha256', 'family', 'first_seen', 'file_type'], lineterminator='\n')
        writer.writeheader()
        writer.writerows(plan)
    report['to_download_sha256'] = sha256_file(out_dir / 'to_download.txt')
    report['selection_plan_sha256'] = sha256_file(out_dir / 'selection_plan.csv')
    with (out_dir / 'plan_report.json').open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2, ensure_ascii=True, allow_nan=False)
    return report


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description='TASK 14 deterministic MalwareBazaar sample plan (metadata only).')
    ap.add_argument('--bazaar-csv', required=True, nargs='+')
    ap.add_argument('--out-dir', required=True)
    ap.add_argument('--min-first-seen', default='2025-01-01')
    ap.add_argument('--per-family', type=int, default=10)
    ap.add_argument('--max-total', type=int, default=600)
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        report = select(args)
    except SelectError as exc:
        print(json.dumps(dict(status='FAILED', code=str(exc))))
        return 2
    except Exception as exc:  # never print messages/tracebacks: they can carry paths
        print(json.dumps(dict(status='FAILED', code='UNEXPECTED_' + type(exc).__name__)))
        return 2
    print(json.dumps({k: report[k] for k in ('rows_read', 'excluded', 'eligible_unique_sha256', 'eligible_families',
                                              'selected_total', 'selected_families', 'selected_unattributed',
                                              'to_download_sha256')}, indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
