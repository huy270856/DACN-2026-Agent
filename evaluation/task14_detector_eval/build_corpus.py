"""TASK 14 - build corpus.json for the offline EMBER2018/EMBER2024 runner (runs INSIDE the VM).

Stdlib only, Python 3.12. Reads file bytes only: never executes, opens with a shell, or
imports anything from the scanned folders. Prints counts only, never paths.
Rules are frozen in PROTOCOL.md (protocol task14-v1.1).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import io
import json
import os
import stat
import struct
import sys
from pathlib import Path

SCRIPT_VERSION = 'task14-build-corpus-v1.1'
PROTOCOL_ID = 'task14-v1.1'
DUAL_USE_FAMILIES = ('ConnectWise', 'ScreenConnect', 'AnyDesk', 'TeamViewer', 'NetSupport', 'Atera',
                     'AteraAgent', 'SimpleHelp', 'RemoteUtilities', 'CoinMiner', 'XMRig', 'NiceHash')
DUAL_USE_LOWER = frozenset(x.lower() for x in DUAL_USE_FAMILIES)
# MalwareBazaar CSV dump column order, used only when no header line is present.
DEFAULT_COLUMNS = ('first_seen_utc', 'sha256_hash', 'md5_hash', 'sha1_hash', 'reporter', 'file_name',
                   'file_type_guess', 'mime_type', 'signature', 'clamav', 'vtpercent', 'imphash', 'ssdeep', 'tlsh')
ALLOWED_TYPES = frozenset(('exe', 'dll'))
ALLOWED_MACHINES = {0x14c: '0x14c', 0x8664: '0x8664'}
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
MAX_SAMPLES = 5000
MAX_CORPUS_BYTES = 2 * 1024 * 1024
ORIGIN = 'OWNER_SUPPLIED_UNTRUSTED'


class BuildError(Exception):
    """Hard failure: nothing is written."""


# ---------------------------------------------------------------- MalwareBazaar CSV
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


# ---------------------------------------------------------------- PE header
def parse_pe_header(data: bytes):
    """Return ('OK', machine, is_dotnet) | ('NOT_PE', None, None) | ('UNSUPPORTED_MACHINE', m, None)."""
    try:
        if len(data) < 64 or data[:2] != b'MZ':
            return 'NOT_PE', None, None
        e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
        if e_lfanew < 4 or e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b'PE\0\0':
            return 'NOT_PE', None, None
        machine, _sections = struct.unpack_from('<HH', data, e_lfanew + 4)
        size_opt = struct.unpack_from('<H', data, e_lfanew + 20)[0]
        opt = e_lfanew + 24
        if size_opt < 2 or opt + size_opt > len(data):
            return 'NOT_PE', None, None
        magic = struct.unpack_from('<H', data, opt)[0]
        if magic == 0x10B:
            count_off, dirs_off = 92, 96
        elif magic == 0x20B:
            count_off, dirs_off = 108, 112
        else:
            return 'NOT_PE', None, None
        if count_off + 4 > size_opt:
            return 'NOT_PE', None, None
        if machine not in ALLOWED_MACHINES:
            return 'UNSUPPORTED_MACHINE', machine, None
        rva_count = struct.unpack_from('<I', data, opt + count_off)[0]
        is_dotnet = False
        if rva_count > 14:
            entry = dirs_off + 14 * 8
            if entry + 8 > size_opt:
                return 'NOT_PE', None, None
            clr_rva, clr_size = struct.unpack_from('<II', data, opt + entry)
            is_dotnet = clr_rva != 0 and clr_size != 0
        return 'OK', machine, is_dotnet
    except struct.error:
        return 'NOT_PE', None, None


# ---------------------------------------------------------------- filesystem walk
def _is_link(path: Path, st=None) -> bool:
    st = st or os.lstat(path)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def check_root(value: str, name: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = Path(os.path.abspath(path))
    if str(path).startswith('\\\\'):
        raise BuildError(f'{name}_UNC_REFUSED')
    if not path.is_dir():
        raise BuildError(f'{name}_NOT_A_DIRECTORY')
    for current in (path, *path.parents):
        if current.exists() and _is_link(current):
            raise BuildError(f'{name}_REPARSE_OR_SYMLINK')
    path = path.resolve(strict=True)
    if path == Path(path.anchor):
        raise BuildError(f'{name}_IS_DRIVE_ROOT')
    return path


def walk_files(root: Path, notes: dict):
    """Yield (path, size) for regular files; never descends into or yields links/reparse points.

    Directory entries that are skipped (links, unreadable dirs/entries) go to `notes`, not to the
    per-file exclusion counters, so files_seen == sum(per-file exclusions) + selected holds.
    """
    stack = [root]
    while stack:
        current = stack.pop()
        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError:
            bump(notes, 'UNREADABLE_DIR')
            continue
        for entry in entries:
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                bump(notes, 'UNREADABLE_ENTRY')
                continue
            if _is_link(Path(entry.path), st):
                bump(notes, 'REPARSE_OR_SYMLINK')
                continue
            if stat.S_ISDIR(st.st_mode):
                stack.append(Path(entry.path))
            elif stat.S_ISREG(st.st_mode):
                yield Path(entry.path), st.st_size


def scan_side(root: Path, max_bytes: int, counters: dict, notes: dict, group_of=None):
    """Hash and header-parse every regular file. Returns (candidates, files_seen)."""
    out = []
    seen = 0
    for path, size in walk_files(root, notes):
        seen += 1
        group = None
        if group_of is not None:
            group = group_of(path)
            if group is None:
                counters['BENIGN_FILE_OUTSIDE_PRODUCT_DIR'] = counters.get('BENIGN_FILE_OUTSIDE_PRODUCT_DIR', 0) + 1
                continue
        if size > max_bytes:
            counters['TOO_LARGE'] = counters.get('TOO_LARGE', 0) + 1
            continue
        try:
            with path.open('rb') as handle:
                data = handle.read(max_bytes + 1)
        except OSError:
            counters['UNREADABLE'] = counters.get('UNREADABLE', 0) + 1
            continue
        if len(data) > max_bytes:
            counters['TOO_LARGE'] = counters.get('TOO_LARGE', 0) + 1
            continue
        verdict, machine, is_dotnet = parse_pe_header(data)
        out.append(dict(path=path, sha256=hashlib.sha256(data).hexdigest(), size_bytes=len(data),
                        pe=verdict, machine=machine, is_dotnet=is_dotnet, group=group))
    return out, seen


def bump(counter: dict, key: str, n: int = 1):
    counter[key] = counter.get(key, 0) + n


# ---------------------------------------------------------------- build
def build(args) -> dict:
    out_dir = Path(args.out_dir)
    if out_dir.exists():
        raise BuildError('OUT_DIR_EXISTS')
    min_first_seen = dt.date.fromisoformat(args.min_first_seen)
    if args.cap < 1 or args.max_bytes < 1:
        raise BuildError('BAD_LIMITS')
    malware_root = check_root(args.malware_dir, 'MALWARE_DIR')
    benign_root = check_root(args.benign_dir, 'BENIGN_DIR')
    if malware_root == benign_root or malware_root.is_relative_to(benign_root) or benign_root.is_relative_to(malware_root):
        raise BuildError('ROOTS_OVERLAP')
    csv_paths = [Path(p) for p in args.bazaar_csv]
    for p in csv_paths:
        if not p.is_file():
            raise BuildError('BAZAAR_CSV_MISSING')
    auth_doc = None
    if args.authorization_doc:
        auth_doc = Path(os.path.abspath(args.authorization_doc))
        if not auth_doc.is_file() or _is_link(auth_doc):
            raise BuildError('AUTHORIZATION_DOC_INVALID')

    mal_excl: dict = {}
    ben_excl: dict = {}
    mal_notes: dict = {}
    ben_notes: dict = {}

    def product_of(path: Path):
        rel = path.relative_to(benign_root)
        return rel.parts[0] if len(rel.parts) >= 2 else None

    mal, mal_seen = scan_side(malware_root, args.max_bytes, mal_excl, mal_notes)
    ben, ben_seen = scan_side(benign_root, args.max_bytes, ben_excl, ben_notes, product_of)

    # 1) LABEL_CONFLICT: same bytes on both sides -> drop every copy on both sides.
    conflict = {r['sha256'] for r in mal} & {r['sha256'] for r in ben}
    for side, excl in ((mal, mal_excl), (ben, ben_excl)):
        n = sum(r['sha256'] in conflict for r in side)
        if n:
            bump(excl, 'LABEL_CONFLICT', n)
    mal = [r for r in mal if r['sha256'] not in conflict]
    ben = [r for r in ben if r['sha256'] not in conflict]

    # 2) PE header gate.
    def pe_gate(side, excl):
        kept = []
        for r in side:
            if r['pe'] == 'OK':
                kept.append(r)
            else:
                bump(excl, r['pe'])
        return kept
    mal = pe_gate(mal, mal_excl)
    ben = pe_gate(ben, ben_excl)

    # 3) MalwareBazaar CSV(s), merged by sha256 (streamed; only rows of scanned files are kept).
    #    Malware needs metadata; a benign file whose sha256 is listed there is dropped.
    wanted = {r['sha256'] for r in mal} | {r['sha256'] for r in ben}
    meta: dict = {}
    meta_conflict: set = set()
    csv_info = []
    for p in csv_paths:
        rows = bad = 0
        for raw in iter_bazaar_rows(p):
            rows += 1
            rec = normalize_bazaar_row(raw)
            if rec is None:
                bad += 1
                continue
            if rec[0] not in wanted:
                continue
            if rec[0] in meta and meta[rec[0]] != rec[1:]:
                meta_conflict.add(rec[0])
            meta.setdefault(rec[0], rec[1:])
        csv_info.append(dict(sha256=sha256_file(p), data_rows=rows, malformed_rows=bad))

    kept = []
    for r in mal:
        if r['sha256'] in meta_conflict:
            bump(mal_excl, 'METADATA_CONFLICT')
            continue
        m = meta.get(r['sha256'])
        if m is None:
            bump(mal_excl, 'NO_METADATA')
            continue
        family, first_seen, file_type = m
        if file_type not in ALLOWED_TYPES:
            bump(mal_excl, 'WRONG_TYPE')
            continue
        if dt.date.fromisoformat(first_seen) < min_first_seen:
            bump(mal_excl, 'TOO_OLD')
            continue
        r.update(group=family, first_seen=first_seen, dual_use=is_dual_use(family))
        kept.append(r)
    mal = kept
    kept = []
    for r in ben:
        if r['sha256'] in meta or r['sha256'] in meta_conflict:
            bump(ben_excl, 'BENIGN_IN_MALWAREBAZAAR')
            continue
        r.update(first_seen='', dual_use=False)
        kept.append(r)
    ben = kept

    # 4) One copy per sha256 per side (benign copy shared by products -> first product by name).
    def dedupe(side, excl):
        best: dict = {}
        for r in sorted(side, key=lambda x: (x['group'], str(x['path']))):
            if r['sha256'] in best:
                bump(excl, 'DUPLICATE_SHA')
            else:
                best[r['sha256']] = r
        return list(best.values())
    mal = dedupe(mal, mal_excl)
    ben = dedupe(ben, ben_excl)

    # 5) Per-group cap, deterministic by ascending sha256.
    def cap(side, excl):
        groups: dict = {}
        for r in side:
            groups.setdefault(r['group'], []).append(r)
        before = {g: len(v) for g, v in sorted(groups.items())}
        chosen = []
        for g in sorted(groups):
            ordered = sorted(groups[g], key=lambda x: x['sha256'])
            chosen.extend(ordered[:args.cap])
            if len(ordered) > args.cap:
                bump(excl, 'OVER_CAP', len(ordered) - args.cap)
        after: dict = {}
        for r in chosen:
            after[r['group']] = after.get(r['group'], 0) + 1
        return chosen, before, dict(sorted(after.items()))
    mal, mal_before, mal_after = cap(mal, mal_excl)
    ben, ben_before, ben_after = cap(ben, ben_excl)

    mal.sort(key=lambda x: (x['group'], x['sha256']))
    ben.sort(key=lambda x: (x['group'], x['sha256']))
    total = len(mal) + len(ben)
    if total == 0:
        raise BuildError('EMPTY_CORPUS')
    if total > MAX_SAMPLES:
        raise BuildError('TOO_MANY_SAMPLES')

    samples, label_rows = [], []
    for i, r in enumerate(mal + ben, start=1):
        sid = f'S{i:04d}'
        malicious = i <= len(mal)
        label = 'MALICIOUS' if malicious else 'BENIGN'
        source = (f"MalwareBazaar signature={r['group']} first_seen={r['first_seen']}" if malicious
                  else f"official vendor download product={r['group']}")
        samples.append(dict(sample_id=sid, path=str(r['path']), sha256=r['sha256'], label=label,
                            label_source=source[:2048], origin=ORIGIN))
        label_rows.append(dict(sample_id=sid, sha256=r['sha256'], label=label, group=r['group'],
                               dual_use=str(r['dual_use']).lower(), is_dotnet=str(r['is_dotnet']).lower(),
                               machine=ALLOWED_MACHINES[r['machine']], size_bytes=r['size_bytes'],
                               first_seen=r['first_seen']))

    corpus_bytes = json.dumps(dict(schema_version='static-corpus-v1', samples=samples),
                              ensure_ascii=True, allow_nan=False, indent=0).encode('ascii')
    if len(corpus_bytes) > MAX_CORPUS_BYTES:
        raise BuildError('CORPUS_TOO_LARGE')
    corpus_sha = hashlib.sha256(corpus_bytes).hexdigest()

    auth_doc_name_ok = auth_doc is not None and (auth_doc.name == 'MALWARE_DATA_AUTHORIZATION.md'
                                                 and auth_doc.parent.name.lower() == 'docs')
    authorization = {
        'schema_version': 'static-corpus-authorization-v1',
        'status': 'NOT_GRANTED',
        'owner_acknowledged': False,
        'authorized_by': '',
        'issued_utc': '',
        'scope': 'STATIC_READ_ONLY',
        'manifest_sha256': corpus_sha,
        'allowed_roots': [str(malware_root), str(benign_root)],
        'allow_malicious': True,
        'export_target_sha256': True,
        'execution_environment': 'VM_STATIC_LAB',
        'project_authorization_document': str(auth_doc) if auth_doc else None,
        'project_authorization_sha256': sha256_file(auth_doc) if auth_doc else None,
        'instructor_confirmation_recorded': False,
    }
    report = {
        'script_version': SCRIPT_VERSION,
        'protocol': PROTOCOL_ID,
        'parameters': dict(min_first_seen=min_first_seen.isoformat(), cap=args.cap, max_bytes=args.max_bytes,
                           dual_use_families=list(DUAL_USE_FAMILIES)),
        'bazaar_csv_inputs': csv_info,
        'files_seen': dict(MALICIOUS=mal_seen, BENIGN=ben_seen),
        'excluded': dict(MALICIOUS=dict(sorted(mal_excl.items())), BENIGN=dict(sorted(ben_excl.items()))),
        'walk_skipped_entries': dict(MALICIOUS=dict(sorted(mal_notes.items())), BENIGN=dict(sorted(ben_notes.items()))),
        'accounting_ok': (mal_seen == sum(mal_excl.values()) + len(mal)
                          and ben_seen == sum(ben_excl.values()) + len(ben)),
        'groups_before_cap': dict(MALICIOUS=mal_before, BENIGN=ben_before),
        'groups_after_cap': dict(MALICIOUS=mal_after, BENIGN=ben_after),
        'totals': dict(MALICIOUS=len(mal), BENIGN=len(ben), dual_use=sum(r['dual_use'] for r in mal),
                       samples=total),
        'corpus_sha256': corpus_sha,
        'authorization_doc_name_accepted_by_runner': auth_doc_name_ok,
    }

    labels_buf = io.StringIO(newline='')
    writer = csv.DictWriter(labels_buf, fieldnames=['sample_id', 'sha256', 'label', 'group', 'dual_use',
                                                    'is_dotnet', 'machine', 'size_bytes', 'first_seen'],
                            lineterminator='\n')
    writer.writeheader()
    writer.writerows(label_rows)
    labels_bytes = labels_buf.getvalue().encode('utf-8')
    report['labels_export_sha256'] = hashlib.sha256(labels_bytes).hexdigest()
    if not report['accounting_ok']:
        raise BuildError('INTERNAL_ACCOUNTING_MISMATCH')

    out_dir.mkdir(parents=True, exist_ok=False)
    with (out_dir / 'corpus.json').open('xb') as f:
        f.write(corpus_bytes)
    with (out_dir / 'labels_export.csv').open('xb') as f:
        f.write(labels_bytes)
    for name, obj in (('selection_report.json', report), ('authorization.draft.json', authorization)):
        with (out_dir / name).open('x', encoding='utf-8') as f:
            json.dump(obj, f, indent=2, ensure_ascii=True, allow_nan=False)
    return report


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description='TASK 14 corpus builder (static, read-only, stdlib).')
    ap.add_argument('--malware-dir', required=True)
    ap.add_argument('--benign-dir', required=True)
    ap.add_argument('--bazaar-csv', required=True, nargs='+')
    ap.add_argument('--out-dir', required=True)
    ap.add_argument('--min-first-seen', default='2025-01-01')
    ap.add_argument('--cap', type=int, default=20)
    ap.add_argument('--max-bytes', type=int, default=67108864)
    ap.add_argument('--authorization-doc')
    return ap.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        report = build(args)
    except BuildError as exc:
        print(json.dumps(dict(status='FAILED', code=str(exc))))
        return 2
    except Exception as exc:  # never print messages/tracebacks: they can carry paths
        print(json.dumps(dict(status='FAILED', code='UNEXPECTED_' + type(exc).__name__)))
        return 2
    print(json.dumps(dict(status='CORPUS_BUILT', totals=report['totals'], excluded=report['excluded'],
                          corpus_sha256=report['corpus_sha256'],
                          authorization_doc_name_accepted_by_runner=report['authorization_doc_name_accepted_by_runner'],
                          authorization='NOT_GRANTED draft - Owner edits status/owner_acknowledged/authorized_by/issued_utc'),
                     indent=1))
    return 0


if __name__ == '__main__':
    sys.exit(main())
