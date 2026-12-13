"""TASK 14 - detector evaluation scripts (synthetic PE headers, synthetic CSV, fake safe_results)."""
from __future__ import annotations

import ast
import csv
import hashlib
import importlib.util
import io
import json
import os
import struct
import sys
import zipfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / 'evaluation' / 'task14_detector_eval'
RUNNER = REPO / 'evaluation' / 'ember2024_poc' / 'vm_handoff' / 'runner.py'


def _load(name, path=None):
    spec = importlib.util.spec_from_file_location(f'task14_{name}', path or ROOT / f'{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bc = _load('build_corpus')
ss = _load('select_samples')
an = _load('analyze')


def make_pe(tag: bytes, machine=0x8664, dotnet=False, pe32plus=True) -> bytes:
    """Minimal PE header (never valid code); tag makes the sha256 unique."""
    dos = bytearray(64)
    dos[:2] = b'MZ'
    struct.pack_into('<I', dos, 0x3C, 64)
    opt_size = 240 if pe32plus else 224
    coff = b'PE\0\0' + struct.pack('<HHIIIHH', machine, 0, 0, 0, 0, opt_size, 0x22)
    opt = bytearray(opt_size)
    struct.pack_into('<H', opt, 0, 0x20B if pe32plus else 0x10B)
    count_off, dirs_off = (108, 112) if pe32plus else (92, 96)
    struct.pack_into('<I', opt, count_off, 16)
    if dotnet:
        struct.pack_into('<II', opt, dirs_off + 14 * 8, 0x2008, 0x48)
    return bytes(dos) + coff + bytes(opt) + b'\0' * 64 + tag


HEADER = ('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
          '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n')


def csv_line(sha, first_seen='2025-03-04 10:00:00', ftype='exe', family='AgentTesla'):
    vals = [first_seen, sha, 'm', 's1', 'rep', 'x.exe', ftype, 'application/x-dosexec', family, 'n/a', 'n/a', 'i', 's', 't']
    return ', '.join(f'"{v}"' for v in vals) + '\n'


def write_csv(path: Path, lines):
    path.write_text('################\n# MalwareBazaar dump\n' + HEADER + ''.join(lines) + '# end\n', encoding='utf-8')
    return path


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ------------------------------------------------------------------ build_corpus
@pytest.fixture()
def lab(tmp_path):
    mal = tmp_path / 'mal'
    ben = tmp_path / 'ben'
    mal.mkdir(); ben.mkdir(); (ben / 'Zeta').mkdir(); (ben / 'Alpha').mkdir()
    files = {}

    def put(folder, name, data):
        (folder / name).write_bytes(data)
        files[name] = sha(data)
        return sha(data)
    lines = []
    for i in range(3):  # 3 AgentTesla, cap 2 below
        h = put(mal, f'at{i}', make_pe(b'at%d' % i))
        lines.append(csv_line(h))
    lines.append(csv_line(put(mal, 'dotnet', make_pe(b'dn', dotnet=True, pe32plus=False, machine=0x14c)), family='n/a'))
    lines.append(csv_line(put(mal, 'old', make_pe(b'old')), first_seen='2024-12-31 23:59:59'))
    lines.append(csv_line(put(mal, 'type', make_pe(b'type')), ftype='msi'))
    put(mal, 'nometa', make_pe(b'nometa'))
    lines.append(csv_line(put(mal, 'notpe', b'MZ' + b'\0' * 100), ftype='exe'))
    lines.append(csv_line(put(mal, 'arm', make_pe(b'arm', machine=0xAA64))))
    lines.append(csv_line(put(mal, 'miner', make_pe(b'miner')), family='xmrig'))
    conflict = make_pe(b'conflict')
    lines.append(csv_line(put(mal, 'conflict', conflict)))
    (ben / 'Alpha' / 'conflict_copy').write_bytes(conflict)
    (mal / 'sub').mkdir()
    (mal / 'sub' / 'at0_copy').write_bytes(make_pe(b'at0'))  # duplicate sha inside malware
    put(ben / 'Alpha', 'a1', make_pe(b'a1'))
    put(ben / 'Zeta', 'z1', make_pe(b'z1'))
    (ben / 'Zeta' / 'shared').write_bytes(make_pe(b'a1'))  # same bytes in two products
    (ben / 'rootfile').write_bytes(make_pe(b'root'))
    lines.append(csv_line(put(ben / 'Zeta', 'listed', make_pe(b'listed')), family='Lumma'))  # benign listed on Bazaar
    csv_path = write_csv(tmp_path / 'bazaar.csv', lines)
    return dict(tmp=tmp_path, mal=mal, ben=ben, csv=csv_path, files=files)


def run_build(lab, out='out', extra=()):
    argv = ['--malware-dir', str(lab['mal']), '--benign-dir', str(lab['ben']), '--bazaar-csv', str(lab['csv']),
            '--out-dir', str(lab['tmp'] / out), '--cap', '2', *extra]
    assert bc.main(argv) == 0
    return lab['tmp'] / out


def test_parse_pe_header_variants():
    assert bc.parse_pe_header(make_pe(b'x')) == ('OK', 0x8664, False)
    assert bc.parse_pe_header(make_pe(b'x', machine=0x14c, pe32plus=False, dotnet=True)) == ('OK', 0x14c, True)
    assert bc.parse_pe_header(b'MZ' + b'\0' * 10)[0] == 'NOT_PE'
    assert bc.parse_pe_header(b'ELF' * 100)[0] == 'NOT_PE'
    assert bc.parse_pe_header(make_pe(b'x', machine=0xAA64))[0] == 'UNSUPPORTED_MACHINE'
    broken = bytearray(make_pe(b'x')); struct.pack_into('<I', broken, 0x3C, 10 ** 6)
    assert bc.parse_pe_header(bytes(broken))[0] == 'NOT_PE'


def test_build_corpus_exclusions_and_outputs(lab, capsys):
    out = run_build(lab)
    printed = capsys.readouterr().out
    assert str(lab['tmp']) not in printed and json.dumps(str(lab['tmp']))[1:-1] not in printed
    rep = json.loads((out / 'selection_report.json').read_text())
    m, b = rep['excluded']['MALICIOUS'], rep['excluded']['BENIGN']
    assert m['LABEL_CONFLICT'] == 1 and b['LABEL_CONFLICT'] == 1
    assert m['NOT_PE'] == 1 and m['UNSUPPORTED_MACHINE'] == 1
    assert m['NO_METADATA'] == 1 and m['WRONG_TYPE'] == 1 and m['TOO_OLD'] == 1
    assert m['DUPLICATE_SHA'] == 1 and m['OVER_CAP'] == 1
    assert b['DUPLICATE_SHA'] == 1 and b['BENIGN_FILE_OUTSIDE_PRODUCT_DIR'] == 1
    assert b['BENIGN_IN_MALWAREBAZAAR'] == 1
    assert rep['accounting_ok'] is True
    for side in ('MALICIOUS', 'BENIGN'):
        assert rep['files_seen'][side] == sum(rep['excluded'][side].values()) + rep['totals'][side]
    assert rep['groups_before_cap']['MALICIOUS']['AgentTesla'] == 3
    assert rep['groups_after_cap']['MALICIOUS']['AgentTesla'] == 2
    corpus_raw = (out / 'corpus.json').read_bytes()
    assert rep['corpus_sha256'] == sha(corpus_raw)
    assert rep['labels_export_sha256'] == sha((out / 'labels_export.csv').read_bytes())
    corpus = json.loads(corpus_raw)
    assert corpus['schema_version'] == 'static-corpus-v1'
    rows = corpus['samples']
    assert [r['sample_id'] for r in rows] == [f'S{i:04d}' for i in range(1, len(rows) + 1)]
    assert all(set(r) == {'sample_id', 'path', 'sha256', 'label', 'label_source', 'origin'} for r in rows)
    assert all(Path(r['path']).is_absolute() and r['origin'] == 'OWNER_SUPPLIED_UNTRUSTED' for r in rows)
    labels = list(csv.DictReader(io.StringIO((out / 'labels_export.csv').read_text())))
    assert 'path' not in labels[0] and not any(str(lab['tmp']) in v for r in labels for v in r.values())
    mal = [r for r in labels if r['label'] == 'MALICIOUS']
    ben = [r for r in labels if r['label'] == 'BENIGN']
    assert all(labels.index(r) < labels.index(ben[0]) for r in mal)  # malware first
    assert [(r['group'], r['sha256']) for r in mal] == sorted((r['group'], r['sha256']) for r in mal)
    at = sorted(lab['files'][f'at{i}'] for i in range(3))
    assert [r['sha256'] for r in mal if r['group'] == 'AgentTesla'] == at[:2]  # cap = 2 lowest sha256
    by_sha = {r['sha256']: r for r in labels}
    assert by_sha[lab['files']['miner']]['dual_use'] == 'true' and by_sha[lab['files']['miner']]['group'] == 'xmrig'
    dn = by_sha[lab['files']['dotnet']]
    assert (dn['is_dotnet'], dn['machine'], dn['group']) == ('true', '0x14c', 'UNATTRIBUTED')
    assert by_sha[lab['files']['a1']]['group'] == 'Alpha'  # shared copy kept in first product by name
    assert lab['files']['conflict'] not in by_sha and lab['files']['listed'] not in by_sha
    auth = json.loads((out / 'authorization.draft.json').read_text())
    assert auth['status'] == 'NOT_GRANTED' and auth['owner_acknowledged'] is False
    assert auth['authorized_by'] == '' and auth['issued_utc'] == ''
    assert auth['manifest_sha256'] == rep['corpus_sha256']
    assert auth['allow_malicious'] is True and auth['export_target_sha256'] is True
    assert auth['execution_environment'] == 'VM_STATIC_LAB'
    assert auth['allowed_roots'] == [str(lab['mal'].resolve()), str(lab['ben'].resolve())]
    assert auth['project_authorization_document'] is None
    assert rep['authorization_doc_name_accepted_by_runner'] is False


def test_build_corpus_deterministic_and_out_dir_new(lab):
    a = run_build(lab, 'o1')
    b = run_build(lab, 'o2')
    assert (a / 'corpus.json').read_bytes() == (b / 'corpus.json').read_bytes()
    assert (a / 'labels_export.csv').read_bytes() == (b / 'labels_export.csv').read_bytes()
    argv = ['--malware-dir', str(lab['mal']), '--benign-dir', str(lab['ben']), '--bazaar-csv', str(lab['csv']),
            '--out-dir', str(a)]
    assert bc.main(argv) == 2


def _make_dir_link(link: Path, target: Path):
    """Junction on Windows (no admin needed), else a directory symlink."""
    if sys.platform == 'win32':
        import _winapi
        _winapi.CreateJunction(str(target), str(link))
        return
    try:
        os.symlink(target, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip('cannot create directory link here')


def test_build_corpus_skips_junction_and_symlink(lab):
    outside = lab['tmp'] / 'outside'
    outside.mkdir()
    (outside / 'hidden').write_bytes(make_pe(b'hidden'))
    _make_dir_link(lab['mal'] / 'linkdir', outside)
    try:
        os.symlink(outside / 'hidden', lab['mal'] / 'filelink')
    except (OSError, NotImplementedError):
        pass  # file symlinks need Developer Mode/admin on Windows; the junction still covers reparse points
    out = run_build(lab, 'ol')
    rep = json.loads((out / 'selection_report.json').read_text())
    assert rep['walk_skipped_entries']['MALICIOUS']['REPARSE_OR_SYMLINK'] >= 1
    assert sha(make_pe(b'hidden')) not in (out / 'labels_export.csv').read_text()
    assert rep['accounting_ok'] is True
    # a root that sits under a link is refused outright
    argv = ['--malware-dir', str(lab['mal'] / 'linkdir'), '--benign-dir', str(lab['ben']),
            '--bazaar-csv', str(lab['csv']), '--out-dir', str(lab['tmp'] / 'ol2')]
    assert bc.main(argv) == 2 and not (lab['tmp'] / 'ol2').exists()


def test_build_corpus_auth_doc_sha_and_runner_schema(lab):
    docs = lab['tmp'] / 'private' / 'docs'
    docs.mkdir(parents=True)
    doc = docs / 'MALWARE_DATA_AUTHORIZATION.md'
    doc.write_text('owner record', encoding='utf-8')
    out = run_build(lab, 'oa', ['--authorization-doc', str(doc)])
    auth = json.loads((out / 'authorization.draft.json').read_text())
    assert auth['project_authorization_sha256'] == sha(doc.read_bytes())
    assert auth['project_authorization_document'] == str(doc)
    assert json.loads((out / 'selection_report.json').read_text())['authorization_doc_name_accepted_by_runner'] is True
    runner_fields = {'schema_version', 'status', 'owner_acknowledged', 'authorized_by', 'issued_utc', 'scope',
                     'manifest_sha256', 'allowed_roots', 'allow_malicious', 'export_target_sha256',
                     'execution_environment', 'project_authorization_document', 'project_authorization_sha256',
                     'instructor_confirmation_recorded'}
    assert set(auth) == runner_fields


@pytest.mark.skipif(not RUNNER.is_file(), reason='kit runner.py (untracked Codex kit) not present')
@pytest.mark.skipif(sys.platform != 'win32', reason='kit runner is Windows-only')
def test_real_runner_load_authorized_accepts_corpus(lab):
    docs = lab['tmp'] / 'private' / 'docs'
    docs.mkdir(parents=True)
    doc = docs / 'MALWARE_DATA_AUTHORIZATION.md'
    doc.write_text('owner record', encoding='utf-8')
    out = run_build(lab, 'or', ['--authorization-doc', str(doc)])
    saved_path, saved_bytecode = list(sys.path), sys.dont_write_bytecode
    before = set(sys.modules)
    try:
        runner = _load('kit_runner', RUNNER)
    finally:  # runner mutates sys.path/dont_write_bytecode and imports top-level 'package'/'export'
        sys.path[:] = saved_path
        sys.dont_write_bytecode = saved_bytecode
        for name in set(sys.modules) - before:
            if name in ('package', 'export'):
                del sys.modules[name]
    draft = out / 'authorization.draft.json'
    with pytest.raises(runner.Refusal) as refused:  # the draft as produced is never usable
        runner.load_authorized(out / 'corpus.json', draft)
    assert refused.value.code == 'AUTH_NOT_GRANTED'
    granted = json.loads(draft.read_text())
    granted.update(status='GRANTED', owner_acknowledged=True, authorized_by='test', issued_utc='2026-12-12T00:00:00Z')
    auth_path = lab['tmp'] / 'auth_granted_test.json'
    auth_path.write_text(json.dumps(granted))
    manifest, _auth, roots = runner.load_authorized(out / 'corpus.json', auth_path)
    assert len(manifest['samples']) == json.loads((out / 'selection_report.json').read_text())['totals']['samples']
    for row in manifest['samples']:
        assert sha(runner.read_target(row, roots)) == row['sha256']


# ------------------------------------------------------------------ select_samples
def test_select_samples_rules(tmp_path):
    lines = []
    fams = {'Alpha': 4, 'Beta': 1, 'n/a': 3, 'AnyDesk': 2}
    for fam, n in fams.items():
        for i in range(n):
            lines.append(csv_line(sha(f'{fam}{i}'.encode()), family=fam))
    lines.append(csv_line(sha(b'old'), first_seen='2024-06-01 00:00:00'))
    lines.append(csv_line(sha(b'zip'), ftype='zip'))
    lines.append('"garbage", "row"\n')
    lines.append(csv_line(sha(b'Alpha0'), family='Alpha'))  # identical duplicate
    lines.append(csv_line(sha(b'conf'), family='Gamma'))
    lines.append(csv_line(sha(b'Beta0'), family='Beta', ftype='dll'))  # same sha, different file type -> conflict
    second = write_csv(tmp_path / 'b.csv', [csv_line(sha(b'conf'), family='Delta')])
    first = write_csv(tmp_path / 'a.csv', lines)
    out = tmp_path / 'plan'
    assert ss.main(['--bazaar-csv', str(first), str(second), '--out-dir', str(out), '--per-family', '2',
                    '--max-total', '5']) == 0
    rep = json.loads((out / 'plan_report.json').read_text())
    # conf: 2 eligible rows (Gamma, Delta); Beta0: 2 eligible rows (exe, dll) -> 4 METADATA_CONFLICT rows
    assert rep['excluded'] == {'BAD_ROW': 1, 'DUAL_USE': 2, 'DUPLICATE_ROW': 1, 'METADATA_CONFLICT': 4,
                               'TOO_OLD': 1, 'WRONG_TYPE': 1}
    assert rep['metadata_conflict_sha256_count'] == 2
    assert rep['rows_read'] == len(lines) + 1
    assert rep['rows_read'] == sum(rep['excluded'].values()) + rep['eligible_unique_sha256']
    assert rep['bazaar_csv_inputs'][0]['sha256'] == sha(first.read_bytes())
    assert rep['selection_plan_sha256'] == sha((out / 'selection_plan.csv').read_bytes())
    plan = list(csv.DictReader(io.StringIO((out / 'selection_plan.csv').read_text())))
    assert len(plan) == 4  # Alpha 2 + UNATTRIBUTED 2 (Beta and conf dropped by conflict)
    order = sorted(['Alpha', 'UNATTRIBUTED'], key=lambda f: hashlib.sha256(f.encode()).hexdigest())
    assert [r['family'] for r in plan[:2]] == order  # round 1 = one per family in hashed order
    alpha = sorted(sha(f'Alpha{i}'.encode()) for i in range(4))
    assert [r['sha256'] for r in plan if r['family'] == 'Alpha'] == alpha[:2]  # per-family, ascending sha
    assert (out / 'to_download.txt').read_text().split() == [r['sha256'] for r in plan]
    assert all(r['family'].lower() != 'anydesk' for r in plan)
    assert rep['first_seen_by_month_selected'] == {'2025-03': 4}


def test_select_samples_conflict_with_ineligible_row(tmp_path):
    lines = [csv_line(sha(b'k'), family='Kfam'), csv_line(sha(b'k'), family='Kfam', ftype='zip')]
    path = write_csv(tmp_path / 'a.csv', lines)
    out = tmp_path / 'p'
    assert ss.main(['--bazaar-csv', str(path), '--out-dir', str(out)]) == 0
    rep = json.loads((out / 'plan_report.json').read_text())
    assert rep['excluded'] == {'METADATA_CONFLICT': 1, 'WRONG_TYPE': 1} and rep['selected_total'] == 0
    assert rep['rows_read'] == sum(rep['excluded'].values()) + rep['eligible_unique_sha256']


def test_select_samples_max_total_round_robin(tmp_path):
    lines = [csv_line(sha(f'{f}{i}'.encode()), family=f) for f in ('A', 'B', 'C') for i in range(5)]
    path = write_csv(tmp_path / 'a.csv', lines)
    out = tmp_path / 'p'
    assert ss.main(['--bazaar-csv', str(path), '--out-dir', str(out), '--per-family', '3', '--max-total', '7']) == 0
    plan = list(csv.DictReader(io.StringIO((out / 'selection_plan.csv').read_text())))
    counts = {f: sum(r['family'] == f for r in plan) for f in 'ABC'}
    assert len(plan) == 7 and sorted(counts.values()) == [2, 2, 3]


def test_shared_rules_identical_between_scripts():
    assert bc.DUAL_USE_FAMILIES == ss.DUAL_USE_FAMILIES == tuple(an.DUAL_USE_FAMILIES)
    assert bc.DEFAULT_COLUMNS == ss.DEFAULT_COLUMNS
    assert bc.PROTOCOL_ID == ss.PROTOCOL_ID == an.PROTOCOL_ID
    src_b = (ROOT / 'build_corpus.py').read_text(encoding='utf-8')
    src_s = (ROOT / 'select_samples.py').read_text(encoding='utf-8')
    for fn in ('normalize_family', 'is_dual_use', '_parse_line', 'iter_bazaar_rows', 'normalize_bazaar_row', 'sha256_file'):
        get = lambda src: next(ast.get_source_segment(src, n) for n in ast.parse(src).body
                               if isinstance(n, ast.FunctionDef) and n.name == fn)
        assert get(src_b) == get(src_s)


def test_analyze_protocol_defaults_match_script_defaults():
    b = bc.parse_args(['--malware-dir', 'x', '--benign-dir', 'y', '--bazaar-csv', 'z', '--out-dir', 'o'])
    s = ss.parse_args(['--bazaar-csv', 'z', '--out-dir', 'o'])
    assert an.PROTOCOL_BUILD_PARAMETERS == dict(min_first_seen=b.min_first_seen, cap=b.cap, max_bytes=b.max_bytes,
                                                dual_use_families=list(bc.DUAL_USE_FAMILIES))
    assert an.PROTOCOL_PLAN_PARAMETERS == dict(min_first_seen=s.min_first_seen, per_family=s.per_family,
                                               max_total=s.max_total, dual_use_families=list(ss.DUAL_USE_FAMILIES),
                                               allowed_file_types=sorted(ss.ALLOWED_TYPES))


# ------------------------------------------------------------------ analyze
KIT = 'd' * 64


def fake_results(rows, models=None):
    full = []
    for r in rows:
        base = dict(sample_id=r['sample_id'], target_sha256=r.get('target_sha256', r['sha256']),
                    status=r.get('status', 'OK'), parser2018='OK', parser2024='OK', score2018=None, score2024=None,
                    duration2018_s=0.01, duration2024_s=0.01, repeatable=True, reference_equal=True,
                    worker_duration_s=1.0, worker_peak_memory_bytes=1000)
        if base['status'] == 'OK':
            base.update(score2018=r['s18'], score2024=r['s24'])
        full.append(base)
    return dict(schema_version='ember-static-safe-results-v1', kit_manifest_sha256=KIT,
                models=models or dict(an.EXPECTED_MODELS),
                threshold2018=an.LOCKED_THRESHOLD_2018, threshold2024=None, verdict2024=None, rows=full,
                counts=dict(planned=len(full), scored=0, rejected=0), label_status='OWNER_PROVIDED_UNVERIFIED',
                static_only=True)


def write_zip(path, obj):
    data = json.dumps(obj).encode()
    manifest = json.dumps(dict(schema_version='ember-data-export-v1', kit_manifest_sha256=KIT,
                               files={'safe_results.json': sha(data), 'results.csv': sha(b'')})).encode()
    with zipfile.ZipFile(path, 'w') as z:
        z.writestr('safe_results.json', data); z.writestr('results.csv', b''); z.writestr('EXPORT_MANIFEST.json', manifest)
    return path


def write_inputs(tmp, rows, plan_shas=None, build_params=None, plan_params=None, results_obj=None,
                 plan_csv=('c' * 64,), build_csv=('c' * 64,)):
    """Write a consistent set of the 5 host-side files; returns analyze argv (without --out-dir)."""
    tmp.mkdir(parents=True, exist_ok=True)
    labels = tmp / 'labels_export.csv'
    buf = io.StringIO(newline='')
    w = csv.DictWriter(buf, fieldnames=an.LABEL_FIELDS, lineterminator='\n')
    w.writeheader()
    for r in rows:
        w.writerow({k: r[k] for k in an.LABEL_FIELDS})
    labels.write_bytes(buf.getvalue().encode('utf-8'))
    if plan_shas is None:
        plan_shas = [r['sha256'] for r in rows if r['label'] == 'MALICIOUS' and r['dual_use'] == 'false']
    plan = tmp / 'selection_plan.csv'
    plan.write_bytes(('sha256,family,first_seen,file_type\n'
                      + ''.join(f'{s},Fam,2025-02-01,exe\n' for s in plan_shas)).encode())
    n_mal = sum(r['label'] == 'MALICIOUS' for r in rows)
    build_rep = dict(protocol=an.PROTOCOL_ID, parameters=dict(build_params or an.PROTOCOL_BUILD_PARAMETERS),
                     bazaar_csv_inputs=[dict(sha256=x) for x in build_csv], accounting_ok=True,
                     totals=dict(MALICIOUS=n_mal, BENIGN=len(rows) - n_mal, samples=len(rows)),
                     corpus_sha256='e' * 64, labels_export_sha256=sha(labels.read_bytes()), excluded={})
    plan_rep = dict(protocol=an.PROTOCOL_ID, parameters=dict(plan_params or an.PROTOCOL_PLAN_PARAMETERS),
                    bazaar_csv_inputs=[dict(sha256=x) for x in plan_csv],
                    selection_plan_sha256=sha(plan.read_bytes()), excluded={})
    (tmp / 'selection_report.json').write_text(json.dumps(build_rep))
    (tmp / 'plan_report.json').write_text(json.dumps(plan_rep))
    write_zip(tmp / 'export.zip', results_obj or fake_results(rows))
    return ['--results', str(tmp / 'export.zip'), '--labels', str(labels), '--plan', str(plan),
            '--selection-report', str(tmp / 'selection_report.json'), '--plan-report', str(tmp / 'plan_report.json')]


def scenario():
    rows = []
    t = an.LOCKED_THRESHOLD_2018

    def add(label, s18, s24, status='OK', group='Fam', dual=False):
        i = len(rows) + 1
        rows.append(dict(sample_id=f'S{i:04d}', sha256=sha(b'%d' % i), label=label, group=group,
                         dual_use='true' if dual else 'false', is_dotnet='false', machine='0x8664',
                         size_bytes=1000, first_seen='2025-02-01' if label == 'MALICIOUS' else '',
                         status=status, s18=s18, s24=s24))
    for _ in range(6):
        add('MALICIOUS', 0.95, 0.99)          # detected by both
    for _ in range(4):
        add('MALICIOUS', 0.10, 0.90)          # missed by 2018
    add('MALICIOUS', None, None, status='TIMEOUT')   # ITT miss
    add('MALICIOUS', 0.99, 0.99, dual=True, group='XMRig')  # dual-use, not primary
    for k in range(9):
        add('BENIGN', 0.01 * k, 0.02 * k, group='Prod')
    add('BENIGN', t + 0.01, 0.05, group='Prod')          # one FP for 2018
    add('BENIGN', None, None, status='PARSE_FAILED', group='Prod')
    return rows


def test_analyze_itt_and_metrics(tmp_path):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows)
    assert an.main(argv + ['--out-dir', str(tmp_path / 'a')]) == 0
    res = json.loads((tmp_path / 'a' / 'results.json').read_text())
    assert res['protocol_deviations'] == []
    m1 = res['metrics']['M1_ember2018_locked']
    assert (m1['tpr_itt']['x'], m1['tpr_itt']['n']) == (6, 11)
    assert (m1['tpr_ok_only']['x'], m1['tpr_ok_only']['n']) == (6, 10)
    assert (m1['fpr_itt']['x'], m1['fpr_itt']['n']) == (1, 11)
    assert (m1['fpr_ok_only']['x'], m1['fpr_ok_only']['n']) == (1, 10)
    lo, hi = m1['tpr_itt']['wilson95']
    assert lo < 6 / 11 < hi
    d = res['metrics']['denominators']
    assert d['primary_malware']['status'] == {'OK': 10, 'TIMEOUT': 1}
    assert d['dual_use_malware']['n'] == 1 and d['benign']['status'] == {'OK': 10, 'PARSE_FAILED': 1}
    m2 = res['metrics']['M2_auc']
    assert m2['n_malware'] == 10 and m2['n_benign'] == 10
    assert m2['ember2024'] == 1.0 and m2['ember2024'] > m2['ember2018']
    m3 = res['metrics']['M3_tpr_at_fixed_fpr']['fpr_le_1pct']
    assert m3['achieved_fpr2018']['x'] == 0 and m3['achieved_fpr2024']['x'] == 0
    assert m3['tpr2024']['x'] == 10
    lo, hi = m3['tpr_diff_ci95']
    assert lo <= m3['tpr_diff_2024_minus_2018'] <= hi
    assert res['inputs']['corpus_sha256'] == 'e' * 64 and res['inputs']['build_csv_sha256'] == ['c' * 64]
    md = (tmp_path / 'a' / 'RESULTS.md').read_text(encoding='utf-8')
    assert 'không phải ngưỡng sản phẩm' in md and 'e' * 64 in md and 'LỆCH PROTOCOL:' not in md
    # deterministic bootstrap
    assert an.main(argv + ['--out-dir', str(tmp_path / 'b')]) == 0
    assert (tmp_path / 'a' / 'results.json').read_bytes() == (tmp_path / 'b' / 'results.json').read_bytes()


def test_analyze_flags_protocol_deviation(tmp_path):
    rows = scenario()
    params = dict(an.PROTOCOL_BUILD_PARAMETERS, cap=50)
    argv = write_inputs(tmp_path / 'in', rows, build_params=params, plan_csv=('f' * 64,))
    assert an.main(argv + ['--out-dir', str(tmp_path / 'o')]) == 0
    res = json.loads((tmp_path / 'o' / 'results.json').read_text())
    assert any('cap=50' in d for d in res['protocol_deviations'])
    assert any('CSV' in d for d in res['protocol_deviations'])
    md = (tmp_path / 'o' / 'RESULTS.md').read_text(encoding='utf-8')
    assert '## ⚠ LỆCH PROTOCOL' in md and '**LỆCH PROTOCOL:** build_corpus: cap=50' in md


def _expect_fail(tmp_path, argv, code, capsys):
    capsys.readouterr()
    assert an.main(argv + ['--out-dir', str(tmp_path / 'o')]) == 2
    assert json.loads(capsys.readouterr().out)['code'] == code
    assert not (tmp_path / 'o').exists()


def test_analyze_sha_mismatch_fails_hard(tmp_path, capsys):
    rows = scenario()
    rows[1]['target_sha256'] = 'f' * 64
    _expect_fail(tmp_path, write_inputs(tmp_path / 'in', rows), 'TARGET_SHA256_MISMATCH', capsys)


def test_analyze_scored_row_without_target_sha_fails(tmp_path, capsys):
    rows = scenario()
    rows[0]['target_sha256'] = None  # export_target_sha256=false -> labels cannot be bound
    _expect_fail(tmp_path, write_inputs(tmp_path / 'in', rows), 'TARGET_SHA256_MISSING', capsys)


def test_analyze_unscored_row_without_target_sha_is_allowed(tmp_path):
    rows = scenario()
    rows[10]['target_sha256'] = None  # TIMEOUT row: no score, nothing to bind
    assert an.main(write_inputs(tmp_path / 'in', rows) + ['--out-dir', str(tmp_path / 'o')]) == 0


def test_analyze_sample_set_mismatch_fails(tmp_path, capsys):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows, results_obj=fake_results(rows[:-1]))
    _expect_fail(tmp_path, argv, 'SAMPLE_ID_SET_MISMATCH', capsys)


def test_analyze_labels_from_other_build_fail(tmp_path, capsys):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows)
    rep_path = tmp_path / 'in' / 'selection_report.json'
    rep = json.loads(rep_path.read_text()); rep['labels_export_sha256'] = '0' * 64
    rep_path.write_text(json.dumps(rep))
    _expect_fail(tmp_path, argv, 'LABELS_NOT_FROM_THIS_BUILD', capsys)


def test_analyze_label_count_mismatch_fails(tmp_path, capsys):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows)
    rep_path = tmp_path / 'in' / 'selection_report.json'
    rep = json.loads(rep_path.read_text()); rep['totals']['samples'] += 1
    rep_path.write_text(json.dumps(rep))
    _expect_fail(tmp_path, argv, 'LABEL_COUNT_MISMATCH', capsys)


def test_analyze_plan_from_other_selection_fails(tmp_path, capsys):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows)
    (tmp_path / 'in' / 'selection_plan.csv').write_text('sha256,family,first_seen,file_type\n')
    _expect_fail(tmp_path, argv, 'PLAN_NOT_FROM_THIS_SELECTION', capsys)


def test_analyze_wrong_models_fail(tmp_path, capsys):
    rows = scenario()
    obj = fake_results(rows, models=dict(ember2018='0' * 64, ember2024='1' * 64))
    _expect_fail(tmp_path, write_inputs(tmp_path / 'in', rows, results_obj=obj), 'RESULTS_MODEL_IDENTITY', capsys)


def test_analyze_rejects_bare_json(tmp_path, capsys):
    rows = scenario()
    argv = write_inputs(tmp_path / 'in', rows)
    bare = tmp_path / 'in' / 'safe_results.json'
    bare.write_text(json.dumps(fake_results(rows)))
    argv[1] = str(bare)
    _expect_fail(tmp_path, argv, 'RESULTS_NOT_EXPORT_ZIP', capsys)


def test_analyze_missing_required_inputs_exit(tmp_path):
    argv = write_inputs(tmp_path / 'in', scenario())
    with pytest.raises(SystemExit):
        an.main(argv[:6] + ['--out-dir', str(tmp_path / 'o')])  # no --selection-report / --plan-report


def test_analyze_unexpected_error_prints_code_only(tmp_path, capsys):
    argv = write_inputs(tmp_path / 'in', scenario())
    argv[3] = str(tmp_path / 'in' / 'no_such_labels.csv')
    capsys.readouterr()
    assert an.main(argv + ['--out-dir', str(tmp_path / 'o')]) == 2
    out = capsys.readouterr()
    assert json.loads(out.out) == {'status': 'FAILED', 'code': 'UNEXPECTED_FileNotFoundError'}
    assert 'Traceback' not in out.err and str(tmp_path) not in out.out


def test_analyze_plan_unavailable_and_off_plan(tmp_path):
    rows = scenario()
    planned = [r['sha256'] for r in rows if r['label'] == 'MALICIOUS' and r['dual_use'] == 'false'][1:] + ['a' * 64]
    argv = write_inputs(tmp_path / 'in', rows, plan_shas=planned)
    assert an.main(argv + ['--out-dir', str(tmp_path / 'o')]) == 0
    res = json.loads((tmp_path / 'o' / 'results.json').read_text())
    p = res['metrics']['plan']
    assert (p['planned'], p['unavailable']) == (len(planned), 1)
    assert p['tpr2018_locked_plan_itt']['x'] == 5 and p['tpr2018_locked_plan_itt']['n'] == len(planned)
    d = res['metrics']['denominators']
    assert d['off_plan_malware']['n'] == 1 and d['dual_use_malware']['n'] == 1
    assert res['inputs']['results']['source'] == 'zip'


def test_fpr_threshold_rule():
    import numpy as np
    b = np.array([0.1, 0.2, 0.3, 0.9])
    t = an.fpr_threshold(b, 1)  # n=4 -> 0 alerts allowed -> just above max
    assert t > 0.9 and np.sum(b >= t) == 0
    b = np.arange(200) / 200
    t = an.fpr_threshold(b, 1)  # 2 alerts allowed
    assert np.sum(b >= t) == 2 and np.sum(b >= np.nextafter(b[-3], -1)) == 3


@pytest.mark.parametrize('module,argv', [
    ('bc', ['--malware-dir', '{t}/nope', '--benign-dir', '{t}/nope2', '--bazaar-csv', '{t}/x.csv', '--out-dir', '{t}/o']),
    ('ss', ['--bazaar-csv', '{t}/x.csv', '--out-dir', '{t}/o', '--min-first-seen', 'not-a-date']),
])
def test_vm_scripts_print_codes_not_paths(tmp_path, capsys, module, argv):
    mod = {'bc': bc, 'ss': ss}[module]
    capsys.readouterr()
    assert mod.main([a.format(t=tmp_path) for a in argv]) == 2
    out = capsys.readouterr().out
    assert json.loads(out)['status'] == 'FAILED' and str(tmp_path) not in out


# ------------------------------------------------------------------ safety
FORBIDDEN_CALLS = {'startfile', 'system', 'popen', 'spawnl', 'spawnv', 'execv', 'execl', 'exec', 'eval'}
FORBIDDEN_MODULES = {'subprocess', 'socket', 'urllib', 'http', 'ftplib', 'requests', 'ctypes', 'multiprocessing'}


@pytest.mark.parametrize('name', ['build_corpus', 'select_samples', 'analyze'])
def test_scripts_do_not_spawn_or_network(name):
    tree = ast.parse((ROOT / f'{name}.py').read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split('.')[0] for a in node.names} & FORBIDDEN_MODULES
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or '').split('.')[0] not in FORBIDDEN_MODULES
        elif isinstance(node, ast.Call):
            f = node.func
            called = f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')
            assert called not in FORBIDDEN_CALLS


@pytest.mark.parametrize('name', ['build_corpus', 'select_samples'])
def test_vm_scripts_stdlib_only(name):
    tree = ast.parse((ROOT / f'{name}.py').read_text(encoding='utf-8'))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split('.')[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split('.')[0])
    assert mods <= set(sys.stdlib_module_names) | {'__future__'}
