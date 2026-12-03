"""A1: flare-capa (static, vivisect backend) compared at function level through capa_mapping.json.

capa reads the stripped exe as data in its own process and venv; the exe is never executed.
Attribution: function scope -> the matched function; basic block / instruction scope -> the function that contains the
address (capa's own layout first, then the function range of the Ghidra export); file scope -> no function, no label.
"""
import json
import subprocess
import time
from pathlib import Path

from common import LABELS, read_json, sha256, write_json

VERSION = 'a1/1'


def run_capa(python, rules, sigs, exe, out, timeout):
    """One capa run per program. Returns the record with status OK / FAILED; complete JSON is kept."""
    out = Path(out)
    command = [str(python), '-I', '-m', 'capa.main', '-q', '-j', '-b', 'vivisect', '-f', 'pe', '-r', str(rules), '-s', str(sigs), str(exe)]
    started = time.time()
    try:
        p = subprocess.run(command, capture_output=True, timeout=timeout)
        code, stdout, stderr = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, stdout, stderr = 'TIMEOUT', e.stdout or b'', e.stderr or b''
    record = {'exe_sha256': sha256(Path(exe).read_bytes()), 'seconds': round(time.time() - started, 2), 'returncode': code,
              'stderr': stderr.decode('utf-8', 'replace')[-4000:], 'command': command, 'status': 'FAILED', 'capa': None}
    try:
        if code == 0:
            record.update(capa=json.loads(stdout.decode('utf-8')), status='OK')
    except ValueError as e:
        record['stderr'] += '\n%s' % e
    write_json(out, record)
    return record


def function_matches(capa, export_functions):
    """address (int) -> {rule name}, plus the list of functions capa analysed."""
    analysed = {f['address']['value'] for f in capa['meta']['analysis']['feature_counts']['functions']}
    block_owner = {b['address']['value']: f['address']['value'] for f in capa['meta']['analysis']['layout']['functions'] for b in f['matched_basic_blocks']}
    ranges = [(int(f['address'], 16), int(f['address'], 16) + f['size']) for f in export_functions]
    found, dropped = {}, []
    for name, rule in capa['rules'].items():
        scope = rule['meta']['scopes']['static']
        for where, _ in rule['matches']:
            address = where.get('value')
            owner = None
            if scope == 'function':
                owner = address
            elif scope in ('basic block', 'instruction') and address is not None:
                owner = block_owner.get(address)
                if owner is None:
                    owner = next((a for a, b in ranges if a <= address < b), None)
            if owner is None:
                dropped.append([name, scope, address])
            else:
                found.setdefault(owner, set()).add(name)
    return found, analysed, dropped


def classify(items, record, export_functions, mapping):
    """id -> result. A failed capa run, or a function capa did not analyse, is an empty answer with a note."""
    if record['status'] != 'OK':
        return {i['id']: {'labels': [], 'note': 'CAPA_FAILED', 'rules': []} for i in items}
    found, analysed, _ = function_matches(record['capa'], export_functions)
    out = {}
    for i in items:
        address = int(i['address'], 16)
        rules = sorted(found.get(address, ()))
        labels = {l for r in rules for l in mapping['rules'].get(r, {}).get('labels', ())}
        out[i['id']] = {'labels': [l for l in LABELS if l in labels], 'rules': rules,
                        'note': None if address in analysed or rules else 'FUNCTION_NOT_FOUND_BY_CAPA'}
    return out


def load_mapping(path):
    return read_json(path)
