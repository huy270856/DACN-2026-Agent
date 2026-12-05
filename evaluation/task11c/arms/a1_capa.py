"""A1: flare-capa (static, vivisect backend) compared at function level through capa_mapping.json.

capa reads the stripped exe as data in its own process and venv; the exe is never executed.
Attribution: function scope -> the matched function; basic block / instruction scope -> the function that contains the
address (capa's own layout first, then the function range of the Ghidra export); file scope -> no function, no label.
"""
import json
import subprocess
import time
from pathlib import Path

from common import LABELS, read_json, sha256

VERSION = 'a1/1'


class CapaFailure(Exception):
    """capa crashed, timed out or gave no JSON. `reason` is CAPA_TIMEOUT or CAPA_FAILED."""

    def __init__(self, reason, text):
        super().__init__(text)
        self.reason = reason


def run_capa(python, rules, sigs, exe, timeout):
    """One capa run on one program. Returns the complete record, or raises CapaFailure; the runner decides about restarts."""
    command = [str(python), '-I', '-m', 'capa.main', '-q', '-j', '-b', 'vivisect', '-f', 'pe', '-r', str(rules), '-s', str(sigs), str(exe)]
    started = time.time()
    try:
        p = subprocess.run(command, capture_output=True, timeout=timeout)
        code, stdout, stderr = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        code, stdout, stderr = 'TIMEOUT', e.stdout or b'', e.stderr or b''
    record = {'exe_sha256': sha256(Path(exe).read_bytes()), 'seconds': round(time.time() - started, 2), 'returncode': code,
              'stderr': stderr.decode('utf-8', 'replace')[-4000:], 'command': command, 'status': 'OK', 'capa': None}
    text = 'return code %s after %s s: %s' % (code, record['seconds'], record['stderr'][-1500:])
    if code != 0:
        raise CapaFailure('CAPA_TIMEOUT' if code == 'TIMEOUT' else 'CAPA_FAILED', text)
    try:
        record['capa'] = json.loads(stdout.decode('utf-8'))
    except ValueError as e:
        raise CapaFailure('CAPA_FAILED', '%s; %s' % (e, text)) from e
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
    """id -> result of a program that capa analysed. A function that capa did not find is an empty answer with a note."""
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
