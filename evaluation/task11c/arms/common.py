"""Shared, deterministic input layer for every arm of TASK 11C. Reads the Ghidra export only; no model, no answers.

Arms never see dev_view: `load_items` keeps id / program / address and drops every other field.
"""
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

LABELS = ('FILE_READ', 'FILE_WRITE', 'REGISTRY', 'NETWORK', 'PROCESS_CREATE',
          'DATA_DECODE', 'CHECKSUM', 'CONFIG_PARSE', 'PATTERN_MATCH')


def sha256(data):
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode('utf-8')).hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def write_json(path, value):
    """Atomic UTF-8 write: a half written file can never look like a finished run."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix='.tmp')
    with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(value, f, ensure_ascii=False, indent=1)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def load_items(path, keys=('id', 'program', 'address')):
    return [{k: row[k] for k in keys} for row in read_json(path)]


def _shape(code):
    return hashlib.md5(re.sub(r'\s+', '', re.sub(r'\b(?:FUN|DAT|LAB|PTR|joined_r0x|s)_\w+', 'X', code)).encode()).hexdigest()


# Compiler runtime helpers linked into the file (same toolchain for every program). Only names of C functions.
_RUNTIME_SHAPES = {'1ac03ec4': 'memset', '6ea23dcf': 'memcpy', '20f05cb7': '__chkstk'}
_CRT = {'__stdio_common_vfprintf': 'fprintf', '__stdio_common_vfwprintf': 'fwprintf', '__stdio_common_vsprintf': 'sprintf',
        '__stdio_common_vswprintf': 'swprintf', '__stdio_common_vsscanf': 'sscanf', '__stdio_common_vswscanf': 'swscanf',
        '__stdio_common_vfscanf': 'fscanf', '__stdio_common_vfwscanf': 'fwscanf', '__stdio_common_vsnprintf_s': 'sprintf',
        '__stdio_common_vsprintf_s': 'sprintf', '__stdio_common_vfprintf_s': 'fprintf'}


def runtime_name(f):
    """Name of the C function that a small statically linked wrapper is (printf, sprintf, memcpy...), or None.

    These wrappers are the C runtime, not another function of the program, so a call to one counts as a direct call of
    the C function. The decision uses only the wrapper's own imports / shape, never what the caller does.
    """
    if f['pseudocode'] is None:         # Ghidra could not decompile it: its shape is unknown
        return None
    known = _RUNTIME_SHAPES.get(_shape(f['pseudocode'])[:8])
    if known:
        return known
    apis = set(f['apis'])
    common = [a for a in apis if a in _CRT]
    if len(common) == 1 and apis <= {common[0], '__acrt_iob_func'} and f['size'] <= 160 and not f['callees'] \
            and not re.search(r'\b(?:while|for|do|if)\b', f['pseudocode']):
        name = _CRT[common[0]]
        if '__acrt_iob_func' in apis:
            return {'fprintf': 'printf', 'fwprintf': 'wprintf', 'fscanf': 'scanf', 'fwscanf': 'wscanf'}.get(name)
        return name
    return None


class Program:
    """One export file, with a lookup by address and the runtime helpers named."""

    def __init__(self, export_path):
        raw = Path(export_path).read_bytes()
        self.export_sha256 = sha256(raw)
        data = json.loads(raw.decode('utf-8'))
        self.binary_sha256 = data['binary_sha256']
        self.functions = sorted(data['functions'], key=lambda f: int(f['address'], 16))
        self.by_address = {f['address']: f for f in self.functions}
        self.runtime = {f['address']: n for f in self.functions for n in [runtime_name(f)] if n}

    def view(self, address):
        """What an arm may know about one function: its own code, strings, imported calls, linked C functions."""
        f = self.by_address[address]
        names = {a: self.runtime[a] for a in f['callees'] if a in self.runtime}
        code = (f['pseudocode'] or '').strip()
        for a, n in names.items():
            code = re.sub(r'\bFUN_0*%s\b' % a[2:], n, code)
        return {'address': address, 'code': code, 'apis': sorted(set(f['apis']) | set(names.values())),
                'strings': list(f['strings']), 'size': f['size'], 'decompiled': f['decompiled']}


def call_arguments(code, name):
    """Argument lists of every call `name(...)` in the pseudocode."""
    out = []
    for m in re.finditer(r'(?<![\w.])%s\s*\)?\s*\(' % re.escape(name), code):
        depth, start, args, quote, i = 1, m.end(), [], None, m.end()
        while i < len(code) and depth:
            c = code[i]
            if quote:
                if c == '\\':
                    i += 1
                elif c == quote:
                    quote = None
            elif c in '"\'':
                quote = c
            elif c in '([{':
                depth += 1
            elif c in ')]}':
                depth -= 1
                if not depth:
                    args.append(code[start:i])
            elif c == ',' and depth == 1:
                args.append(code[start:i])
                start = i + 1
            i += 1
        out.append([' '.join(a.split()) for a in args])
    return out
