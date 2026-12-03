"""Build the TASK 11C corpus with Zig. Compiles and links only; never executes a built PE.

Each program is compiled once. The same objects are then linked twice with the same linker line:
  <id>.sym.exe  unstripped: COFF symbol table + linker map (evaluator only)
  <id>.exe      stripped: no symbols, no debug directory
The address map comes from the linker map of the first link. It is valid for the stripped file because
`.text`, `.rdata`, `.data`, `.pdata` addresses and the bytes of `.text` are required to be identical.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from pe import PE, sha256

HERE = Path(__file__).resolve().parent
ANSWERS = HERE / 'EVALUATOR_ONLY'
ROOT = Path(os.environ.get('DACN_11C_ROOT', 'D:/dacn_task11c'))
ZIG = Path(os.environ.get('DACN_11C_ZIG', 'C:/dacn-tools/zig_x/zig-windows-x86_64-0.13.0/zig.exe'))
ZIG_VERSION = '0.13.0'
TARGET = ['-target', 'x86_64-windows-gnu']
# -O1: real optimisation (register allocation, loop rewriting, dead-code removal) while clang keeps calls as calls.
# -fno-inline: a compiled body then contains the behaviour of its own source body and nothing else, which is the
# unit the labels describe. Only macros and always_inline functions are merged, and they count as own body.
CFLAGS = ['-O1', '-g0', '-fno-inline', '-ffunction-sections', '-fdata-sections', '-DNDEBUG', '-w',
          '-fno-sanitize=all', '-fno-stack-protector', '-fno-ident']
LDFLAGS = ['-OPT:REF,NOICF', '-timestamp:0']


def env():
    cache = os.environ.get('DACN_11C_CACHE', str(ROOT / 'zig-cache'))   # a fresh directory forces a full recompile
    return dict(os.environ, ZIG_GLOBAL_CACHE_DIR=cache, ZIG_LOCAL_CACHE_DIR=cache, ZIG_VERBOSE_LINK='1')


def run(cmd, cwd):
    p = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env(), capture_output=True, text=True, timeout=900)
    if p.returncode:
        raise RuntimeError('%s\n%s' % (' '.join(map(str, cmd))[:400], p.stderr[-6000:]))
    return p.stderr


def source_root(prog, src):
    """'@name/path' is a file of a pinned open-source checkout; anything else is self-written."""
    if src.startswith('@'):
        return ROOT / 'oss' / src[1:]
    return ANSWERS / 'src' / src


def parse_map(text, base):
    """lld-link /lldmap: one '<rva> <size> <align>' row per input section, then its symbol rows."""
    out, section = [], None
    for line in text.splitlines():
        m = re.match(r'([0-9a-f]{8}) ([0-9a-f]{8})\s+(\d+) (\s*)(.*)$', line)
        if not m:
            continue
        rva, size, indent, name = int(m[1], 16), int(m[2], 16), len(m[4]), m[5]
        if indent == 8:
            section = (rva, size, name)
        elif indent == 16 and section and ':(.text' in section[2]:
            out.append({'rva': rva, 'section_rva': section[0], 'size': section[1],
                        'object': Path(section[2].rsplit(':(', 1)[0].replace('\\', '/')).name, 'symbol': name})
    return out


def build_program(prog, out):
    """prog: an entry of programs.json. Returns the build record."""
    work = out / 'obj' / prog['id']
    work.mkdir(parents=True, exist_ok=True)
    objs = []
    extra = ['-D' + d for d in prog.get('defines', [])] + ['-U' + d for d in prog.get('undefines', [])] + ['-I' + str(source_root(prog, i)) for i in prog.get('includes', [])]
    for n, src in enumerate(prog['sources']):
        path = source_root(prog, src)
        obj = 'u%02d_%s.o' % (n, path.stem)
        run([ZIG, 'cc', *TARGET, *CFLAGS, *extra, '-c', path, '-o', obj], work)
        objs.append(obj)
    libs = ['-l' + l for l in prog.get('libs', [])]
    log = run([ZIG, 'cc', *TARGET, '-s', *objs, *libs, '-o', 'discard.exe'], work)
    line = [l for l in log.splitlines() if l.startswith('lld-link ')][-1].split()[1:]
    drop = ('-OUT:', '-IMPLIB:', '-ERRORLIMIT', '-DEBUG', '-PDB')
    line = [a for a in line if not a.startswith(drop)] + LDFLAGS
    (work / 'discard.exe').unlink()
    exe, sym = out / 'stripped' / (prog['id'] + '.exe'), out / 'unstripped' / (prog['id'] + '.sym.exe')
    exe.parent.mkdir(exist_ok=True), sym.parent.mkdir(exist_ok=True)
    mapfile = sym.with_suffix('.map')
    for name, args in (('strip.rsp', ['-OUT:%s' % exe.as_posix()]),
                       ('sym.rsp', ['-OUT:%s' % sym.as_posix(), '-DEBUG:symtab',
                                    '-lldmap:%s' % mapfile.as_posix()])):
        (work / name).write_text('\n'.join('"%s"' % a.replace('\\', '/') for a in line + args), encoding='utf-8')
        run([ZIG, 'lld-link', '@' + name], work)
    a, b = PE(exe), PE(sym)
    proof = {'text_sha256': hashlib.sha256(a.section('.text')[1]).hexdigest(),
             'text_identical': a.section('.text') == b.section('.text'),
             'image_base_identical': a.image_base == b.image_base,
             'pdata_identical': a.section('.pdata')[1] == b.section('.pdata')[1],
             'stripped_has_symbols': bool(a.symtab or a.nsyms),
             'stripped_has_debug_dir': bool(a.dirs[6][1])}
    if not (proof['text_identical'] and proof['image_base_identical'] and proof['pdata_identical']) \
            or proof['stripped_has_symbols'] or proof['stripped_has_debug_dir']:
        raise RuntimeError('address map does not transfer to the stripped file: %s %s' % (prog['id'], proof))
    return {'id': prog['id'], 'binary_sha256': sha256(exe), 'size_bytes': exe.stat().st_size,
            'unstripped_sha256': sha256(sym), 'image_base': a.image_base, 'address_proof': proof,
            'sources': {s: sha256(source_root(prog, s)) for s in prog['sources']},
            'symbols': parse_map(mapfile.read_text(encoding='utf-8', errors='replace'), a.image_base)}


def check_oss(programs):
    for name, pin in programs['oss'].items():
        head = subprocess.run(['git', '-C', str(ROOT / 'oss' / name), 'rev-parse', 'HEAD'],
                              capture_output=True, text=True, check=True).stdout.strip()
        dirty = subprocess.run(['git', '-C', str(ROOT / 'oss' / name), 'status', '--porcelain'],
                               capture_output=True, text=True, check=True).stdout.strip()
        if head != pin['commit'] or dirty:
            raise RuntimeError('open-source checkout not at its pinned commit: %s' % name)


def build_all(out, only=None, jobs=8):
    programs = json.loads((ANSWERS / 'programs.json').read_text(encoding='utf-8'))
    version = subprocess.check_output([str(ZIG), 'version'], text=True, env=env()).strip()
    if version != ZIG_VERSION:
        raise SystemExit('Zig %s required, found %s' % (ZIG_VERSION, version))
    check_oss(programs)
    out.mkdir(parents=True, exist_ok=True)
    todo = [p for p in programs['programs'] if not only or p['id'] in only]
    with ThreadPoolExecutor(jobs) as pool:
        futures = [(p['id'], pool.submit(build_program, p, out)) for p in todo]
    records, bad = [], []
    for pid, f in futures:
        try:
            records.append(f.result())
        except Exception as e:  # report every broken program in one go
            bad.append('%s: %s' % (pid, e))
    if bad:
        raise SystemExit('\n\n'.join(bad))
    for r in records:
        (out / 'unstripped' / (r['id'] + '.symbols.json')).write_text(json.dumps(r, indent=1), encoding='utf-8')
    return {'compiler': {'name': 'zig cc', 'version': version, 'sha256': sha256(ZIG)}, 'target': TARGET[1],
            'cflags': CFLAGS, 'ldflags': LDFLAGS, 'programs': records}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', type=Path, default=ROOT / 'build')
    ap.add_argument('--only', nargs='*')
    args = ap.parse_args()
    for rec in build_all(args.out, args.only)['programs']:
        print(rec['id'], rec['binary_sha256'][:16], rec['size_bytes'], len(rec['symbols']))
