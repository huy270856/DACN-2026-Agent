"""Join labels, linker maps and the Ghidra export; check every corpus function; write the manifests.

Answer data goes to EVALUATOR_ONLY/. Files next to this script hold neutral ids only.
"""
import argparse
import collections
import hashlib
import json
import re
import shutil
from pathlib import Path

import csource
from build import ANSWERS, HERE, ROOT, source_root
from pe import PE, sha256

CODES = {'FR': 'FILE_READ', 'FW': 'FILE_WRITE', 'RG': 'REGISTRY', 'NW': 'NETWORK', 'PC': 'PROCESS_CREATE',
         'DD': 'DATA_DECODE', 'CS': 'CHECKSUM', 'CP': 'CONFIG_PARSE', 'PM': 'PATTERN_MATCH'}
LABELS = list(CODES.values())
API_LABELS = LABELS[:5]

# Import names that establish an API label. Used in both directions: a labelled function must call one of them,
# and a function without the label must not.
API_FAMILY = {
    'FILE_READ': r'(ReadFile(Ex)?|MapViewOfFile(Ex)?|_read|fread|fgetw?s|fgetw?c|getc|getwc)$',
    'FILE_WRITE': r'(WriteFile(Ex)?|_write|fwrite|fputw?s|fputw?c|putc|_putw)$',
    'REGISTRY': r'Reg(?!CloseKey)(Create|Open|Query|Set|Get|Enum|Delete|Save|Load|Copy)\w+$',
    'NETWORK': r'(socket|connect|bind|listen|accept|send(to)?|recv(from)?|getaddrinfo|GetAddrInfo(Ex)?W|gethostbyname|'
               r'WSA(Socket[AW]|Connect|Send(To)?|Recv(From)?|Accept)|WinHttp(Connect|OpenRequest|SendRequest|ReceiveResponse|ReadData|'
               r'WriteData|QueryDataAvailable)|Internet(Connect|OpenUrl|ReadFile|WriteFile)\w*|Http(OpenRequest|SendRequest)\w*)$',
    'PROCESS_CREATE': r'(CreateProcess(AsUser|WithLogon|WithToken)?[AW]|ShellExecute(Ex)?[AW]|WinExec|_w?spawn\w+|_w?exec\w+|_?w?system|_w?popen)$',
}
# Ordinal-only imports never occur in this corpus (checked by audit).

# Imports that would give a non-API label away without reading any code.
REVEALING = {
    'DATA_DECODE': r'(Crypt(StringToBinary|Decrypt|UnprotectData)\w*|BCryptDecrypt|RtlDecompressBuffer|MultiByteToWideChar|mbstowcs|mbtowc)',
    'CHECKSUM': r'(Crypt(Hash|GetHash)\w*|BCrypt(Hash|FinishHash)\w*|RtlComputeCrc32|CheckSumMappedFile|MapFileAndCheckSum\w*)$',
    'CONFIG_PARSE': r'(_?str(tol|toul|toll|toull|tod|tof|toi64|toui64|tok|tok_s)|ato[ifl]|atoll|_atoi64|w?s?scanf\w*|__stdio_common_v\w*scanf|'
                    r'GetPrivateProfile\w+|inet_addr|inet_pton|InetPton\w*|_?wcsto\w+|_wtoi)$',
    'PATTERN_MATCH': r'(strstr|wcsstr|strpbrk|bsearch|lfind|_?w?fnmatch|PathMatchSpec\w*|StrStr\w*|Str(Cmp)\w*|_?stricmp|_?strnicmp|strcmp|strncmp|'
                     r'memcmp|memmem|lstrcmpi?[AW]|_?wcsicmp|wcsn?cmp|CompareString\w*)$',
}
LABEL_WORDS = {
    'FILE_READ': r'read|load', 'FILE_WRITE': r'writ|sav(e|ing)', 'REGISTRY': r'regist|regkey|reg(open|query)',
    'NETWORK': r'socket|network|connect|send|receiv|recv', 'PROCESS_CREATE': r'process|spawn|launch|execut',
    'DATA_DECODE': r'decod|decrypt|decompress|inflat|unpack|unescap|base\W?(16|32|64|85)|quoted.printable|punycode|utf-?8|huffman|lzss|cobs',
    'CHECKSUM': r'check\W?sum|crc|digest|hash|adler|fletcher|\bsha\W?\d|\bmd[45]\b|luhn|mod ?97',
    'CONFIG_PARSE': r'pars(e|ing)|config|syntax|malformed|invalid (number|value|option)',
    'PATTERN_MATCH': r'match|pattern|wildcard|regex|\bglob\b|search',
}
MAX_PSEUDO_CHARS = 16000
MAX_STRING_IN_NONAPI = 3       # longest literal a non-API function may reference


def stratum(labels):
    return 'API_EXPOSED' if set(labels) & set(API_LABELS) else 'NOT_API_EXPOSED'


def read_labels(text):
    rows = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        use, program, source, function, codes, why = [c.strip() for c in line.split('|')]
        if use not in ('CORE', 'SPARE', 'DROPPED') or not why:
            raise ValueError('labels.txt:%d' % n)
        function, _, index = function.partition('#')     # 'name#0': first definition of several (conditional compilation)
        rows.append({'use': use, 'program': program, 'source': source, 'function': function, 'definition': int(index or 0),
                     'labels': sorted((CODES[c] for c in codes.split()), key=LABELS.index), 'why': why})
    return rows


def shingles(code, k=6):
    """Normalised token k-grams: identifiers and numbers are abstracted so that renaming does not hide a copy."""
    toks = re.findall(r'[A-Za-z_]\w*|\d\w*|\S', csource.blank(code))
    keep = {'for', 'while', 'if', 'else', 'return', 'switch', 'case', 'do', 'break', 'continue', 'goto', 'unsigned', 'int', 'char'}
    norm = [t if t in keep or not re.match(r'\w', t) else 'i' if re.match(r'[A-Za-z_]', t) else 'n' for t in toks]
    return {tuple(norm[i:i + k]) for i in range(max(1, len(norm) - k + 1))}


def jaccard(a, b):
    return len(a & b) / len(a | b)


def user_symbols(record):
    return [s for s in record['symbols'] if re.match(r'u\d\d_', s['object'])]


def locate(record, row):
    """(status, symbol row). Distinguishes functions that vanished from functions merged with another one."""
    syms = [s for s in user_symbols(record) if s['symbol'] == row['function']]
    stem = Path(row['source']).stem
    if len({s['rva'] for s in syms}) > 1:
        syms = [s for s in syms if s['object'][4:-2] == stem]
    if not syms:
        return 'NOT_IN_BINARY', None            # inlined everywhere or removed as unused
    if len({s['rva'] for s in syms}) > 1:
        return 'AMBIGUOUS_SYMBOL', None
    others = {s['symbol'] for s in user_symbols(record) if s['rva'] == syms[0]['rva'] and s['size']} - {row['function']}
    if others:
        return 'MERGED_WITH:' + ','.join(sorted(others)), None
    return 'OK', syms[0]


def check_function(row, fn, sym):
    """Problems of one labelled function, from its stripped form as Ghidra sees it."""
    out = []
    if fn is None:
        return ['NO_GHIDRA_FUNCTION_AT_ADDRESS']
    if not fn['decompiled']:
        out.append('DECOMPILE_FAILED')
    if not 0.5 * sym['size'] <= fn['size'] <= sym['size']:
        out.append('BODY_SIZE_%d_OF_%d' % (fn['size'], sym['size']))
    if len(fn['pseudocode'] or '') > MAX_PSEUDO_CHARS:
        out.append('TOO_LONG_%d' % len(fn['pseudocode']))
    for label, pattern in API_FAMILY.items():
        hits = [a for a in fn['apis'] if re.match(pattern, a)]
        if bool(hits) != (label in row['labels']):
            out.append('API_LABEL_MISMATCH_%s_%s' % (label, ','.join(hits) or 'none'))
    if stratum(row['labels']) == 'NOT_API_EXPOSED':
        for label in row['labels']:
            hits = [a for a in fn['apis'] if re.match(REVEALING[label], a)]
            if hits:
                out.append('REVEALING_IMPORT_' + ','.join(hits))
        if any(len(s) > MAX_STRING_IN_NONAPI for s in fn['strings']):
            out.append('STRING_IN_NONAPI_%r' % fn['strings'])
        for label in row['labels']:
            hits = [s for s in fn['strings'] if re.search(LABEL_WORDS[label], s, re.I)]
            if hits:
                out.append('LABEL_WORD_%s_%r' % (label, hits))
    return out


def binary_strings(data, shortest=4):
    ascii_ = re.findall(rb'[\t\n\r\x20-\x7e]{%d,}' % shortest, data)
    wide = re.findall(rb'(?:[\t\n\r\x20-\x7e]\x00){%d,}' % shortest, data)
    return [s.decode('latin1') for s in ascii_] + [s[::2].decode('latin1') for s in wide]


def scan_binary(path, record, export, corpus_names):
    """Leaks that would reveal source identity: function names, source paths, debug and assert text, label words."""
    pe = PE(path)
    known = {name for _, name in pe.imports()} | {dll for dll, _ in pe.imports()}
    text = [s for s in binary_strings(pe.data) if s.strip() not in known]
    words = collections.Counter(w for s in text for w in re.findall(r'[A-Za-z_]\w+', s))
    names = {s['symbol'] for s in user_symbols(record) if s['size'] and not s['symbol'].startswith('.')}
    used = {s: [f['address'] for f in export['functions'] if s in f['strings']] for f in export['functions'] for s in f['strings']}
    return {
        'corpus_function_names': sorted(n for n in corpus_names if n in words),
        'other_function_names': sorted(n for n in names - set(corpus_names) if n in words and n not in known),
        'source_paths': sorted({s for s in text if re.search(r'\.(c|h|inl|cpp|pdb|obj|o)\b|(dacn|zig-cache|Users)[\\/]', s)}),
        'debug_text': sorted({s for s in text if re.search(r'assert|__FILE__|RSDS|\.debug', s, re.I)}),
        'label_words': {s: used[s] for s in sorted(used) if any(re.search(p, s, re.I) for p in LABEL_WORDS.values())},
        'ordinal_imports': [n for _, n in pe.imports() if n.startswith('#')],
    }


def load(build, export):
    programs = json.loads((ANSWERS / 'programs.json').read_text(encoding='utf-8'))
    rec = {p['id']: json.loads((build / 'unstripped' / (p['id'] + '.symbols.json')).read_text(encoding='utf-8')) for p in programs['programs']}
    exp = {p['id']: json.loads((export / (p['id'] + '.json')).read_text(encoding='utf-8')) for p in programs['programs']}
    for pid in rec:
        if exp[pid]['binary_sha256'] != rec[pid]['binary_sha256']:
            raise SystemExit('export is not from this build: ' + pid)
    return programs, rec, exp


def audit(build=ROOT / 'build', export=ROOT / 'export'):
    programs, rec, exp = load(build, export)
    prog = {p['id']: p for p in programs['programs']}
    rows = read_labels((ANSWERS / 'labels.txt').read_text(encoding='utf-8'))
    texts = {}
    for r in rows:
        src = source_root(prog[r['program']], r['source'])
        texts.setdefault(src, src.read_text(encoding='utf-8', errors='replace'))
        hits = csource.find_all(texts[src], r['function'])
        status, sym = locate(rec[r['program']], r)
        r.update(split=prog[r['program']]['split'], origin='oss' if r['source'].startswith('@') else 'self',
                 stratum=stratum(r['labels']), definitions=len(hits), status=status, problems=[])
        if not hits:
            r['problems'].append('SOURCE_NOT_FOUND')
            continue
        r['line'], r['line_end'], r['text'] = hits[r['definition']]
        if sym is None:
            r['problems'].append(status)
            continue
        r['address'] = '0x%x' % (rec[r['program']]['image_base'] + sym['rva'])
        fn = next((f for f in exp[r['program']]['functions'] if f['address'] == r['address']), None)
        r['problems'] += check_function(r, fn, sym)
        if fn:
            r.update(size=fn['size'], pseudo_chars=len(fn['pseudocode'] or ''), apis=fn['apis'], strings=fn['strings'])
    leaks = {p: scan_binary(build / 'stripped' / (p + '.exe'), rec[p], exp[p], [r['function'] for r in rows if r['program'] == p]) for p in prog}
    sh = [shingles(r.get('text', '')) for r in rows]
    similar = [[round(jaccard(sh[i], sh[j]), 3), rows[i]['program'] + ':' + rows[i]['function'], rows[j]['program'] + ':' + rows[j]['function'],
                rows[i]['split'] != rows[j]['split']] for i in range(len(rows)) for j in range(i)]
    return programs, rec, exp, rows, leaks, sorted(similar, reverse=True)



def read_questions(text):
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith('#'):
            continue
        program, question, targets, edges, why = [c.strip() for c in line.split('|')]
        out.append({'program': program, 'question': question, 'targets': targets.split(),
                    'edges': [e.split('>') for e in edges.split()], 'why': why})
    return out


def check_question(q, record, export):
    """Targets exist in the stripped binary, the stated call edges exist there, and the wording names nothing of the program."""
    out = []
    base = record['image_base']
    addr = collections.defaultdict(set)
    for s in user_symbols(record):
        addr[s['symbol']].add('0x%x' % (base + s['rva']))
    by = {f['address']: f for f in export['functions']}

    def one(name):
        hits = [a for a in addr.get(name, ()) if a in by]
        if len(hits) != 1:
            out.append('TARGET_NOT_UNIQUE_%s_%d' % (name, len(hits)))
            return None
        return hits[0]

    for t in q['targets']:                                  # the compiler may keep a second, specialised copy of a function
        out += ['TARGET_HAS_CLONE_' + n for n in sorted(addr) if n.startswith(t + '.')]
    q['target_addresses'] = [one(t) for t in q['targets']]
    if len(set(q['targets'])) < 2:
        out.append('FEWER_THAN_TWO_TARGETS')
    touched = set()
    for a, b in q['edges']:
        x, y = one(a), one(b)
        touched |= {a, b}
        if x and y and y not in by[x]['callees']:
            out.append('NO_CALL_EDGE_%s>%s' % (a, b))
    if set(q['targets']) - touched:
        out.append('TARGET_WITHOUT_EDGE')
    words = set(re.findall(r'\w+', q['question']))
    names = {s['symbol'] for s in user_symbols(record)}
    out += ['NAME_IN_QUESTION_' + w for w in sorted(words & names) if '_' in w or w in q['targets']]
    out += ['TARGET_NAME_IN_STRING_' + t for t in q['targets'] if any(re.search(r'%s' % re.escape(t), s) for f in export['functions'] for s in f['strings'])]
    if re.search(r'0x[0-9a-f]+|FUN_|\b[0-9a-f]{6,}\b', q['question'], re.I):
        out.append('ADDRESS_IN_QUESTION')
    literals = {s.strip().lower() for f in export['functions'] for s in f['strings'] if len(s.strip()) >= 6}
    out += ['STRING_IN_QUESTION_%r' % s for s in sorted(literals) if s in q['question'].lower() and len(s) >= 6]
    return out



def cross_split_copies(programs, rec, exp, limit=0.5, shortest=12):
    """Pairs (DEV function, TEST function) of program code, all of it, whose normalised pseudocode is alike."""
    sides = {'DEV': [], 'TEST': []}
    for p in programs['programs']:
        own = {'0x%x' % (rec[p['id']]['image_base'] + s['rva']): s['symbol'] for s in user_symbols(rec[p['id']])}
        for f in exp[p['id']]['functions']:
            if f['address'] in own and f['decompiled']:
                g = shingles(f['pseudocode'])
                if len(g) >= 8 * shortest:
                    sides[p['split']].append((p['id'] + ':' + own[f['address']], g))
    return sorted(((round(jaccard(a, b), 3), x, y) for x, a in sides['DEV'] for y, b in sides['TEST']
                   if min(len(a), len(b)) >= limit * max(len(a), len(b)) and jaccard(a, b) >= limit), reverse=True)


def freeze_errors(programs, rows, questions, copies):
    """Everything that must hold before the corpus may be frozen."""
    out = ['%s:%s %s' % (r['program'], r['function'], p) for r in rows if r['use'] != 'DROPPED' for p in r['problems']]
    out += ['%s %s %s' % (q['program'], q['targets'], p) for q in questions for p in q['problems']]
    split = {p['id']: p['split'] for p in programs['programs']}
    core = [r for r in rows if r['use'] == 'CORE']
    for s, per_stratum, nq in (('DEV', 10, 8), ('TEST', 60, 48)):
        got = collections.Counter(r['stratum'] for r in core if r['split'] == s)
        if got != {'API_EXPOSED': per_stratum, 'NOT_API_EXPOSED': per_stratum}:
            out.append('COUNT_%s_%s' % (s, dict(got)))
        if sum(split[q['program']] == s for q in questions) != nq:
            out.append('QUESTION_COUNT_' + s)
    if len({r['program'] for r in core if r['split'] == 'TEST'}) < 12:
        out.append('FEWER_THAN_12_TEST_PROGRAMS')
    files = {s: {f for p in programs['programs'] if p['split'] == s for f in p['sources']} for s in ('DEV', 'TEST')}
    trees = {s: {f.split('/')[0] for f in files[s] if f.startswith('@')} for s in files}
    out += ['SHARED_SOURCE_' + f for f in (files['DEV'] & files['TEST']) | (trees['DEV'] & trees['TEST'])]
    out += ['CROSS_SPLIT_COPY_%s' % (c,) for c in copies]
    keys = [(r['program'], r['address']) for r in rows if 'address' in r]
    out += ['DUPLICATE_%s' % (k,) for k, n in collections.Counter(keys).items() if n > 1]
    return out


def opaque(prefix, keys):
    """Neutral ids in an order that carries no information about the key."""
    order = sorted(keys, key=lambda k: hashlib.sha256(('11c|%s|%s' % (prefix, k)).encode()).hexdigest())
    return {k: '%s%03d' % (prefix, n) for n, k in enumerate(order, 1)}


def visible_labels():
    text = (ANSWERS / 'LABELING.md').read_text(encoding='utf-8').replace('\r\n', '\n')
    return '# Labels\n\nA label states what the function\'s **own body** does. A function can have several labels.\n\n' + \
        text.split('<!-- LABELS BEGIN -->\n')[1].split('<!-- LABELS END -->')[0]


def source_copy_name(opaque_program, source):
    return opaque_program + '_' + Path(source).name


def split_dirs(programs, pid, rows):
    """ROOT/dev and ROOT/test: exports and stripped binaries under neutral ids; DEV also gets its labelled source files."""
    for s in ('dev', 'test'):
        shutil.rmtree(ROOT / s, ignore_errors=True)
        for d in ('export', 'stripped'):
            (ROOT / s / d).mkdir(parents=True)
    (ROOT / 'dev' / 'src').mkdir()
    prog = {p['id']: p for p in programs['programs']}
    for p in prog:
        d = ROOT / prog[p]['split'].lower()
        shutil.copyfile(ROOT / 'export' / (p + '.json'), d / 'export' / (pid[p] + '.json'))
        shutil.copyfile(ROOT / 'build' / 'stripped' / (p + '.exe'), d / 'stripped' / (pid[p] + '.exe'))
    for r in rows:
        if r['split'] == 'DEV' and r['use'] != 'DROPPED':
            shutil.copyfile(source_root(prog[r['program']], r['source']), ROOT / 'dev' / 'src' / source_copy_name(pid[r['program']], r['source']))


def write_manifests(programs, rec, exp, rows, questions, leaks, similar, copies, build_info):
    def dump(path, data):
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(data, indent=1, ensure_ascii=False) + '\n', encoding='utf-8', newline='\n')
    prog = {p['id']: p for p in programs['programs']}
    pid = opaque('p', prog)
    fid = opaque('f', [r['program'] + ':' + r['function'] for r in rows if r['use'] != 'DROPPED'])
    qid = opaque('q', [q['program'] + ':' + q['question'] for q in questions])
    funcs, answers = [], []
    for r in rows:
        if r['use'] == 'DROPPED':
            continue
        base = {'id': fid[r['program'] + ':' + r['function']], 'split': r['split'], 'program': pid[r['program']], 'address': r['address']}
        if r['use'] == 'CORE':
            funcs.append(base)
        src = r['source']
        oss = programs['oss'][src[1:].split('/')[0]] if src.startswith('@') else None
        answers.append(dict(base, use=r['use'], labels=r['labels'], stratum=r['stratum'], origin=r['origin'], program_name=r['program'],
                            function=r['function'], source=src, lines=[r['line'], r['line_end']], justification=r['why'],
                            licence=oss['license'] if oss else 'self-written for this project',
                            source_url='%s@%s' % (oss['url'], oss['commit']) if oss else None,
                            size_bytes=r['size'], pseudocode_chars=r['pseudo_chars'], imported_calls=r['apis'], strings=r['strings']))
    qs = [{'id': qid[q['program'] + ':' + q['question']], 'split': prog[q['program']]['split'], 'program': pid[q['program']],
           'question': q['question']} for q in questions]
    qa = [dict(x, program_name=q['program'], origin=prog[q['program']]['origin'], targets=q['target_addresses'],
               target_names=q['targets'], call_edges=q['edges'], justification=q['why']) for x, q in zip(qs, questions)]
    by_id = lambda l: sorted(l, key=lambda x: x['id'])
    split_dirs(programs, pid, rows)
    inputs = [{'id': pid[p], 'split': prog[p]['split'], 'binary_sha256': rec[p]['binary_sha256'],
               'export_sha256': sha256(ROOT / prog[p]['split'].lower() / 'export' / (pid[p] + '.json'))} for p in prog]
    dump(HERE / 'inputs' / 'programs.json', by_id(inputs))
    dump(HERE / 'inputs' / 'functions.json', by_id(funcs))
    dump(HERE / 'inputs' / 'questions.json', by_id(qs))
    dump(ANSWERS / 'functions.json', by_id(answers))
    dump(ANSWERS / 'questions.json', by_id(qa))
    # DEV answers for whoever writes the arms: nothing about TEST, no path into EVALUATOR_ONLY
    dev = lambda rows: [dict(r) for r in by_id(rows) if r['split'] == 'DEV']
    dev_functions = dev(answers)
    for a in dev_functions:
        a['source_copy'] = (ROOT / 'dev' / 'src' / source_copy_name(a['program'], a['source'])).as_posix()
    dump(HERE / 'dev_view' / 'functions.json', dev_functions)
    dump(HERE / 'dev_view' / 'questions.json', dev(qa))
    (HERE / 'inputs' / 'LABELS.md').write_text(visible_labels(), encoding='utf-8', newline='\n')
    info = {k: v for k, v in build_info.items() if k != 'programs'}
    info['programs'] = []
    for p in prog:
        own = {'0x%x' % (rec[p]['image_base'] + s['rva']) for s in user_symbols(rec[p])}
        n_own = sum(f['address'] in own for f in exp[p]['functions'])
        info['programs'].append({**{k: v for k, v in rec[p].items() if k != 'symbols'}, 'opaque_id': pid[p], 'split': prog[p]['split'],
                                 'origin': prog[p]['origin'], 'ghidra_functions': len(exp[p]['functions']), 'program_functions': n_own,
                                 'runtime_functions': len(exp[p]['functions']) - n_own,
                                 'labelled_functions': sum(r['program'] == p and r['use'] != 'DROPPED' for r in rows)})
    info['dropped'] = [{'program': r['program'], 'function': r['function'], 'reason': r['problems']} for r in rows if r['use'] == 'DROPPED']
    dump(ANSWERS / 'build_manifest.json', info)
    dump(ANSWERS / 'audit.json', {'binary_scan': leaks, 'most_similar_labelled_sources': [s for s in similar if s[0] >= 0.2],
                                  'cross_split_copies': copies})
    table = ['| id | use | program | source:line | function | labels | why |', '|---|---|---|---|---|---|---|']
    table += ['| %s | %s %s | %s | `%s:%d-%d` | `%s` | %s | %s |' % (a['id'], a['split'], a['use'], a['program_name'], a['source'], *a['lines'],
              a['function'], ' + '.join(a['labels']), a['justification']) for a in
              sorted(answers, key=lambda a: (a['split'], a['program_name'], a['source'], a['lines']))]
    qt = ['| id | split | program | question | targets | why |', '|---|---|---|---|---|---|']
    qt += ['| %s | %s | %s | %s | %s | %s |' % (q['id'], q['split'], q['program_name'], q['question'],
           ', '.join('`%s`' % t for t in q['target_names']), q['justification']) for q in sorted(qa, key=lambda q: (q['split'], q['program_name']))]
    doc = ANSWERS / 'LABELING.md'
    head = doc.read_text(encoding='utf-8').split('<!-- GENERATED -->')[0]
    doc.write_text(head + '<!-- GENERATED -->\n## Functions (generated by `corpus.py write`)\n\n' + '\n'.join(table)
                   + '\n\n## Questions (generated)\n\n' + '\n'.join(qt) + '\n', encoding='utf-8', newline='\n')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('command', choices=['audit', 'write'])
    args = ap.parse_args()
    programs, rec, exp, rows, leaks, similar = audit()
    questions = read_questions((ANSWERS / 'questions.txt').read_text(encoding='utf-8'))
    for q in questions:
        q['problems'] = check_question(q, rec[q['program']], exp[q['program']])
    copies = cross_split_copies(programs, rec, exp)
    errors = freeze_errors(programs, rows, questions, copies)
    for r in rows:
        if r['use'] == 'DROPPED':
            print('DROPPED', r['program'], r['function'], r['problems'])
    for split in ('DEV', 'TEST'):
        for use in ('CORE', 'SPARE'):
            sel = [r for r in rows if r['split'] == split and r['use'] == use]
            print(split, use, dict(collections.Counter((r['stratum'], r['origin']) for r in sel)),
                  dict(collections.Counter(l for r in sel for l in r['labels'])))
            if use == 'CORE':
                print('   per program', dict(collections.Counter(r['program'] for r in sel)))
    print('\n'.join(errors) or 'no freeze errors')
    if args.command == 'write':
        if errors:
            raise SystemExit('not written')
        import build
        info = {'compiler': {'name': 'zig cc', 'version': build.ZIG_VERSION, 'sha256': build.sha256(build.ZIG)},
                'target': build.TARGET[1], 'cflags': build.CFLAGS, 'ldflags': build.LDFLAGS, 'oss': programs['oss']}
        write_manifests(programs, rec, exp, rows, questions, leaks, similar, copies, info)
