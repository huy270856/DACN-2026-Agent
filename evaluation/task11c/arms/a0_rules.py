"""A0: deterministic rules. Input: one function view from common.Program.view (pseudocode, imported calls, strings).

Two layers:
 1. API layer for the five API labels and for API forms of the other four. An API counts only when the body calls it
    (not when its address is merely passed on), and console / socket / pipe cases follow LABELS.md.
 2. Structure layer for DATA_DECODE, CHECKSUM, CONFIG_PARSE, PATTERN_MATCH: a small data-flow reading of the loops
    (what is loaded, folded, stored, returned), constants, character tests. Scores against fixed thresholds.

Callee information: not used. The only exception is common.runtime_name, which names statically linked C runtime
wrappers (printf, sprintf, memcpy); LABELS.md counts directly called C runtime functions as own body.
"""
import re

from common import LABELS, call_arguments

VERSION = 'a0/8'

# ---------------------------------------------------------------- API families (matched on a normalised name)


def _rx(*parts):
    return re.compile(r'^(?:%s)$' % '|'.join(parts), re.I)


API = {
    'FILE_READ': _rx(r'ReadFile(?:Ex|Scatter)?', r'(?:Nt|Zw)ReadFile(?:Scatter)?', r'f?read(?:_s|_nolock)?', r'fread_nolock_s',
                     r'fgetw?[sc](?:_nolock)?', r'getw?c(?:_nolock)?', r'getw', r'fw?scanf(?:_s|_l|_s_l)?', r'_?[lh]read',
                     r'LZRead', r'mmioRead', r'GetPrivateProfile(?:String|Section|SectionNames|Int|Struct)',
                     r'ReadEncryptedFileRaw', r'BackupRead', r'ReadDirectoryChanges(?:Ex)?', r'SHCreateMemStreamFromFile'),
    'FILE_WRITE': _rx(r'WriteFile(?:Ex|Gather)?', r'(?:Nt|Zw)WriteFile(?:Gather)?', r'f?write(?:_nolock)?', r'fputw?[sc](?:_nolock)?',
                      r'putw?c(?:_nolock)?', r'putw', r'v?fw?printf(?:_s|_l|_s_l|_p)?', r'_?[lh]write', r'mmioWrite',
                      r'WritePrivateProfile(?:String|Section|Struct)', r'BackupWrite'),
    'REGISTRY': _rx(r'Reg(?:Open|Create|Enum|Query|Get|Set|Delete|Connect|Load|UnLoad|Save|Restore|Replace|Rename|Copy)\w*',
                    r'(?:Nt|Zw)(?:Open|Create|Enumerate|Query|Set|Delete|Load|Save|Rename)\w*Key\w*',
                    r'(?:Nt|Zw)(?:Enumerate|Query|Set|Delete)\w*ValueKey', r'Rtl(?:Query|Write|Delete)Registry\w*',
                    r'SHReg(?:Open|Create|Enum|Query|Get|Set|Delete|Write)\w*', r'SH(?:Get|Set|Delete|Enum|Query)(?:Value|Key|Empty\w*)\w*',
                    r'SHCopyKey'),
    'NETWORK': _rx(r'socket', r'WSASocket', r'(?:WSA)?connect(?:Ex|ByName|ByList)?', r'bind', r'listen', r'(?:WSA)?accept(?:Ex)?',
                   r'(?:WSA)?send(?:to|msg)?', r'(?:WSA)?recv(?:from|msg|ex)?', r'gethostby(?:name|addr)', r'getaddrinfo(?:Ex)?', r'getnameinfo',
                   r'WSALookupService\w+', r'WSAAsyncGetHostBy\w+', r'DnsQuery\w*', r'TransmitFile', r'TransmitPackets',
                   r'InternetOpenUrl', r'InternetConnect', r'InternetReadFile(?:Ex)?', r'InternetWriteFile', r'InternetQueryDataAvailable',
                   r'HttpOpenRequest', r'HttpSendRequest(?:Ex)?', r'HttpEndRequest', r'Ftp(?:Get|Put|Open|Command|Find|Delete|Create|Rename|Remove|Set)\w*',
                   r'WinHttp(?:Connect|OpenRequest|SendRequest|ReceiveResponse|ReadData(?:Ex)?|WriteData|QueryDataAvailable|WebSocket(?:Send|Receive|CompleteUpgrade))',
                   r'URLDownloadTo(?:Cache)?File', r'URLOpen(?:Blocking|Pull)?Stream', r'Icmp6?SendEcho2?(?:Ex)?', r'HttpReceiveHttpRequest',
                   r'HttpSendHttpResponse', r'HttpReceiveRequestEntityBody', r'curl_easy_perform'),
    'PROCESS_CREATE': _rx(r'CreateProcess(?:AsUser|WithLogon|WithToken|Internal)?', r'ShellExecute(?:Ex)?', r'WinExec', r'w?system', r'w?popen',
                          r'w?(?:spawn|exec)[lv]p?e?', r'(?:Nt|Zw)CreateUserProcess', r'(?:Nt|Zw)CreateProcess(?:Ex)?', r'RtlCreateUserProcess',
                          r'LoadModule', r'SHCreateProcessAsUser', r'AssocCreateForClasses_never'),
}
# API forms of the structure labels.
DECODE_API = _rx(r'CryptDecrypt(?:Message)?', r'BCryptDecrypt', r'NCryptDecrypt', r'CryptUnprotect(?:Data|Memory)', r'CryptStringToBinary',
                 r'RtlDecompress(?:Buffer(?:Ex)?|Fragment)', r'Decompress', r'LZCopy', r'LZDecode\w*', r'MultiByteToWideChar', r'mb(?:s|r|sr)?towcs?\w*',
                 r'(?:Internet|Url)(?:Canonicalize)?Unescape\w*', r'UrlUnescape(?:InPlace)?', r'uncompress2?', r'inflate', r'SystemFunction0(?:33|05|41)',
                 r'CryptDecode(?:Object|Message)(?:Ex)?')
CHECKSUM_API = _rx(r'RtlComputeCrc32', r'(?:Check|Map)(?:SumMappedFile|FileAndCheckSum)', r'CryptHash(?:Data|Certificate2?|SessionKey)',
                   r'BCryptHash(?:Data)?', r'BCryptFinishHash', r'MD[45]Update', r'A_SHAUpdate', r'HashData', r'crc32', r'adler32',
                   r'CryptCATAdminCalcHashFromFileHandle2?')
PARSE_API = _rx(r'w?ato[ifl]+', r'_?wto[ifl]+(?:64)?', r'atoi64', r'(?:str|wcs)to(?:d|f|l|ul|ll|ull|i64|ui64|imax|umax|ld)(?:_l)?', r's?n?w?scanf(?:_s|_l)?',
                r'v?sw?scanf(?:_s)?', r'StrToInt(?:64)?(?:Ex)?', r'(?:str|wcs)tok(?:_s|_r)?', r'CommandLineToArgv', r'InternetCrackUrl', r'WinHttpCrackUrl',
                r'VarDateFromStr', r'inet_addr_never', r'GetPrivateProfileInt', r'(?:str|wcs)sep', r'getopt(?:_long)?', r'CLSIDFromString')
MATCH_API = _rx(r'(?:str|wcs)(?:str|istr)', r'StrR?StrN?I?W?', r'StrCSpn\w*', r'StrPBrk', r'PathMatchSpec(?:Ex)?', r'bsearch(?:_s)?', r'(?:str|wcs)pbrk',
                r'(?:str|wcs)c?spn', r'memmem', r'FindNLSString(?:Ex|Ordinal)?', r'FindStringOrdinal', r'PathIsWild\w*', r'FindResource_never')
EQUAL_API = _rx(r'(?:str|wcs|mbs)(?:n|i|ni|nc?i|case)?cmp(?:_l)?', r'(?:str|wcs)(?:nc?ase|i|ni)cmp', r'_?mem(?:i)?cmp', r'lstrcmpi?', r'StrCmp\w*', r'CompareString(?:Ex|Ordinal)?')


def normalise(api):
    """ReadFileExW -> ReadFileEx, _wfopen_s stays close to its C name; leading underscores and A/W endings go."""
    name = api.split('::')[-1].split('!')[-1].lstrip('_')
    if name.startswith('imp_'):
        name = name[4:].lstrip('_')
    if len(name) > 3 and name[-1] in 'AW' and (name[-2].islower() or name[-2].isdigit()) and re.search('[A-Z]', name[:-1]):
        name = name[:-1]
    return re.sub(r'(Ex|Url|URL)[AW]$', r'\1', name)


def called(api, code):
    """False only when the name is in the code but never in call position (address passed on or stored)."""
    if re.search(r'(?<!\w)%s\b' % re.escape(api), code):
        return bool(call_arguments(code, api))
    return True


def _console_names(code):
    """Variables that hold stdin/stdout/stderr or a console handle."""
    names = set()
    for m in re.finditer(r'(\w+)\s*=\s*(?:\([^()]*\)\s*)?(?:__acrt_iob_func|GetStdHandle)\s*\(', code):
        names.add(m.group(1))
    for m in re.finditer(r'(\w+)\s*=\s*(?:\([^()]*\)\s*)?CreateFile[AW]\s*\(\s*L?"(?:CON(?:IN\$|OUT\$)?)"', code):
        names.add(m.group(1))
    return names


# index of the stream / handle / descriptor argument
_STREAM_LAST = re.compile(r'^(?:f?read|fwrite|fget|fput|getw?c|putw?c|getw|putw|fread)', re.I)
_STREAM_FIRST = re.compile(r'^(?:ReadFile|WriteFile|v?fw?printf|fw?scanf|_?[lh](?:read|write)|getw?c|fgetw?c|__stdio_common_vf)', re.I)


def _to_console(api, code):
    calls = call_arguments(code, api)
    if not calls:
        return False
    names, name = _console_names(code), normalise(api)
    verdicts = []
    for args in calls:
        if not args:
            return False
        if name.lower() in ('read', 'write'):
            verdicts.append(args[0] in ('0', '1', '2'))
            continue
        arg = args[0] if _STREAM_FIRST.match(name) else args[-1]
        if name.startswith('stdio_common_vf') and len(args) > 1:
            arg = args[1]
        base = re.sub(r'^\([^()]*\)\s*', '', arg)
        verdicts.append(base in names or '__acrt_iob_func' in arg or 'GetStdHandle' in arg)
    return all(verdicts)


def _maps_for_reading(code):
    for args in call_arguments(code, 'MapViewOfFile') + call_arguments(code, 'MapViewOfFileEx'):
        if len(args) > 1:
            try:
                if int(args[1], 0) & 4 or int(args[1], 0) & 0xf001f == 0xf001f:
                    return True
            except ValueError:
                return True
    return False


def api_labels(view):
    code, out = view['code'], {}
    for api in view['apis']:
        name = normalise(api)
        if api.startswith('__stdio_common_vf') and 'printf' in api:
            name = 'fprintf'
        elif api.startswith('__stdio_common_vf') and 'scanf' in api:
            name = 'fscanf'
        if not called(api, code):
            continue
        for label, pattern in API.items():
            if pattern.match(name) and not (label in ('FILE_READ', 'FILE_WRITE') and _to_console(api, code)):
                if name == 'WSARecvEx' or (label == 'NETWORK' and name.lower() == 'connectnamedpipe'):
                    continue
                out.setdefault(label, []).append(api)
        if name in ('MapViewOfFile', 'MapViewOfFileEx', 'MapViewOfFile3') and (_maps_for_reading(code) or not call_arguments(code, api)):
            out.setdefault('FILE_READ', []).append(api)
    return out


# ---------------------------------------------------------------- light data-flow reading

IDENT = re.compile(r'[A-Za-z_]\w*')
KEYWORDS = {'if', 'else', 'while', 'for', 'do', 'return', 'switch', 'case', 'default', 'goto', 'break', 'continue', 'true', 'false', 'byte', 'char',
            'uint', 'int', 'long', 'longlong', 'ulonglong', 'ulong', 'short', 'ushort', 'float', 'double', 'bool', 'void', 'code', 'undefined', 'undefined1',
            'undefined2', 'undefined4', 'undefined8', 'uint3', 'uint5', 'uint6', 'uint7', 'int3', 'size_t', 'wchar_t', 'sbyte', 'LPVOID', 'DWORD', 'WORD', 'BYTE',
            'CONCAT11', 'CONCAT22', 'CONCAT44', 'CONCAT71', 'SUB41', 'SUB81', 'ZEXT', 'SEXT'}


def _blank_strings(code):
    return re.sub(r'L?"(?:\\.|[^"\\])*"', lambda m: '"' + '_' * (len(m.group(0)) - 2) + '"', code)


def _body(code):
    """The statements, without header and declarations."""
    start = code.find('{')
    lines = code[start + 1:].split('\n')
    i = 0
    while i < len(lines) and (not lines[i].strip() or re.match(r'^\s*[A-Za-z_][\w ]*[ *]+\**\w+(?:\s*\[\d+\])*;\s*$', lines[i]) and 'return' not in lines[i]
                              and 'goto' not in lines[i]):
        i += 1
    return '\n'.join(lines[i:])


def _close(text, i, open_, shut):
    depth = 0
    while i < len(text):
        if text[i] == open_:
            depth += 1
        elif text[i] == shut:
            depth -= 1
            if not depth:
                return i
        i += 1
    return len(text) - 1


def _loops(body):
    """Text of every loop including its condition."""
    out = []
    for m in re.finditer(r'\b(do|while|for)\b', body):
        i = m.end()
        while i < len(body) and body[i].isspace():
            i += 1
        if m.group(1) == 'do':
            end = _close(body, i, '{', '}')
            tail = re.match(r'\s*while\s*\(', body[end + 1:])
            if tail:
                end = _close(body, end + tail.end(), '(', ')')
            out.append((m.start(), end + 1))
        else:
            j = _close(body, i, '(', ')')
            k = j + 1
            while k < len(body) and body[k].isspace():
                k += 1
            if k < len(body) and body[k] == ';':
                continue_do = re.search(r'\}\s*$', body[:m.start()])
                if continue_do:
                    continue
                out.append((m.start(), k))
            elif k < len(body) and body[k] == '{':
                out.append((m.start(), _close(body, k, '{', '}') + 1))
    # loops made of labels and goto
    for m in re.finditer(r'\b((?:LAB|joined_r0x)_?\w+):', body):
        for g in re.finditer(r'goto %s;' % m.group(1), body[m.end():]):
            out.append((m.start(), m.end() + g.end()))
            break
    return [body[a:b] for a, b in out]


def _assignments(text):
    """(left, right) of every assignment, also those inside conditions and for headers."""
    out = []
    for m in re.finditer(r'(?<![=!<>+\-*/%&|^])=(?!=)', text):
        i, depth = m.start() - 1, 0
        while i >= 0:
            c = text[i]
            if c in ')]':
                depth += 1
            elif c in '([':
                if not depth:
                    break
                depth -= 1
            elif c in ';{},' and not depth or c == ':' and not depth:
                break
            i -= 1
        j, depth = m.end(), 0
        while j < len(text):
            c = text[j]
            if c in '([':
                depth += 1
            elif c in ')]':
                if not depth:
                    break
                depth -= 1
            elif c in ';,' and not depth:
                break
            j += 1
        out.append((' '.join(text[i + 1:m.start()].split()), ' '.join(text[m.end():j].split())))
    return out


_CAST = re.compile(r'\((?:(?:unsigned |signed )?[A-Za-z_]\w*)(?: ?\*+)?\)(?=[\w(*&\-~])')


def _strip_casts(e):
    prev = None
    while prev != e:
        prev = e
        e = re.sub(r'\((?:byte|char|uint|int|long|longlong|ulonglong|ulong|short|ushort|undefined\d?|ulonglong|bool|float|double|u?int\d|size_t|sbyte|wchar_t|ushort|DWORD|BYTE)\s*\**\)', '', e)
    return e


def _names(e):
    return {n for n in IDENT.findall(e) if n not in KEYWORDS and not re.fullmatch(r'0x\w+', n)}


def _loads(e):
    """Does the expression read memory (dereference or index)?"""
    s = _strip_casts(e)
    return bool(re.search(r'(?:^|[(=,+\-^&|~<>!?:%/]|return|\* )\s*\*+\s*[\w(&]', s) or re.search(r'[\w)]\s*\[', s))


def _is_store(left):
    return left.startswith('*') or '[' in left or '->' in left


class Flow:
    """Dependencies between the variables inside one loop."""

    def __init__(self, loop):
        self.pairs = [(l, r) for l, r in _assignments(loop) if l and r]
        deps, self.direct = {}, {}
        for l, r in self.pairs:
            if _is_store(l):
                continue
            var = IDENT.findall(l)
            if not var:
                continue
            v = var[-1] if '.' not in l else var[0]
            names = _names(r)
            if _loads(r):
                names = names | {'#MEM'}
            # a comparison yields 0/1, not data
            if re.search(r'==|!=|<=|>=|&&|\|\|| < | > ', _strip_casts(r)) and not re.search(r'[\^*]|<<|>>', _strip_casts(r)):
                names.discard('#MEM')
            deps.setdefault(v, set()).update(names)
            self.direct.setdefault(v, []).append(r)
        changed = True
        while changed:
            changed = False
            for v in deps:
                new = set(deps[v])
                for n in list(deps[v]):
                    new |= deps.get(n, set())
                if new != deps[v]:
                    deps[v], changed = new, True
        self.deps, self._folded = deps, None

    def reads(self, e):
        return _loads(e) or any('#MEM' in self.deps.get(n, ()) for n in _names(e))

    def accumulators(self):
        """Variables folded with loaded data on every round (not pointers and not flags). Computed once per loop."""
        if self._folded is not None:
            return self._folded
        out = self._folded = {}
        for v, d in self.deps.items():
            if v not in d or '#MEM' not in d or re.match(r'p+[a-z]+Var|puVar|pb|pc', v):
                continue
            text = ' '.join(_strip_casts(r) for w in [v] + sorted(d & set(self.deps)) if v in self.deps.get(w, ()) or w == v
                            for r in self.direct.get(w, ()))
            ops = set(re.findall(r'\^|%|\+', text))
            cycle = [w for w in self.deps if v in self.deps[w] and w in d] + [v]
            if any(re.search(r'\b%s\)* (?:\*|<<|>>) |(?:0x[0-9a-f]+|\b\d+) \* \(*%s\b' % (w, w), text) for w in cycle):
                ops.add('mul')
            if re.search(r'\b%s(?: \* 2| << 1)(?: [+|] 1)? & [^;]*\[|\[[^;]*\][^;&]* \|[^;]*(?:\b%s << 1|\b%s \* 2)' % (v, v, v), text):
                ops.add('bitparallel')
            steps = [_strip_casts(x) for w in cycle for x in self.direct.get(w, ()) if w in _names(x)]
            if steps and all(re.fullmatch(r'\(*\w+\)* (?:- 1|\+ -1|\+ 1|\+ 0x?1)\)*', x) for x in steps):
                ops = {'count'}
            if ops:
                out[v] = (ops, text)
        return out


def _numbers(code):
    out = set()
    for t in re.findall(r"(?<![\w.])(-?\s?)(0x[0-9a-fA-F]+|\d+)(?:U|L|UL|LL|ULL)?\b", code):
        n = int(t[1], 0)
        out.add(n)
        if t[0].strip() == '-':
            for bits in (8, 16, 32, 64):
                if n <= 1 << (bits - 1):
                    out.add((1 << bits) - n)
    return out


_ESC = {'n': 10, 'r': 13, 't': 9, '0': 0, '\\': 92, "'": 39, '"': 34, 'a': 7, 'b': 8, 'f': 12, 'v': 11}


def _char(token):
    if token.startswith("'"):
        t = token[1:-1]
        if t.startswith('\\x'):
            return int(t[2:], 16)
        return _ESC.get(t[1], -1) if t.startswith('\\') and len(t) > 1 else ord(t) if len(t) == 1 else -1
    try:
        return int(token, 0)
    except ValueError:
        return -1


CONST = r"(L?'(?:\\x[0-9a-f]+|\\.|[^'\\])'|-?0x[0-9a-fA-F]+|-?\d+)"


def _char_tests(body):
    """Character codes that a byte is compared with: equality, switch cases and bit-mask sets."""
    out = set()
    for m in re.finditer(r'(?:==|!=)\s*' + CONST, body):
        out.add(_char(m.group(1).lstrip('L')))
    for m in re.finditer(r'\bcase\s+' + CONST, body):
        out.add(_char(m.group(1).lstrip('L')))
    for m in re.finditer(r'\(?(0x[0-9a-fA-F]{6,16})U?L* >> \(', body):
        out |= {i for i in range(64) if int(m.group(1), 16) >> i & 1}
    for m in re.finditer(r'1L? << \([^()]*(?:\([^()]*\))*[^()]*\) & (0x[0-9a-fA-F]{6,16})', body):
        out |= {i for i in range(64) if int(m.group(1), 16) >> i & 1}
    return {c for c in out if 0 <= c < 128}


SUM_CONSTANTS = {
    'crc': {0xedb88320, 0x04c11db7, 0x82f63b78, 0x1edc6f41, 0xa833982b, 0xeb31d82e, 0xc96c5795d7870f42, 0x42f0e1eba9ea3693, 0xd5828281, 0x814141ab,
            0x77073096, 0xee0e612c, 0x1db71064, 0x3b6e20c8, 0xb71dc104, 0x76dc4190, 0x864cfb},
    'crc16': {0x1021, 0x8408, 0xa001, 0x8005, 0xc0c1, 0xc601, 0x3d65, 0xa6bc, 0x8bb7, 0xcc01},
    'adler': {0xfff1, 0x15b0, 0x80078071},
    'fnv': {0x811c9dc5, 0x1000193, 0xcbf29ce484222325, 0x100000001b3},
    'md': {0xd76aa478, 0xe8c7b756, 0x242070db, 0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6, 0x428a2f98, 0x71374491, 0xc1bdceee, 0x428a2f98d728ae22,
           0x50a28be6, 0x7a6d76e9, 0xbf597fc7, 0x79cc4519, 0x698098d8},
    'md-init': {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0, 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x6a09e667f3bcc908},
    'mix': {0xcc9e2d51, 0x1b873593, 0x85ebca6b, 0xc2b2ae35, 0xe6546b64, 0x5bd1e995, 0x9e3779b1, 0x85ebca77, 0xc2b2ae3d, 0x27d4eb2f, 0x165667b1,
            0x9e3779b185ebca87, 0xc2b2ae3d27d4eb4f, 0xff51afd7ed558ccd, 0xc4ceb9fe1a85ec53, 0xc6a4a7935bd1e995, 0x87c37b91114253d5, 0x4cf5ad432745937f,
            0x736f6d6570736575, 0x646f72616e646f6d, 0x6c7967656e657261, 0x7465646279746573, 0xdeadbeef, 0x1505, 0x4e67c6a7, 0x1003f, 0x83}}
CIPHER_CONSTANTS = {0x9e3779b9, 0x61c88647, 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0x243f6a88, 0xb7e15163, 0x9e3779b97f4a7c15}
CHAR_CODING = {0xd800, 0xdc00, 0xdbff, 0xdfff, 0x10ffff, 0x110000, 0xfffd, 0xfffff800, 0xfffffc00, 0x35fdc00, 0x3c82080, 0xe2080, 0x3080, 0x10000}
SEPARATORS = {ord(c) for c in ',;:=#./-+[]"\'\\@?&%|(){}<>_ \t'}


def _returns(body):
    return [' '.join(r.split()) for r in re.findall(r'\breturn\b\s*([^;]*);', body)]


def structure(view):
    """Scores of the four structure labels, with the reasons."""
    code = _blank_strings(view['code'])
    body, head = _body(code), code[:code.find('{')]
    loops, numbers, tests = _loops(body), _numbers(body), _char_tests(body)
    names = {normalise(a) for a in view['apis'] if called(a, view['code'])}
    flows = [Flow(l) for l in loops]
    returns = _returns(body)
    void = bool(re.match(r'^\s*void\s+(?!\*)\w+', head))
    s = {'DATA_DECODE': [], 'CHECKSUM': [], 'CONFIG_PARSE': [], 'PATTERN_MATCH': []}
    add = lambda label, points, why: s[label].append((points, why))

    # ---- building blocks
    plain = _strip_casts(body)
    times10 = bool(re.search(r'\* 10\b|\* 0xa\b|\* 5\) \* 2|\* 4\) \* 2|\+ \w+ \* 4\) \* 2', plain))
    digit = bool({0x30, 0x3a} & numbers or re.search(r"'0'|'9'|'/'|':'U?\)|0xf5 <|isw?digit", body)) and \
        bool(re.search(r"0x30\b|'0'|0x3aU?\b|0xf5 <|isw?digit", body))
    decimal = digit and times10
    if not decimal and len(re.findall(r'(?:- 0x30|\+ -0x30|- 0x3a|\+ 0xd0|\+ -0x210|\+ -0x5d0)', plain)) >= 2 and re.search(r'\* (?:0xa|10|100|0x64|1000|0x3c|60)\b', plain):
        decimal = True
    sixteen = bool(re.search(r'<< 4\b|\* 0x10\b|\* 16\b', plain))
    hexdigit = bool(sixteen and re.search(r'0x37\b|0x57\b|0x61\b|0x41\b|0x66\b|0x46\b|0xc9\b|0xa9\b|isxdigit', body) and
                    re.search(r"0x30\b|'0'|0x3a\b|'9'|isxdigit|0x39\b", body))
    six = bool(re.search(r'<< 6\b|\* 0x40\b|>> 4 & 3|<< 2\b|>> 4\b', plain) and re.search(r'0x3f\b|0x3d\b|\'=\'|<< 6', plain))
    table_load = bool(re.search(r'\(&(?:DAT|PTR|s|UNK)_\w+\)\s*\[|\*\(\w+ \*\)\(&(?:DAT|UNK)_|"_*"\[|&(?:DAT|UNK)_\w+ \+|\b(?:DAT|UNK)_\w+\[|\+ 0x[4-9a-f][0-9a-f]{5}\)', plain + body))
    indexed_by_data = False
    # ---- loops: what is folded, what is written
    fold, transform, copy, write_total, running = {}, 0, 0, 0, False
    for flow in flows:
        for v, (ops, text) in flow.accumulators().items():
            fold.setdefault(v, [set(), ''])
            fold[v][0] |= ops
            fold[v][1] += ' ' + text
        for left, right in flow.pairs:
            if not _is_store(left):
                continue
            base = (_names(re.sub(r'\[.*', '', left)) or {''})
            local = all(re.match(r'(?:local|au?\w*Stack|acStack|abStack|uStack)_?', b) for b in base)
            if local:
                continue
            r = _strip_casts(right)
            if not flow.reads(right):
                continue
            write_total += 1
            running |= any(v in _names(right) and 'count' not in o for v, (o, _) in flow.accumulators().items())
            expanded = r
            for _ in range(3):
                for n in sorted(_names(expanded)):
                    if n in flow.direct and len(expanded) < 4000:
                        expanded += ' ' + ' '.join(_strip_casts(x) for x in flow.direct[n])
                    if len(expanded) > 4000:
                        break
            if re.search(r'\^|<<|>>|\w & 0x(?!ff\b|ffffffff\b)|\w \| |~|[\w)] - 0x(?!1\b)|\+ -0x|\[[^\]]*\[|\[\*', expanded) or \
                    re.search(r'(?:DAT|UNK)_\w+\)?\s*\[', expanded):
                transform += 1
            else:
                copy += 1
    # every-round modulo / mixing of an accumulator that is not number reading
    strong_fold = {}
    run_length = any('count' in o for o, _ in fold.values()) or bool(loops and re.search(r'\w+ < \(*[bc]Var\d+|[iu]Var\d+ != \(*\w*\)*bVar\d+', body))
    bit_parallel = any('bitparallel' in o for o, _ in fold.values())
    for v, (ops, text) in fold.items():
        if 'count' in ops or 'bitparallel' in ops:
            continue
        number = decimal and re.search(r'\* (?:10|0xa)\b|\* 5\) \* 2|\* 4\) \* 2', text) and not re.search(r'%|\^', text)
        nibble = hexdigit and not re.search(r'\^|%', text)
        if number or nibble:
            continue
        strong_fold[v] = (ops, text)
    folded_xor = any('^' in o for o, _ in strong_fold.values())
    folded_mul = any('mul' in o for o, _ in strong_fold.values())
    folded_add = any('+' in o for o, _ in strong_fold.values())
    fold_out = [v for v in strong_fold if any(v in _names(r) for r in returns)
                or re.search(r'\*\s*(?:\([^()]*\))?\s*\(?param_\d+[^;=]*=\s*[^;]*\b%s\b' % v, body)]
    if not fold_out and strong_fold:       # through one copy after the loop
        for v in strong_fold:
            for m in re.finditer(r'(\w+)\s*=\s*[^;]*\b%s\b[^;]*;' % v, body):
                if any(m.group(1) in _names(r) for r in returns):
                    fold_out.append(v)
                    break
    # the state lives in memory: *param = *param ^ data
    memory_fold = any(_is_store(l) and 'param_' in l and flow.reads(r) and re.sub(r'\s', '', l) in re.sub(r'\s', '', r) and not re.search(r'[+\-] ?1$', r)
                      and '[' not in l for flow in flows for l, r in flow.pairs)
    check_mod = re.search(r'% (?:10|0xa|0xb|11|0x61|97|0x25|37|0x1a|0xff|0xffff|0xfff1|7|0x7f)\b', plain)

    # ---- CHECKSUM
    hits = {k for k, v in SUM_CONSTANTS.items() if v & numbers}
    if hits & {'crc', 'adler', 'fnv', 'md'}:
        add('CHECKSUM', 5, 'known constants %s' % sorted(hits))
    elif 'crc16' in hits and re.search(r'\^', plain):
        add('CHECKSUM', 4, '16-bit CRC polynomial')
    elif 'mix' in hits and (folded_xor or folded_mul or len(re.findall(r'\^|>> 0x|<< ', plain)) >= 4):
        add('CHECKSUM', 4, 'hash mixing constants')
    elif 'md-init' in hits and len(SUM_CONSTANTS['md-init'] & numbers) >= 3:
        add('CHECKSUM', 1, 'digest start state only')
    if strong_fold and fold_out and transform == 0:
        if folded_xor:
            add('CHECKSUM', 3, 'data folded with xor, result leaves the function')
        elif folded_mul:
            add('CHECKSUM', 3, 'data folded with multiply/shift, result leaves the function')
        elif folded_add:
            add('CHECKSUM', 1.5, 'data summed, result leaves the function')
        if re.search(r'~|& 0xff\b|& 0xffff\b|CONCAT', plain) or re.match(r'\s*(?:byte|char|ushort|uint|undefined[124])\b', head):
            add('CHECKSUM', .5, 'small fixed-size result')
    elif folded_xor and transform == 0:
        add('CHECKSUM', 2, 'data folded with xor')
    if check_mod and strong_fold and transform == 0:
        add('CHECKSUM', 2.5, 'sum reduced with %s' % check_mod.group(0))
    if re.search(r'>> 0x10\)* \+ \(*\w+ & 0xffff\b|& 0xffff\)* \+ \(*\w+ >> 0x10', plain) and strong_fold:
        add('CHECKSUM', 2, 'end-around carry')
    if memory_fold and transform <= 2 and re.search(r'\^|<<|% ', plain):
        add('CHECKSUM', 1, 'state in memory folded with data')
    rotates = len(re.findall(r'<< (?:0x)?[0-9a-f]+ \| [^;]{1,80}>> (?:0x)?[0-9a-f]+|>> (?:0x)?[0-9a-f]+ \| [^;]{1,80}<< (?:0x)?[0-9a-f]+', plain))
    if rotates >= 8 and not CIPHER_CONSTANTS & numbers:
        add('CHECKSUM', 3, '%d rotations' % rotates)
    if hits and table_load and folded_xor:
        add('CHECKSUM', 1, 'table driven')
    if table_load and folded_xor and re.search(r'>> 8', plain):
        add('CHECKSUM', 1.5, 'byte-wise table step')
    if any(CHECKSUM_API.match(n) for n in names):
        add('CHECKSUM', 5, 'checksum/hash API')

    # ---- DATA_DECODE
    alphabet = any(re.search(r'ABCDEFGHIJKLMNOP|0123456789ABCDEF|0123456789abcdef|23456789ABCDEFGHJ|ybndrfg8', x) for x in view['strings'])
    encodes = bool(re.search(r'"_*"\s*\[|\(&s_\w+\)\[', body)) and alphabet and not re.search(r'strchr|memchr', body)
    to_text = bool(re.search(r'=\s*[^;=]*(?:\+ 0x21|\+ \'!\'|\+ 0x30|\+ \'0\'|\+ 0x57|\+ \'W\'|\+ 0x37|\+ \'7\'|\| 0x30|\+ 0x40)\)*\s*;', plain)) and write_total
    xor_store = False
    for flow in flows:
        for l, r in flow.pairs:
            if _is_store(l) and not re.match(r'\*?\(?\w*\s*\*?\)?\(?(?:local|\w*Stack)', l) and flow.reads(r) and '^' in r:
                xor_store = True
    if re.search(r'\*\s*(?:\(\w+ \*\))?\(?[^;=]*\)?\s*=\s*[^;=]*\^[^;]*;', body) and loops and transform:
        xor_store = True
    if loops and transform and not encodes:
        add('DATA_DECODE', 2, 'loop writes transformed input')
        if xor_store:
            add('DATA_DECODE', 2, 'xor applied to the data that is written')
        if hexdigit:
            add('DATA_DECODE', 2.5, 'hex digits to bytes')
        if six and (table_load or {0x3d} & tests or {43, 47} & tests or re.search(r'0x3f\b', body)) and not to_text:
            add('DATA_DECODE', 1.5, 'six-bit groups')
        if re.search(r'\* 0x55\b|\* 85\b|\* 0x3a\b|\* 0x2d\b', plain):
            add('DATA_DECODE', 2.5, 'radix 85/58/45 groups')
        if re.search(r'>> 0x18|>> 0x10', plain) and re.search(r'>> 8', plain) and re.search(r'- 0x(?:21|23|41|61|30)|\+ -0x', plain):
            add('DATA_DECODE', 1.5, 'group split into bytes')
        if re.search(r'>> 4|& 0xf\b', plain):
            add('DATA_DECODE', .5, 'nibbles')
    if running and not decimal and not encodes and not to_text:
        add('DATA_DECODE', 1.5 if transform else 3, 'running state is written on every round')
    if loops and transform and re.search(r'<< \d \|', plain) and re.search(r'>> \(', plain) and not encodes:
        add('DATA_DECODE', 1.5, 'bit buffer')
    if loops and write_total:
        if 0x7fff in numbers and ({0x8000, 0xffff8000} & numbers or re.search(r'-0x8000|-0x7fff', plain)):
            add('DATA_DECODE', 1.5, 'clamped 16-bit samples')
        if re.search(r'& 0x80\b|& 0x7f\b|< 0x80\b|< \'\\0\'|-1 < \(char\)|0x7f <', body) and copy:
            add('DATA_DECODE', 1.5, 'control byte with copy')
        if not view['apis'] and len(loops) >= 2 and copy >= 1 and re.search(r'\[-|- (?:\(?\w+\)?)\)\s*;|\+ \(?\w*\)?-\w+', plain) and re.search(r'>> |& 0xf|& 0x1f|<< 8', plain):
            add('DATA_DECODE', 2, 'copy from earlier output')
        if 0x25 in tests and hexdigit or 0x2b in tests and 0x25 in tests:
            add('DATA_DECODE', 2.5, 'percent escapes')
        if 0x5c in tests and len({0x6e, 0x74, 0x72, 0x62, 0x66, 0x75} & tests) >= 2:
            add('DATA_DECODE', 2.5, 'backslash escapes replaced')
        if 0x26 in tests and 0x3b in tests and 'lt' in ' '.join(view['strings']):
            add('DATA_DECODE', 2, 'character entities')
        if {0xc0, 0xdb} <= numbers and {0xdc, 0xdd} & numbers:
            add('DATA_DECODE', 3, 'SLIP framing')
        if 0x7d in numbers and 0x20 in numbers and 0x7e in numbers and '^' in plain:
            add('DATA_DECODE', 2, 'HDLC/PPP framing')
        if 0x100 in numbers and len(re.findall(r'& 0xff\b|\(byte\)', body)) >= 3 and xor_store:
            add('DATA_DECODE', 1, 'byte permutation stream')
    if run_length and len(loops) >= 2 and write_total and not decimal:
        add('DATA_DECODE', 2.5, 'run of bytes with a length taken from the data')
    coding = CHAR_CODING & numbers
    continuation = len(re.findall(r'& 0x3f\b', body)) + len(re.findall(r'& 0xc0\) [!=]= 0x80|0xbf <|- 0x80|\+ 0x80\) < 0x40|< -0x40|0xc0\b', body))
    if continuation >= 2 and re.search(r'<< 6|\* 0x40', plain) and not re.search(r'\| 0x80\)*;|\| 0xffffff80|\| 0x80\b', body):
        add('DATA_DECODE', 4, 'UTF-8 sequences')
    elif len(coding) >= 2 and re.search(r'<< 10|<< 0xa|\* 0x400', plain):
        add('DATA_DECODE', 4, 'surrogate pairs')
    if CIPHER_CONSTANTS & numbers and re.search(r'\^', plain):
        add('DATA_DECODE', 4.5, 'cipher constants')
    if re.search(r'& 0x7f\b', plain) and (re.search(r'\+ 7\b|\* 0x80|<< 7', plain)) and re.search(r'& 0x80|< \'\\0\'|0x7f <|-1 <|< 0\b', body):
        add('DATA_DECODE', 3.5, 'variable-length integer')
    if re.search(r'-\([^;]*& 1\) ?\^|>> 1 \^ -', plain):
        add('DATA_DECODE', 2, 'zig-zag')
    if any(DECODE_API.match(n) for n in names):
        only_widening = all(re.match(r'MultiByte|mb', n) for n in names if DECODE_API.match(n))
        if not only_widening:
            add('DATA_DECODE', 4.5, 'decode/decrypt/decompress API')
        elif not api_labels(view):      # text conversion that only serves another labelled call gives no extra label
            add('DATA_DECODE', 3, 'text conversion API')
    if encodes:
        add('DATA_DECODE', -4, 'alphabet string indexed by data: encoding')
    elif to_text and not hexdigit and not decimal and not xor_store:
        add('DATA_DECODE', -1.5, 'writes printable characters: looks like encoding')

    # ---- CONFIG_PARSE
    cut = {_char(a[1]) for n in ('strchr', 'strrchr', 'memchr', 'wcschr', 'StrChrA', 'StrChrW', 'StrRChrA') for a in call_arguments(body, n) if len(a) > 1}
    cut_set = {ord(c) for n in ('strcspn', 'strpbrk', 'strspn', 'strtok', 'strtok_s') for a in call_arguments(view['code'], n)
               for m in [re.search(r'"((?:\\.|[^"\\])*)"', ' '.join(a[1:]))] if m for c in m.group(1) if ord(c) < 128}
    seps = (tests | cut | cut_set) & SEPARATORS
    marks = seps - {0x20, 9}
    out_param = len(set(re.findall(r'(?:^|[;{}(,]|\n)\s*(\*\s*(?:\([^()]*\))?\s*\(?param_\d+[^;=]{0,40}|param_\d+\[[^\]]*\])\s*=(?!=)', body)))
    callback = bool(re.search(r'\(\*\s*(?:\(code \*\))?\s*\w+\)\s*\(', body))
    parse_apis = sorted(n for n in names if PARSE_API.match(n))
    literals = len(re.findall(r'(?:cmp\w*)\s*\([^;]*?"_+"', body))
    if decimal:
        add('CONFIG_PARSE', 3, 'decimal digits to a number')
    if parse_apis:
        add('CONFIG_PARSE', 3, 'text to value API %s' % parse_apis)
    if marks and (loops or len(marks) >= 2):
        add('CONFIG_PARSE', min(1.5, .5 * len(marks)), 'separators %s' % ''.join(map(chr, sorted(marks))))
    if out_param:
        add('CONFIG_PARSE', min(1.5, .5 + .25 * out_param), 'fields stored')
    if (cut | cut_set) & SEPARATORS and out_param:
        add('CONFIG_PARSE', 1.5, 'fields cut at a separator')
    if marks and loops and not void | bool(transform) and re.search(r'param_\d[^;=]*= \(?(?:longlong|undefined8|char \*)?\)?(?:param_\d|p[bc]Var\d+);', body) and not decimal:
        add('CONFIG_PARSE', 1.5, 'start of each field stored')
    if callback and (marks or tests & {10, 13}):
        add('CONFIG_PARSE', .5, 'fields handed to a callback')
    if re.search(r'isw?space', body) or {0x20, 9} <= tests:
        add('CONFIG_PARSE', .5, 'blanks skipped')
    if {0x23, 0x3b} <= tests or {0x3d, 0x3a} <= tests or {0x5b, 0x5d} <= tests or {0x7b, 0x7d} <= tests or \
            any(x in ('=:', '=', ':', ';', ',', ': ', '\r\n', ' \t') for x in view['strings']):
        add('CONFIG_PARSE', 1, 'setting syntax')
    if literals >= 2 and out_param:
        add('CONFIG_PARSE', 1.5, 'option names')
    letters = {c for c in tests if chr(c).isalpha()}
    if letters and marks and out_param:
        add('CONFIG_PARSE', 1, 'unit or keyword letters')
    if hexdigit and out_param and not transform and not strong_fold:
        add('CONFIG_PARSE', 1.5, 'hex number')
    if transform >= 2 and not decimal and not parse_apis:
        add('CONFIG_PARSE', -1.5, 'transforms data')

    if len(marks) >= 8 and (out_param or callback):
        add('DATA_DECODE', -3, 'tokeniser with many separators')

    # ---- PATTERN_MATCH
    constant_returns = {r for r in returns if re.fullmatch(r'(?:\([^()]*\))*\(?(?:true|false|-?1|0|0x1|0xffffffff(?:ffffffff)?|\([^()]*\)0x0)\)?', r)}
    verdict = not void and (len(constant_returns) >= 1 or bool(re.match(r'\s*bool\b', head)) or
                            not any(v in _names(x) for v in strong_fold for x in returns))
    both = False
    for m in re.finditer(r'(\*?[\w(][^;&|?{}]*?)\s*(==|!=)\s*([^;&|?{}]*)', _strip_casts(body)):
        a, b = m.group(1), m.group(3)
        if not re.match(r"\s*(?:'|-?0x|-?\d|\w*\(0x0)", b) and not re.fullmatch(r'\s*\w*\)*\s*', b) and (_loads(a) or re.search(r'\b[bc]Var\d+', a)) and \
                (_loads(b) or re.search(r'\b[bc]Var\d+|param_\d', b)):
            both = True
    byte_pair = bool(re.search(r'\b[bc]s?Var\d+\)* (?:==|!=) \(*(?:[bc]s?Var\d+|param_\d|\*|\(char\)|\(byte\))', body) or
                     re.search(r'\*?\(?(?:param_\d+|p[bcu]Var\d+)\)?(?:\[[^\]]*\])? (?:==|!=) (?:param_\d|[bc]Var|\*)', body))
    writes = transform + copy
    match_apis = sorted(n for n in names if MATCH_API.match(n))
    equal_apis = sorted(n for n in names if EQUAL_API.match(n))
    if verdict and (both or byte_pair) and loops:
        add('PATTERN_MATCH', 3, 'input compared with a second run of data in a loop, outcome returned')
    elif verdict and (both or byte_pair):
        add('PATTERN_MATCH', 1, 'data compared, outcome returned')
    if bit_parallel and not void:
        add('PATTERN_MATCH', 3, 'bit-parallel search')
    if not void and equal_apis and not loops and not out_param and len(call_arguments(body, 'strlen') + call_arguments(body, 'lstrlenA')) >= 2:
        add('PATTERN_MATCH', 3, 'prefix/suffix compared')
    if not void and not writes and {0x2a, 0x3f} <= tests and loops:
        add('PATTERN_MATCH', 3, 'wildcards')
    if not void and loops and re.search(r'&\s*1L? << |1L? << [^;]*&|>> \([^;]*& 0x(?:1f|3f|7)\) & 1', body) and not out_param and not transform:
        add('PATTERN_MATCH', 2, 'bit set / bit-parallel test')
    if not void and table_load and loops and verdict and not writes and not strong_fold:
        add('PATTERN_MATCH', 1.5, 'table searched, outcome returned')
    if loops and not writes and not strong_fold and not decimal and verdict and \
            re.search(r'\(\(*[^;(]*(?:\([^;()]*\))?[^;(]* & (?!0x|\d)[^;]*\) [!=]= (?!0\b)|\^ [^;]*& [^;]*[!=]= 0', plain):
        add('PATTERN_MATCH', 2, 'masked comparison')
    if not void and not out_param and match_apis:
        add('PATTERN_MATCH', 2.5, 'search API %s' % match_apis)
    if not void and equal_apis and loops and not out_param and not parse_apis:
        add('PATTERN_MATCH', 3, 'list of entries compared with %s' % equal_apis)
    if not void and len(loops) >= 2 and verdict and not writes and not decimal and not strong_fold:
        add('PATTERN_MATCH', .5, 'nested search')
    wide = {t for t in re.findall(r'(?:==|!=) (0x[0-9a-f]{2,16}|-0x[0-9a-f]+|-?[2-9]\d*|-?1\d+|\'[^\']+\')', plain)}
    if not void and not loops and verdict and not writes and not out_param and not view['apis'] and \
            len({c for c in tests if c > 0} | wide) >= 3 and re.search(r'param_\d', plain):
        add('PATTERN_MATCH', 2.5, 'signature or set test without loop')
    if not void and loops and verdict and not writes and not out_param and not decimal and not strong_fold:
        add('PATTERN_MATCH', .5, 'reads only')
        if len({c for c in tests if c > 0}) >= 2:
            add('PATTERN_MATCH', .5, 'character set')
    both_outcomes = len(constant_returns) >= 2 or re.search(r'\breturn (?:true|1);', body)
    if loops and verdict and both_outcomes and not writes and not out_param and not decimal and not strong_fold and \
            len(re.findall(r'(?:- |\+ -)0x(?:30|41|61)\b|\+ 0x(?:bf|9f|d0)\b|& 0xdf\b|isw?(?:alnum|alpha|digit|xdigit|print|space)', body)) >= 2:
        add('PATTERN_MATCH', 2, 'every character tested against ranges')
    if writes:
        add('PATTERN_MATCH', -1.5, 'writes data')
    if decimal or parse_apis:
        add('PATTERN_MATCH', -1.5, 'reads numbers')
    if out_param >= 2:
        add('PATTERN_MATCH', -1, 'fills in fields')
    if len(marks) >= 4 and (out_param or callback):
        add('PATTERN_MATCH', -2, 'comparisons of a parser')
    if strong_fold and folded_xor and not both:
        add('PATTERN_MATCH', -1, 'folds data')
    return s


FIRST, SECOND, WITH_API = 2.5, 4.5, 4.5


def classify(view):
    found = api_labels(view)
    scores = structure(view) if view['decompiled'] and view['code'] else {}
    total = {k: sum(p for p, _ in v) for k, v in scores.items()}
    ranked = sorted(total, key=lambda k: (-total[k], LABELS.index(k)))
    labels = set(found)
    for i, label in enumerate(ranked):
        need = WITH_API if found else FIRST if i == 0 else SECOND
        if total[label] >= need:
            labels.add(label)
    return {'labels': [l for l in LABELS if l in labels], 'scores': total,
            'reasons': {**{k: v for k, v in found.items()}, **{k: [w for _, w in v] for k, v in scores.items() if v}}}
