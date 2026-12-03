"""Locate one C function definition in a source file: (first line, last line, text). Regex plus brace matching."""
import re


def blank(text):
    """Replace comments, strings and character literals by blanks of the same length."""
    pat = r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\''
    return re.sub(pat, lambda m: re.sub(r'[^\n]', ' ', m[0]), text, flags=re.S)


def find_all(text, name):
    clean, out = blank(text), []
    for m in re.finditer(r'(?<![\w.>])(?:\(%s\)|%s)\s*\(' % (name, name), clean):
        i, depth = m.end() - 1, 0
        while i < len(clean):
            depth += {'(': 1, ')': -1}.get(clean[i], 0)
            i += 1
            if not depth:
                break
        tail = re.match(r'[\s\w]*\{', clean[i:])
        if not tail:
            continue
        head = max(clean.rfind(c, 0, m.start()) for c in ';}{')
        prefix = clean[head + 1:m.start()]
        # a call inside an if/while/for header, or a return: not a definition
        if '(' in re.sub(r'\w+\s*\([^()]*\)|^\s*#.*$', '', prefix, flags=re.M) or 'return' in prefix:
            continue
        j, depth = i + tail.end() - 1, 0
        while j < len(clean):
            depth += {'{': 1, '}': -1}.get(clean[j], 0)
            j += 1
            if not depth:
                break
        # preprocessor branches can unbalance braces; a closing brace in column 0 also ends the function
        edge = re.search(r'\n\}', clean[i:])
        if edge:
            j = min(j, i + edge.end())
        start = m.start()
        lead = re.search(r'\S(?:(?!\n[ \t]*\n|\n#)[\s\S])*$', re.sub(r'(?m)^[ \t]*#.*$', lambda x: ' ' * len(x[0]), prefix))
        if lead:
            start = head + 1 + lead.start()
        out.append((text.count('\n', 0, start) + 1, text.count('\n', 0, j) + 1, text[start:j]))
    return out
