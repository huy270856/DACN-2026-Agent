"""Reads rebuilt code (Ghidra pseudo-C or a list of .NET calls) as statements, calls and arguments (`code-text-v2`).

Reading only: nothing is evaluated and no file is opened. The text is untrusted, so what stands inside quotes or comments
is never taken for a call.
"""
import re

from . import api_table as T, constants as W

VERSION = "code-text-v2"         # v2: limits for one statement
MAX_STATEMENT, MAX_CALLS = 2000, 60       # characters and calls of one statement that are read; the rest counts as not translated (a hostile function took 66 s)
MAX_JOIN = 14                    # lines of one statement; a longer one is damaged text
_WORDS = {"if", "while", "for", "switch", "return", "sizeof", "else", "do", "case", "goto", "code", "void", "int", "char", "uint", "long", "ulong", "short", "bool", "byte", "undefined"}
_TYPE = r"(?!return\b|goto\b|else\b|case\b|break\b|continue\b)(?:const |unsigned |struct )?[A-Za-z_]\w*"
DECLARATION = re.compile(rf"^\s+{_TYPE}(?: \*+| )\s*\**\w+(?: ?\[\d+\])*;$")            # local variables carry no behaviour
NOTHING = re.compile(r"^[\s{}();]*$|^(?:\}?\s*(?:else|do)\s*\{?|return(?: [\w()*]+)?;|break;|continue;|goto \w+;|\w+:|switch.*|case .*|default:.*|/\*.*\*/)$")
STRING = re.compile(r'(?:\b(?:L|u8|u|U))?"((?:\\.|[^"\\])*)"')
_NAME = re.compile(r"[A-Za-z_][\w.:~]*$")
_POINTER = re.compile(r"\(\s*\*+\s*(?:\(\s*code\s*\*+\s*\)\s*)?(\w+)\s*\)$")


def blank(text):
    """The same text, same length, without what stands in quotes and comments."""
    return re.sub(r"\"(?:\\.|[^\"\\])*(?:\"|$)|'(?:\\.|[^'\\])*(?:'|$)|/\*.*?(?:\*/|$)|//[^\n]*", lambda m: m.group(0)[0] + "_" * (len(m.group(0)) - 2) + m.group(0)[-1] if len(m.group(0)) > 1 else " ", text)


def unescape(text):
    return re.sub(r"\\([\\\"'nrt0])", lambda m: {"n": " ", "r": " ", "t": " ", "0": ""}.get(m.group(1), m.group(1)), text)


def strings(text):
    return [s for s in (unescape(m.group(1)).strip() for m in STRING.finditer(text)) if len(s) >= 2]


def statements(rows):
    """[(line number, text)] -> [(first line, last line, text)]: a statement that Ghidra broke over several lines is one again."""
    out, first, last, parts = [], None, None, []

    def close():
        nonlocal parts
        if parts:
            out.append((first, last, " ".join(parts)[:MAX_STATEMENT]))
        parts = []
    for n, text in rows:
        text = text[:4 * MAX_STATEMENT].strip()[:MAX_STATEMENT]
        if not text:
            continue
        if not parts:
            first = n
        parts.append(text)
        last = n
        bare = blank(" ".join(parts))
        open_ = bare.count("(") - bare.count(")") > 0
        goes_on = re.search(r"(?:&&|\|\||[=+\-*/,&|^]|<<|>>)$", bare.rstrip())
        if (not open_ and not goes_on) or len(parts) >= MAX_JOIN or len(bare) >= MAX_STATEMENT:
            close()
    close()
    return out


def _arguments(text, bare, start):
    """The arguments of the call whose "(" stands at start -> list of texts, or None when the text ends before the call does"""
    depth, at, out = 0, start + 1, []
    for i in range(start, len(bare)):
        c = bare[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                last = text[at:i].strip()
                return out + [last] if last or out else []
        elif c == "," and depth == 1:
            out.append(text[at:i].strip())
            at = i + 1
    return None


def over_long(statement):
    return len(statement) >= MAX_STATEMENT or statement.count("(") > MAX_CALLS


def number(argument):
    """The value of a plain number, with casts such as (HKEY)0x80000002; None for anything else"""
    text = re.sub(r"^(?:\(\s*[A-Za-z_][\w ]*\**\s*\))+", "", argument.strip()).strip()
    m = re.fullmatch(r"(-?)(0x[0-9a-fA-F]+|\d+)[uUlL]*", text)
    if not m:
        return None
    n = int(m.group(2), 16 if m.group(2).lower().startswith("0x") else 10)
    n = -n if m.group(1) else n
    return -1 if n in (0xFFFFFFFF, 0xFFFFFFFFFFFFFFFF) else n


def calls(statement):
    """-> [{"name": function or None, "pointer": variable or None, "args": [texts] or None}], outer call first"""
    if re.fullmatch(r"\s*[A-Za-z_][\w`<>]*(?:\.[\w`<>]+)+\s*", statement):                 # .NET: one call per row, written as its full name
        return [{"name": statement.strip(), "pointer": None, "args": None}]
    bare, out = blank(statement), []
    for m in re.finditer(r"\(", bare):
        if len(out) >= MAX_CALLS:
            break
        before = bare[max(0, m.start() - 300):m.start()].rstrip()
        name, pointer = _NAME.search(before), _POINTER.search(before)
        if pointer:
            out.append({"name": None, "pointer": pointer.group(1), "args": _arguments(statement, bare, m.start())})
        elif name and name.group(0) not in _WORDS and not re.search(r"\(\s*(?:const |struct )?$", before[:name.start()] if re.match(r"\s*\*", bare[m.end():]) else ""):
            out.append({"name": name.group(0), "pointer": None, "args": _arguments(statement, bare, m.start())})
    return out


DEFINITION = re.compile(r"^(?:/\*.*?\*/\s*)?[A-Za-z_][\w *]*[ *]\w+\([^;{}=]*\)$")          # "void FUN_00401000(int param_1)", the head of the function
SOURCE = re.compile(r"^(\w+)\s*=\s*(?:\([^()=]*\**\)\s*)*(\w+)\(")


def pointers(parts):
    """What each function pointer of this function holds: {variable: the name asked for with GetProcAddress, or "" when another
    function of the file worked it out}. Used only to say which function an indirect call reaches."""
    known = {}
    for _, _, text in parts:
        m = SOURCE.match(text)
        found = re.search(r"\b(\w+)\s*=\s*(?:\([^()=]*\)\s*)*GetProcAddress\(", blank(text))
        if found:
            call = next((c for c in calls(text) if c["name"] == "GetProcAddress"), None)
            said = strings(call["args"][1]) if call and call["args"] and len(call["args"]) > 1 else []
            known[found.group(1)] = said[0] if said else ""
        elif m and m.group(2) == "swi":
            known[m.group(1)] = "swi"                        # Ghidra's name for a processor interrupt, no hidden function
        elif m and m.group(2).startswith("FUN_") and "code *" in text:
            known[m.group(1)] = ""
    return known


def read(statement, known=None):
    """One statement -> {"said": [(function name, phrase, [details])], "strings", "hidden": [[details]], "plain": bool}

    said: calls that the table explains.   hidden: calls through a pointer whose function name does not stand in the code.
    plain: nothing here needs an explanation (braces, returns, housekeeping calls only)."""
    known, said, hidden, open_ = known or {}, [], [], over_long(statement)
    if DEFINITION.match(statement) and not re.match(r"(?:if|while|for|else|return|do|switch)\b", statement):
        return {"said": [], "strings": [], "hidden": [], "open": False, "plain": True}
    texts = [s for s in strings(statement) if not T.dll(s) and not T.housekeeping(s)]
    for c in calls(statement):
        numbers = [number(a) for a in c["args"] or []]
        name = c["name"] or known.get(c["pointer"]) or None
        if name is None:
            if c["pointer"] in known or c["pointer"].startswith(("pcVar", "pFVar", "DAT_", "PTR_")):
                hidden.append(W.hidden_call(numbers))
            open_ = True
            continue
        hit = T.api(name)
        if hit:
            details = W.explain(name, numbers)
            wanted = [s for a in c["args"] or [] for s in strings(a)]
            if name.startswith("LoadLibrary"):
                details += [f"thư viện về {T.dll(s)[1]}" for s in wanted if T.dll(s)]
            if name in ("GetProcAddress", "LdrGetProcedureAddress"):
                details += [f"để {T.api(s)[1]}" for s in wanted if T.api(s)]
                texts = [s for s in texts if not (s in wanted and T.api(s))]             # said in words already
            if name.startswith("LookupPrivilegeValue"):
                details += [f"đặc quyền: {W.PRIVILEGE[s]}" for s in wanted if s in W.PRIVILEGE]
            said.append((name, hit[1], details))
        elif not T.housekeeping(name):
            open_ = True
    work = bool(texts or said or hidden or open_ or calls(statement))
    return {"said": said, "strings": texts, "hidden": hidden, "open": open_, "plain": not work and bool(NOTHING.match(statement.strip()))}
