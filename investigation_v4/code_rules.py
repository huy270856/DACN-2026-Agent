"""TASK 22A: deterministic function selection (code-select-v1) and behaviour chains (code-chain-rules-v1).

Trusted code only. Input = facts rea/Ghidra reported about the staged target (which functions call which imported
API, which functions reference which strings). Output = at most MAX_FUNCTIONS functions for a HUMAN to read, and code
findings ("chains"). Nothing here is a verdict: a chain says what one function does, not that the file is malicious.
The SLM never chooses any of this, and the v4/v5 Agent projector does not show this facet to it (TASK 11C: SLM
code reading was not better than rules). Legacy agent mode summarises all evidence; see the TASK 22 report.

Catalog note: structure_rules.py has one import list (IMP_DYNAMIC_RESOLVE: LoadLibrary* + GetProcAddress); it is
reused below as DYNAMIC_RESOLVE and extended with the API groups a code reader needs (network, registry write,
process injection, ...). The catalog is versioned with the selection rules.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

SELECT_VERSION = "code-select-v1"
CHAIN_VERSION = "code-chain-rules-v1"
MAX_FUNCTIONS = 8
MAX_STRING_HITS = 40          # per string category, so one huge string table cannot flood the scan
MAX_CODE_CHARS = 8000         # pseudocode shown per function (UNTRUSTED_CONTENT, truncated)
MAX_STRING_CHARS = 200
MAX_LIST = 30
MAX_TRACE_CHARS = 512      # longer strings are not traced back to functions

# Native Win32 API groups. Names are base names: "RegSetValueEx" also matches RegSetValueExA / RegSetValueExW.
NATIVE_APIS: Dict[str, Tuple[str, ...]] = {
    "NETWORK": ("InternetOpen", "InternetOpenUrl", "InternetConnect", "InternetReadFile", "HttpOpenRequest",
                "HttpSendRequest", "URLDownloadToFile", "WinHttpOpen", "WinHttpConnect", "WinHttpOpenRequest",
                "WinHttpSendRequest", "WinHttpReadData", "WSAStartup", "WSASocket", "socket", "connect", "send",
                "recv", "gethostbyname", "getaddrinfo"),
    "REGISTRY_WRITE": ("RegSetValue", "RegSetValueEx", "RegCreateKey", "RegCreateKeyEx", "RegSetKeyValue"),
    "PROCESS_OPEN": ("OpenProcess",),
    "PROCESS_MEMORY_WRITE": ("WriteProcessMemory", "VirtualAllocEx", "NtWriteVirtualMemory"),
    "REMOTE_THREAD": ("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC",
                      "SetThreadContext"),
    "PROCESS_CREATE": ("CreateProcess", "CreateProcessAsUser", "ShellExecute", "ShellExecuteEx", "WinExec"),
    "FILE_WRITE": ("CreateFile", "WriteFile", "CopyFile", "MoveFile", "MoveFileEx", "DeleteFile"),
    "DYNAMIC_RESOLVE": ("LoadLibrary", "LoadLibraryEx", "GetProcAddress"),   # = structure_rules IMP_DYNAMIC_RESOLVE
    "SERVICE": ("OpenSCManager", "CreateService", "StartService"),
    "KEYBOARD_HOOK": ("SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState"),
    "MEMORY_EXEC": ("VirtualAlloc", "VirtualProtect"),
    "CRYPTO": ("CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt"),
}
_SUFFIXES = ("", "A", "W")
_NATIVE_BY_NAME: Dict[str, str] = {}
for _cat, _names in NATIVE_APIS.items():
    for _n in _names:
        for _s in _SUFFIXES:
            _NATIVE_BY_NAME.setdefault(_n + _s, _cat)
# The base names the scan asks rea about (trusted, fixed queries; the model never adds one).
NATIVE_QUERIES: Tuple[str, ...] = tuple(sorted({n for names in NATIVE_APIS.values() for n in names}))

# .NET groups: (declaring type, method name or "*").
MANAGED_APIS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "NETWORK": (("System.Net.WebClient", "*"), ("System.Net.Http.HttpClient", "*"), ("System.Net.WebRequest", "Create"),
                ("System.Net.HttpWebRequest", "*"), ("System.Net.Sockets.Socket", "*"),
                ("System.Net.Sockets.TcpClient", "*")),
    "REGISTRY_WRITE": (("Microsoft.Win32.RegistryKey", "SetValue"), ("Microsoft.Win32.RegistryKey", "CreateSubKey"),
                       ("Microsoft.Win32.Registry", "SetValue")),
    "PROCESS_CREATE": (("System.Diagnostics.Process", "Start"),),
    "FILE_WRITE": (("System.IO.File", "WriteAllBytes"), ("System.IO.File", "WriteAllText"), ("System.IO.File", "Copy"),
                   ("System.IO.File", "Move"), ("System.IO.File", "Delete")),
    "DYNAMIC_RESOLVE": (("System.Reflection.Assembly", "Load"), ("System.Reflection.Assembly", "LoadFrom"),
                        ("System.Reflection.Assembly", "LoadFile"), ("System.Type", "InvokeMember"),
                        ("System.Reflection.MethodBase", "Invoke")),
    "CRYPTO": (("System.Security.Cryptography.SymmetricAlgorithm", "CreateDecryptor"),
               ("System.Security.Cryptography.SymmetricAlgorithm", "CreateEncryptor")),
}

# Sensitive string groups. Patterns run twice: once inside rea (JavaScript regex, to find candidates) and once here
# (Python), which decides. Both are fixed by this file.
STRING_PATTERNS: Dict[str, str] = {
    "URL": r"(?i)\b(?:https?|ftp)://[^\s\"'<>]{3,}",
    "IP": r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b",
    "RUN_KEY": r"(?i)\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b",
    "SYSTEM_PATH": r"(?i)(?:\\Windows\\System32|\\SysWOW64|\\Start Menu\\Programs\\Startup|%APPDATA%|%TEMP%"
                   r"|\\AppData\\Roaming|\\Windows\\Temp)",
}
# The same patterns without the inline (?i) flag, for rea's search_strings (JavaScript RegExp has no inline flags).
REA_STRING_QUERIES: Dict[str, Tuple[str, bool]] = {
    "URL": (r"\b(?:https?|ftp)://", False),
    "IP": (r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b", True),
    "RUN_KEY": (r"\\CurrentVersion\\(?:Run|RunOnce|RunServices|Policies\\Explorer\\Run)\b", False),
    "SYSTEM_PATH": (r"(?:\\Windows\\System32|\\SysWOW64|\\Start Menu\\Programs\\Startup|%APPDATA%|%TEMP%"
                    r"|\\AppData\\Roaming|\\Windows\\Temp)", False),
}
_COMPILED = {k: re.compile(v) for k, v in STRING_PATTERNS.items()}
_VERSIONISH = re.compile(r"(?i)version|^\d+\.0\.0\.0$")


def api_name(qualified: str) -> str:
    """'KERNEL32.DLL::CreateFileW' -> 'CreateFileW'."""
    return str(qualified).rsplit("::", 1)[-1]


def native_category(qualified: str) -> Optional[str]:
    return _NATIVE_BY_NAME.get(api_name(qualified))


def managed_category(declaring_type: str, method: str) -> Optional[str]:
    for cat, items in MANAGED_APIS.items():
        for typ, name in items:
            if declaring_type == typ and (name == "*" or method == name):
                return cat
    return None


def string_categories(value: str) -> List[str]:
    """Sensitive string groups of one string, in catalog order. Version-like dotted quads are not IPs."""
    out = []
    for cat, rx in _COMPILED.items():
        if rx.search(value or ""):
            if cat == "IP" and _VERSIONISH.search(value):
                continue
            out.append(cat)
    return out


def clip(value, n: int = MAX_STRING_CHARS) -> str:
    text = str(value)
    return text if len(text) <= n else text[:n] + "…"


# ----------------------------------------------------------------------------------------------- selection
def select(candidates: Mapping[str, Mapping[str, object]]) -> List[str]:
    """code-select-v1. candidates: function key -> {"apis": {name: category}, "strings": {value: [categories]}}.

    Signals = distinct sensitive APIs called + distinct sensitive strings referenced. Ranked by signal count, then
    by number of distinct groups, then by key (address), so the same facts always give the same list. Max 8."""
    def score(key):
        c = candidates[key]
        apis, strings = c.get("apis") or {}, c.get("strings") or {}
        groups = set(apis.values()) | {g for gs in strings.values() for g in gs}
        return (-(len(apis) + len(strings)), -len(groups), key)
    keys = [k for k, c in candidates.items() if (c.get("apis") or c.get("strings"))]
    return sorted(keys, key=score)[:MAX_FUNCTIONS]


# ----------------------------------------------------------------------------------------------- chains
CHAIN_TEXT_VI = {
    "C_URL_NETWORK": "Hàm có địa chỉ web (URL) và gọi hàm kết nối mạng.",
    "C_IP_NETWORK": "Hàm có địa chỉ IP viết sẵn và gọi hàm kết nối mạng.",
    "C_RUNKEY_REGWRITE": "Hàm có khóa Run (tự chạy khi Windows khởi động) và gọi hàm ghi registry.",
    "C_RUNKEY_PATH": "Hàm có khóa Run và một đường dẫn thư mục hệ thống/khởi động.",
    "C_PROCESS_INJECTION": "Hàm mở một tiến trình khác, ghi vào bộ nhớ của nó và tạo luồng chạy trong đó.",
    "C_DOWNLOAD_WRITE_RUN": "Hàm gọi hàm mạng, ghi file và chạy chương trình.",
    "C_DYNAMIC_RESOLVE": "Hàm nạp thư viện và tìm địa chỉ hàm lúc chạy (LoadLibrary + GetProcAddress).",
    "C_SERVICE_INSTALL": "Hàm mở trình quản lý dịch vụ và tạo dịch vụ Windows.",
}
# rule -> list of required (kind, group) pairs. kind "api" = an API of that group, "string" = a string of that group.
CHAIN_RULES: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "C_URL_NETWORK": (("string", "URL"), ("api", "NETWORK")),
    "C_IP_NETWORK": (("string", "IP"), ("api", "NETWORK")),
    "C_RUNKEY_REGWRITE": (("string", "RUN_KEY"), ("api", "REGISTRY_WRITE")),
    "C_RUNKEY_PATH": (("string", "RUN_KEY"), ("string", "SYSTEM_PATH")),
    "C_PROCESS_INJECTION": (("api", "PROCESS_OPEN"), ("api", "PROCESS_MEMORY_WRITE"), ("api", "REMOTE_THREAD")),
    "C_DOWNLOAD_WRITE_RUN": (("api", "NETWORK"), ("api", "FILE_WRITE"), ("api", "PROCESS_CREATE")),
    "C_DYNAMIC_RESOLVE": (("api_name", "LoadLibrary"), ("api_name", "GetProcAddress")),
    "C_SERVICE_INSTALL": (("api_name", "OpenSCManager"), ("api_name", "CreateService")),
}
MAX_CHAINS = 24


def _has(req, apis: Mapping[str, str], strings: Mapping[str, Sequence[str]]):
    kind, group = req
    if kind == "api":
        return sorted(n for n, g in apis.items() if g == group)
    if kind == "api_name":
        return sorted(n for n in apis if n.startswith(group) and n[len(group):] in ("", "A", "W", "Ex", "ExA", "ExW"))
    return sorted(v for v, gs in strings.items() if group in gs)


def _api_map(v) -> Dict[str, str]:
    """{name: group} from either the candidate dict or the output list [{"name", "group"}] (review H1)."""
    if isinstance(v, Mapping):
        return dict(v)
    return {str(a["name"]): str(a["group"]) for a in v or [] if isinstance(a, Mapping) and "name" in a}


def _string_map(v) -> Dict[str, List[str]]:
    """{value: [groups]} from either the candidate dict or the output list [{"value", "groups"}] (review H1)."""
    if isinstance(v, Mapping):
        return {k: list(g) for k, g in v.items()}
    return {str(s["value"]): list(s.get("groups") or []) for s in v or [] if isinstance(s, Mapping) and "value" in s}


def chains(functions: Sequence[Mapping[str, object]], callee_apis: Mapping[str, Mapping[str, str]]) -> List[dict]:
    """code-chain-rules-v1 over the selected functions only.

    functions: [{"id", "key", "apis": {name: group}, "strings": {value: [groups]}, "callees": [keys]}]
    callee_apis: function key -> {name: group} for every function rea reported (one level, caller -> callee).
    A chain is found first inside the function itself (scope FUNCTION); otherwise using the function plus the
    sensitive APIs of its direct callees (scope CALLER_CALLEE)."""
    out = []
    for f in functions:
        own_apis = _api_map(f.get("apis"))
        strings = _string_map(f.get("strings"))
        via_apis = dict(own_apis)
        via = {}
        for callee in f.get("callees") or []:
            for name, group in (callee_apis.get(callee) or {}).items():
                if name not in via_apis:
                    via_apis[name] = group
                    via.setdefault(name, callee)
        for rule, reqs in CHAIN_RULES.items():
            hits = [_has(r, own_apis, strings) for r in reqs]
            scope = "FUNCTION"
            if not all(hits):
                hits = [_has(r, via_apis, strings) for r in reqs]
                scope = "CALLER_CALLEE"
                if not all(hits):
                    continue
            used = sorted({x for h in hits for x in h[:3]})
            out.append({"rule_id": rule, "function_id": f["id"], "scope": scope,
                        "evidence": [clip(x, 120) for x in used],
                        "via_callees": sorted({via[x] for x in used if x in via}),
                        "text_vi": CHAIN_TEXT_VI[rule]})
            if len(out) >= MAX_CHAINS:
                return out
    return out


def merge_api(target: Dict[str, str], qualified: str) -> None:
    cat = native_category(qualified)
    if cat:
        target[api_name(qualified)] = cat


def dedupe(items: Iterable[str], limit: int = MAX_LIST) -> List[str]:
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
            if len(out) >= limit:
                break
    return out
