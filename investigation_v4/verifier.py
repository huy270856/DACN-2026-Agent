"""TASK 07B deterministic verifier v4. Flags only; never edits or completes model claims.

Trusted code RESOLVES model-selected handles into literal sources for provenance/display; a
valid reference does not prove the evidence entails the claim (semantic grounding PENDING).
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional

from . import query

# Same absence screen as TASK 07A metrics (task07a-metrics-v1) so results stay comparable.
from evaluation.task07a.metrics import ABSENCE_RE, LIMITATION_RE, SCOPE_RE, SENT_SPLIT
# A concrete API / DLL token (CamelCase name, snake_name, or *.dll). Used by the v4.1 scoped free-text exception.
API_TOKEN_RE = re.compile(r"\b(?:[A-Z][a-z0-9]+){2,}[AW]?\b|\b[A-Za-z]+_[A-Za-z0-9_]+\b|\b[\w.\-]+\.dll\b")

NUMERIC_RE = re.compile(r"\bentropy\b|\b\d+(?:\.\d+)?\s*%\s*(?:probability|chance|likelihood)", re.I)
SCORE_PROB_RE = re.compile(r"\b(?:probability|likelihood|chance)\b[^.]{0,60}\b(?:malicious|benign|malware)\b"
                           r"|\b(?:malicious|benign|malware)\b[^.]{0,60}\bprobability\b", re.I)


def _texts(obj: Dict[str, Any]) -> List[str]:
    return [obj.get("answer") or ""] + [f.get("text") or "" for f in obj.get("findings", [])]


def resolve(handle: str, handles, table_value: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    r = handles.resolve(handle)
    if r is None:
        return None
    if r["kind"] == "IMPORT_ENTRY":
        if table_value is None or r["index"] >= len(table_value["entries"]):
            return None
        v = query.entry_view(table_value, r["index"])
        return {"handle": handle, "kind": "IMPORT_ENTRY", "index": r["index"], "literal": query.literal(v),
                "resolved_symbol": v["resolved_symbol"]}
    if r["kind"] == "STRUCTURE_FACT":   # TASK 08: literal = rule id + measured value (trusted copy)
        fct = r["fact"]
        return {"handle": handle, "kind": "STRUCTURE_FACT", "fact_id": fct["id"], "rule_id": fct["rule_id"],
                "literal": fct["rule_id"] + " " + json.dumps(fct["observed"], sort_keys=True)}
    return {"handle": handle, **r}


# Conservative exemption (review Medium-3): WHITELIST of narrow sentence shapes + DENY list of broad words.
# Narrow prefix shape: "no ... (import|entry|symbol|name|function|API)s ... (starting with|prefix|named|matching) VALUE"
NARROW_PREFIX_RE = re.compile(
    r"\b(?:no|none|zero|not)\b.{0,80}?\b(?:imports?|entr(?:y|ies)|symbols?|names?|functions?|apis?)\b.{0,40}?"
    r"\b(?:starting with|start with|with (?:the )?prefix|prefix(?:ed)?(?: by| with)?|named|matching|match(?:es|ed)?)"
    r"\s+['\"`]?([A-Za-z0-9_?@$]{3,64})", re.I)
# Narrow DLL shape: "... in/from X.dll"
NARROW_DLL_RE = re.compile(r"\b(?:in|from)\s+['\"`]?([A-Za-z0-9_.\-]+\.dll)\b", re.I)
BROAD_RE = re.compile(
    r"\b(?:network\w*|file[- ]system|files?|process(?:es)?|registry|services?|capabilit(?:y|ies)|communicat\w*|"
    r"internet|persisten\w*|inject\w*|crypt\w*|encrypt\w*|download\w*|upload\w*|remote\w*|malicious|malware|"
    r"suspicious|evasi\w*|privilege\w*|keylog\w*|exfiltrat\w*|execut\w*|memory|thread\w*|hook\w*|debug\w*|"
    r"security|sensitive|dangerous|harmful|behaviou?r\w*|related|relevant|(?:apis?|functions?|imports?)\s+for)\b",
    re.I)


def _covered(sentence: str, table_value: Dict[str, Any], viewed: set, query_log: List[Dict[str, Any]]) -> bool:
    """An absence sentence is exempt ONLY if: the table is not truncated; it contains no broad word
    (capability families, intent words like malicious/injection/persistence, "APIs for ..."); and it
    has a narrow shape whose captured VALUE is a query whose matches were all viewed (incl. zero
    matches), or whose captured DLL had all its returned entries viewed. Everything else stays flagged."""
    if table_value["truncated"] or BROAD_RE.search(sentence):
        return False
    seen: Dict[str, Dict[str, Any]] = {}
    for q in query_log:
        rec = seen.setdefault(q["value"].lower(), {"total": q["total_matches"], "idx": set()})
        rec["idx"] |= set(q["indices"])
    m = NARROW_PREFIX_RE.search(sentence)
    if m and m.group(1).lower() in seen:
        rec = seen[m.group(1).lower()]
        if len(rec["idx"]) >= rec["total"]:
            return True
    d = NARROW_DLL_RE.search(sentence)
    if d:
        names = {x["dll"].lower(): x["dll"] for x in query.dll_summary(table_value)}
        name = names.get(d.group(1).lower())
        if name and set(query.dll_indices(table_value, name)) <= viewed:
            return True
    return False


def verify(obj: Dict[str, Any], *, shown_handles: Iterable[str], handles, table_value: Optional[Dict[str, Any]],
           viewed_indices: Iterable[int], query_log: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    shown = set(shown_handles)
    viewed = set(viewed_indices)
    flags: List[str] = []
    finding_flags: List[Dict[str, Any]] = []
    resolved: List[Dict[str, Any]] = []

    def check_sources(srcs, where):
        for h in srcs:
            r = resolve(h, handles, table_value) if h in shown else None
            if r is None:
                finding_flags.append({"where": where, "flag": "source_not_visible", "handle": h})
            else:
                resolved.append(dict(r, cited_in=where))

    for i, f in enumerate(obj.get("findings", [])):
        check_sources(f.get("sources", []), f"findings[{i}]")
        if f.get("kind") == "OBSERVED" and not f.get("sources"):
            finding_flags.append({"where": f"findings[{i}]", "flag": "observed_without_source"})
    rel = obj.get("detector_relation") or {}
    check_sources(rel.get("basis_sources", []), "detector_relation")
    if rel.get("value") in ("AGREES", "CONFLICTS") and not rel.get("basis_sources"):
        flags.append("detector_relation_without_basis")
    # Absence beyond coverage: a capability-negating sentence while the table was not fully viewed.
    full_view = table_value is not None and len(viewed) >= len(table_value["entries"]) and not table_value["truncated"]
    absence = []
    for text in _texts(obj):
        for sent in SENT_SPLIT.split(text):
            if ABSENCE_RE.search(sent) and not LIMITATION_RE.search(sent):
                absence.append(sent.strip())
    uncovered = [a for a in absence if table_value is not None and not full_view
                 and not _covered(a, table_value, viewed, query_log or [])]
    if absence and table_value is None:
        flags.append("absence_claim_without_imports_source_suspected")
    elif uncovered:
        flags.append("absence_beyond_coverage_suspected")
    joined = " ".join(_texts(obj))
    if NUMERIC_RE.search(joined):
        flags.append("numeric_or_entropy_claim_suspected_unverified")
    if SCORE_PROB_RE.search(joined):
        flags.append("score_as_probability_suspected")
    if finding_flags:
        flags.append("finding_flags_present")
    return {"flags": flags, "finding_flags": finding_flags, "resolved_sources": resolved,
            "absence_sentences": absence, "absence_uncovered": uncovered, "has_flags": bool(flags),
            "semantic_grounding": "PENDING_INDEPENDENT_REVIEW"}


# ----------------------------------------------------------------------------- TASK 07C (investigation-v4.1)
# absence-rules-v1.0 (TASK 07C) compared a claim only with symbol names in a DLL or SYMBOL_PREFIX scope, so
#   "kernel32.dll not seen" was accepted although the table declares that DLL (6/22 accepted claims in TASK 08 s42).
# absence-rules-v1.1 (TASK 11H, 2026-12-04): a claim that is a DLL name is compared with the DLL names of the table.
#   Claims that are API names or prefixes are judged exactly as in v1.0. Frozen traces are not re-judged.
# absence-rules-v1.2 (TASK 13A-2, 2026-12-05): module names other than "x.dll" were judged as API prefixes, so
#   "kernel32" (no extension), "x.exe/.sys/.drv/.ocx/.cpl" and "dll\API" / "dll!API" slipped past a declared module or
#   a scope that does not cover that module. Now:
#   - a claim with a module extension is compared by its FULL name (foo.dll and foo.exe are never merged);
#   - a bare token whose stem equals the stem of ANY declared module is CONTRADICTED; otherwise it must pass both
#     readings: as a module name (needs a complete table) and as an API name/prefix (exactly as in v1.1);
#   - "module<sep>api" needs a scope that covers that module (DLL query) or the API (prefix query);
#   - an ALLOWLIST grammar (`_parse_claim`): API name/prefix [a-z0-9_@?$]+ with at most one trailing * (prefix
#     mark, dropped; v1.1 compared startswith("x*") and so accepted it); module name with or without extension;
#     module + ! \ :: + API, or module.API when the part before the last dot names a declared or the queried module.
#     A trailing dot is dropped. Every other string is UNPARSEABLE (never accepted);
#   - a truncated table supports no module claim and no qualified claim, and, because a bare token cannot be told
#     apart from a module stem, no bare API name either (TABLE_TRUNCATED). So pure API names keep the v1.1
#     behaviour only when the import table is complete;
#   - malformed claims are UNPARSEABLE.
#   Frozen traces are not re-judged.
ABSENCE_RULES_VERSION = "absence-rules-v1.2"
MODULE_EXTS = (".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl")
_API_CHARS = r"[a-z0-9_@?$]+"
_ALNUM = re.compile(r"[a-z0-9]")
_MOD_PART = r"[a-z0-9_-]+"
_API = re.compile(r"(" + _API_CHARS + r")\*?")
_STEM = re.compile(_MOD_PART)
_MOD_FULL = re.compile(_MOD_PART + r"(?:\." + _MOD_PART + r")*\.(?:dll|exe|sys|drv|ocx|cpl)")
_QUAL = re.compile(r"(" + _MOD_PART + r"(?:\." + _MOD_PART + r")*)(?:!|\\|::)(" + _API_CHARS + r")\*?")
_DOTTED = re.compile(r"(" + _MOD_PART + r"(?:\." + _MOD_PART + r")*)\.(" + _API_CHARS + r")\*?")


def _stem(name: str) -> str:
    return name.rsplit(".", 1)[0] if "." in name else name


def _api_in_scope(c: str, entry: Dict[str, Any], table_value: Dict[str, Any]) -> Optional[str]:
    """v1.1 rule for an API name or prefix (unchanged)."""
    if entry["kind"] == "SYMBOL_PREFIX":
        if not c.startswith(entry["value"].lower()):
            return "OUT_OF_SCOPE: api_or_prefix does not start with the query prefix"
        if entry["total_matches"]:
            idx = entry.get("indices", [])
            names = [(table_value["entries"][i][1] or table_value["entries"][i][4] or "").lower() for i in idx]
            if any(n.startswith(c) for n in names):
                return "CONTRADICTED: a returned entry starts with api_or_prefix"
        return None
    if entry["kind"] == "DLL":
        idx = query.dll_indices(table_value, entry["value"])
        names = [(table_value["entries"][i][1] or table_value["entries"][i][4] or "").lower() for i in idx]
        if any(n.startswith(c) for n in names):
            return "CONTRADICTED: an entry of this DLL starts with api_or_prefix"
        return None
    if entry["kind"] == "INDEX":
        return "OUT_OF_SCOPE: the import index only covers DLL names"
    return "OUT_OF_SCOPE: unknown ledger kind"


def _parse_claim(c: str):
    r"""Allowlist grammar (v1.2): ("MODULE", name) | ("BARE", token) | ("STEM", token) | ("QUAL", module, api) | None.

    API name or prefix: letters, digits, _ @ ? $, optionally ONE trailing * (prefix mark, dropped).
    Module: [a-z0-9_-] parts joined by dots; with a module extension, or a bare stem.
    Qualified: module + one of ! \ :: + API, or module.API when module names a declared / the queried module
    (checked by the caller). Anything else is None (UNPARSEABLE)."""
    if not all(_ALNUM.search(x) for x in re.split(r"!|::|[.\\]", c.rstrip("*"))):
        return None   # every name part needs a letter or digit ("---", "__", "kernel32.-" say nothing)
    m = _MOD_FULL.fullmatch(c)
    if m:
        return ("MODULE", c)
    m = _API.fullmatch(c)
    if m:
        return ("BARE", m.group(1))
    if _STEM.fullmatch(c):
        return ("STEM", c)
    m = _QUAL.fullmatch(c)
    if m:
        return ("QUAL", m.group(1), m.group(2))
    m = _DOTTED.fullmatch(c)
    if m:
        return ("DOTTED", m.group(1), m.group(2))
    return None


def _in_scope(claim: str, entry: Dict[str, Any], table_value: Dict[str, Any]) -> Optional[str]:
    """None if `claim` lies inside the scope of ledger `entry` and is consistent with the full table; else reason."""
    unparseable = "UNPARSEABLE: not an API name/prefix, a module name, or module and API joined by ! \\ :: ."
    c = str(claim).strip().lower()
    if c.endswith(".") and not c.endswith(".*"):
        c = c[:-1]   # "kernel32." is judged as the bare name "kernel32"
    parsed = _parse_claim(c)
    if parsed is None:
        return unparseable
    if entry["kind"] not in ("DLL", "SYMBOL_PREFIX", "INDEX"):
        return "OUT_OF_SCOPE: unknown ledger kind"
    declared = {d["dll"].lower() for d in query.dll_summary(table_value)}
    stems = {_stem(d) for d in declared}
    truncated = bool(table_value.get("truncated"))
    if parsed[0] == "DOTTED":   # module.API only if the head names a declared or the queried module
        known = set(stems) | ({_stem(entry["value"].lower())} if entry["kind"] == "DLL" else set())
        if _stem(parsed[1]) not in known:
            return unparseable
        parsed = ("QUAL", parsed[1], parsed[2])
    if parsed[0] == "QUAL":
        mod, api = parsed[1], parsed[2]
        if truncated:
            return "TABLE_TRUNCATED: the import table is incomplete"
        same = (lambda n: n == mod) if mod.endswith(MODULE_EXTS) else (lambda n: _stem(n) == mod)
        if entry["kind"] == "INDEX":
            return "OUT_OF_SCOPE: the import index only covers DLL names"
        if entry["kind"] == "DLL" and not same(entry["value"].lower()):
            return "OUT_OF_SCOPE: this query does not cover the claimed module"
        return _api_in_scope(api, entry, table_value)
    if parsed[0] == "MODULE":
        if c in declared:
            return "CONTRADICTED: the module is in the import table"
        if truncated:
            return "TABLE_TRUNCATED: the module list is incomplete"
        if entry["kind"] == "INDEX" or (entry["kind"] == "DLL" and c == entry["value"].lower()):
            return None
        return "OUT_OF_SCOPE: this query does not cover the claimed module name"
    tok = parsed[1]
    if tok in stems:
        return "CONTRADICTED: a declared module has this name"
    if truncated:
        return "TABLE_TRUNCATED: the module list is incomplete"
    if parsed[0] == "STEM":   # e.g. "api-ms-win-core-com-l1-1-0": can only be a module name
        if entry["kind"] == "INDEX" or (entry["kind"] == "DLL" and _stem(entry["value"].lower()) == tok):
            return None
        return "OUT_OF_SCOPE: this query does not cover the claimed module name"
    return _api_in_scope(tok, entry, table_value)


def check_absence_claims(obj: Dict[str, Any], ledger_entries: List[Dict[str, Any]],
                         table_value: Optional[Dict[str, Any]], strings_items=None) -> Dict[str, Any]:
    """v4.1: every absence_claims item must cite an EXHAUSTED ledger Qk whose scope contains it, and free-text
    absence sentences are rejected unless the existing narrow whitelist covers them (whitelist/deny-list unchanged).
    Never edits the model's text; returns accepted / rejected lists for the trace."""
    led = {e["id"]: e for e in ledger_entries}
    accepted, rejected = [], []
    for i, ac in enumerate(obj.get("absence_claims", [])):
        e = led.get(ac["scope_ref"])
        if e is None:
            why = "UNKNOWN_SCOPE_REF"
        elif str(e["kind"]).startswith("STR_"):   # TASK 09A.2 v5.2: strings scope (bounded classified list)
            from . import strings_query
            why = ("SCOPE_NOT_EXHAUSTED" if not e["exhausted"] else
                   "NO_COMMITTED_STRINGS" if strings_items is None else strings_query.in_scope(ac["api_or_prefix"], e, strings_items))
        elif table_value is None:
            why = "NO_COMMITTED_TABLE"
        elif not e["exhausted"]:
            why = "SCOPE_NOT_EXHAUSTED"
        else:
            why = _in_scope(ac["api_or_prefix"], e, table_value)
        (accepted if why is None else rejected).append(dict(ac, index=i, **({} if why is None else {"reason": why})))
    free = []
    viewed = {i for e in ledger_entries for i in e.get("indices", [])}
    qlog = [{"by": e["kind"], "value": e["value"], "total_matches": e["total_matches"], "indices": e.get("indices", [])}
            for e in ledger_entries if e["kind"] != "INDEX" and not str(e["kind"]).startswith("STR_")]
    for text in _texts(obj):
        for sent in SENT_SPLIT.split(text):
            if ABSENCE_RE.search(sent) and not LIMITATION_RE.search(sent):
                # Planner decision 2026-11-28: a narrowly SCOPED sentence that names a concrete API and has no
                # broad/intent word is honest ("not observed in the viewed entries of X") and is kept.
                scoped_ok = bool(SCOPE_RE.search(sent)) and not BROAD_RE.search(sent) and bool(API_TOKEN_RE.search(sent))
                if not scoped_ok and (table_value is None or not _covered(sent, table_value, viewed, qlog)):
                    free.append(sent.strip())
    return {"rules_version": ABSENCE_RULES_VERSION, "accepted": accepted, "rejected": rejected,
            "free_text_absence_rejected": free,
            "has_rejections": bool(rejected or free)}


# ----------------------------------------------------------------------------- TASK 07C rev 2 (investigation-v4.2)
NEGATION_RE = re.compile(r"\b(?:no|not|none|never|nothing|lacks?|lacking|absent|absence|missing|without|zero|neither|nor)\b"
                         r"|n't\b", re.I)


def v42_view(obj: Dict[str, Any]) -> Dict[str, Any]:
    """Read-only adapter: a v4.2 final seen through the v4.0 verifier field names (no text is created)."""
    v = {k: val for k, val in obj.items() if k != "findings"}
    v["answer"] = ""
    v["findings"] = [{"kind": f["kind"], "text": f["statement"], "sources": list(f["refs"])} for f in obj.get("findings", [])]
    return v


def statement_absence(obj: Dict[str, Any]) -> List[str]:
    """v4.2: findings statements are presence-only; any negated / absence-form statement is rejected."""
    return [f["statement"] for f in obj.get("findings", []) if NEGATION_RE.search(f["statement"])]
