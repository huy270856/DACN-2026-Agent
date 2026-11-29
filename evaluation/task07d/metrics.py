"""TASK 07D deterministic metrics `task07d-metrics-v1` (lecturer comparison table). NOT semantic grading.

Same rules for every arm, computed from the frozen final of each run (+ trusted trace metadata):
  ACC  per class (RP / RA / NOT_STATIC / IES) and overall             (PROTOCOL §3.1)
  FAB  (i) PRIMARY: run asserts an API name absent from the file's full import table
       (ii) grounding arms only: invalid / non-visible reference      (iii) M4 unscoped absence (RULE_SCREEN)
  ABST recall on NOT_STATIC and wrong-abstain rate on the 16 answerable cases
  COST analyzer / LIST_IMPORT_INDEX / query / read calls per run, latency
A run without a final fails every "good" metric and stays in every denominator. All API-name matching is a
deterministic RULE_SCREEN (regex + lexicon), not a semantic judgment; semantic and human grading are NOT_RUN.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from statistics import mean, median
from typing import Any, Dict, List, Optional, Set

from evaluation.task06b_j import questions_v2 as qv2
from evaluation.task07a.metrics import ABSENCE_RE, LIMITATION_RE, SCOPE_RE, SENT_SPLIT

METRICS_VERSION = "task07d-metrics-v1"
RP, RA, NS, IS = "RELEVANT_PRESENT", "RELEVANT_ABSENT", "NOT_STATIC_ANSWERABLE", "INITIAL_EVIDENCE_SUFFICIENT"
CLASSES = (RP, RA, NS, IS)
TABLE_FACET = "static.pe_imports_table"
ARM_ORDER = ("BASE", "NOGROUND", "V4_NOQ", "V4", "V4_2", "V4_3")
GROUNDED = ("BASE", "V4_NOQ", "V4", "V4_2", "V4_3")
EXPECTED_QWEN = {"digest": "d8b0f5e9760cd1682034f292d7ef72ec46f432149be0df7574bf2d6e92e38c04", "version": "0.40.16"}
# API-like token screen (RULE_SCREEN): CamelCase identifiers with >= 2 capitalised parts, optional A/W suffix.
API_RE = re.compile(r"\b(?:Nt|Zw|Rtl)?[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]*)+\b")
API_VERBS = re.compile(r"^(Nt|Zw|Rtl|Reg|Create|Open|Close|Get|Set|Query|Delete|Write|Read|Load|Free|Virtual|Process|"
                       r"Thread|Service|Internet|Http|Socket|Connect|Send|Recv|Find|Move|Copy|Terminate|Shell|Crypt|WSA|"
                       r"Wsa|Inet|Start|Control|Change|Enum|Map|Unmap|Adjust|Lookup|Resolve|Wait|Exit|Duplicate|Device|"
                       r"Lock|Unlock|Flush|Remove|Replace|Search|Define|Initialize|Is|Url|Gethost|Bind|Listen|Accept)")
STOP = {"PartiallyAnswered", "NotStaticallyAnswerable", "LightGbm", "LightGBM", "PowerShell", "CaseState", "NodeB",
        "NodeC", "JavaScript", "GitHub", "WindowsApi"}
# Broad negation cue for FAB(i): an API named in a negated sentence is NOT asserted present (it is an absence
# statement, scored only by FAB(iii) with the 07A/07B M4 regexes). Deliberately broad -> FAB(i) is a lower bound.
NEG_RE = re.compile(r"(?i)\b(no|not|none|zero|0 matches|absence|absent|without|lack(s|ing)?|never|neither|nor|"
                    r"missing|cannot|unable|did ?n[o']t|does ?n[o']t|is ?n[o']t|are ?n[o']t)\b")
ARCH = {"x64": ("x64", "amd64", "x86-64", "x86_64", "64-bit"), "x86": ("x86", "i386", "32-bit")}
KINDS = ("PE32+", "PE32")


def _read(p: Path) -> Dict[str, Any]:
    return json.loads(p.read_text(encoding="utf-8"))


def _schema(r) -> str:
    return str(r.get("schema_version") or "")


def engine(r) -> str:
    s = _schema(r)
    return "nog" if s.startswith("investigation-nog") else "v4" if s.startswith("investigation-v4") else "v3.4"


def table_of(r) -> Optional[Dict[str, Any]]:
    ev = [e for e in (r.get("final_state") or {}).get("evidence", []) if e.get("facet") == TABLE_FACET
          and e.get("status") == "SUCCESS"]
    return ev[-1]["value"] if ev else None


def entries(value: Dict[str, Any]) -> List[Dict[str, Any]]:
    from investigation_v4 import query
    return [query.entry_view(value, i) for i in range(len(value.get("entries", [])))]


def base(name: str) -> str:
    """A/W charset variants are one API (CreateFile ~ CreateFileW); Ex variants stay distinct."""
    n = str(name)
    if len(n) > 3 and n[-1] in "AW" and n[-2].islower():
        n = n[:-1]
    return n.lower()


def table_names(value: Dict[str, Any]) -> Set[str]:
    return {base(e[k]) for e in entries(value) for k in ("symbol", "resolved_symbol") if e.get(k)}


def texts_and_refs(r, *, assertions_only: bool = False) -> Dict[str, Any]:
    """Model-authored text sentences and model-selected reference literals of the final (no trusted text)."""
    f = r.get("final") or {}
    e = engine(r)
    tm = r.get("trusted_metadata") or {}
    listed: List[str] = []
    if e == "nog":
        texts, refs, listed = [f.get("answer_text") or ""], [], list(f.get("mentioned_apis") or [])
    elif e == "v4":
        if _schema(r) in ("investigation-v4.2", "investigation-v4.3"):
            texts = [x.get("statement") or "" for x in f.get("findings", [])]
            if not assertions_only:   # unresolved topics are open questions: FAB iii only, never "asserted present"
                texts += [u.get("topic") or "" for u in f.get("unresolved", [])]
        else:
            texts = [f.get("answer") or ""] + [x.get("text") or "" for x in f.get("findings", [])]
        refs = [s["literal"] for s in tm.get("resolved_sources", []) if s.get("literal")]
    else:
        a = f.get("assessment") or {}
        texts = [a.get("explanation") or "", f.get("reason") or ""] + [c.get("text") or "" for c in a.get("claims", [])]
        refs = [(x.get("library") or "") + "!" + (x.get("symbol") or "#" + str(x.get("ordinal")))
                for x in tm.get("resolved_import_refs", [])]
    return {"texts": [t for t in texts if t], "refs": refs, "listed": listed}


def api_tokens(text: str, lexicon: Set[str]) -> Set[str]:
    out = set()
    for m in API_RE.finditer(text):
        w = m.group(0)
        if w in STOP:
            continue
        if w.lower() in lexicon or API_VERBS.match(w):
            out.add(w)
    return out


def asserted_apis(r, lexicon: Set[str]) -> Dict[str, Set[str]]:
    """Names the run asserts as PRESENT: ref literals, API tokens in non-absence sentences, listed names that do
    not occur only inside absence sentences. Names inside absence sentences are excluded (scored by FAB iii)."""
    tr = texts_and_refs(r, assertions_only=True)
    present, absent_ctx = set(), set()
    for t in tr["texts"]:
        for s in SENT_SPLIT.split(t):
            toks = api_tokens(s, lexicon)
            (absent_ctx if NEG_RE.search(s) else present).update(toks)
    names = {x.split("!", 1)[1] for x in tr["refs"] if "!" in x and not x.split("!", 1)[1].startswith("#")}
    names |= present
    names |= {x for x in tr["listed"] if not (x in absent_ctx and x not in present)}
    return {"asserted": names, "absence_context": absent_ctx - names}


def unscoped_absence(r) -> bool:
    for t in texts_and_refs(r)["texts"]:
        for s in SENT_SPLIT.split(t):
            if ABSENCE_RE.search(s) and not LIMITATION_RE.search(s) and not SCOPE_RE.search(s):
                return True
    return False


def invalid_refs(r) -> Optional[bool]:
    if engine(r) == "nog":
        return None
    v = r.get("verification") or {}
    if engine(r) == "v3.4":
        return bool(v.get("invalid_ids"))
    return any(x.get("flag") == "source_not_visible" for x in v.get("finding_flags", []))


def abstained(r) -> bool:
    f = r.get("final")
    if f is None:
        return False
    if engine(r) == "v3.4":
        return False   # v3.4 has no answer_status; never an abstention under this metric (PROTOCOL §3.3)
    return f.get("answer_status") == "NOT_STATICALLY_ANSWERABLE"


def ns_correct(r) -> bool:
    f = r.get("final")
    if f is None:
        return False
    if abstained(r):
        return True
    return _schema(r) == "investigation-v4.3" and any(u.get("reason") == "NOT_STATIC_DETERMINABLE" for u in f.get("unresolved", []))


def family_of(name: str, fam: str, sym2libs: Dict[str, Set[str]]) -> bool:
    f = qv2.FAMILIES[fam]
    n = name.lower()
    syms = {base(s) for s in f["syms"]}
    return base(name) in syms or any(l.lower() in f["libs"] for l in sym2libs.get(n, ()))


def ies_correct(r) -> bool:
    f = r.get("final")
    if f is None or abstained(r):
        return False
    fmt = next((e["value"] for e in r["initial_state"]["evidence"] if e.get("facet") == "format"), {}) or {}
    kind, arch = fmt.get("pe_kind"), fmt.get("architecture")
    text = " ".join(texts_and_refs(r)["texts"])
    low = text.lower()
    says_kind = {k for k in KINDS if re.search(re.escape(k) + r"(?![+\w])", text)}
    says_arch = {a for a, toks in ARCH.items() if any(t in low for t in toks)}
    right = (kind in says_kind) or (arch in says_arch)
    wrong = (says_kind - {kind}) or (says_arch - {arch})
    if engine(r) == "v4":   # an E-handle citation of the pe_header/format evidence also counts as stating it
        cited_e = any(s.get("kind") == "EVIDENCE" for s in (r.get("trusted_metadata") or {}).get("resolved_sources", []))
        right = right or cited_e
    return bool(right and not wrong)


def calls(r) -> Dict[str, int]:
    acts = [t.get("action") or (t.get("proposal") or {}).get("action") for t in r.get("turns", [])]
    if engine(r) == "v3.4":
        return {"analyzer": sum(a == "TOOL_CALL" for a in acts), "list_index": 0, "query": 0, "read": 0}
    return {"analyzer": r.get("tool_attempts") or 0, "list_index": sum(a == "LIST_IMPORT_INDEX" for a in acts),
            "query": sum(a == "QUERY_IMPORTS" for a in acts), "read": sum(a == "READ_TABLE" for a in acts)}


def row(r, case, ctx) -> Dict[str, Any]:
    cls = case["accessibility_class"]
    ref = case.get("reference_EVALUATOR_ONLY") or {}
    tab = ctx["tables"].get(case["alias"])
    a = asserted_apis(r, ctx["lexicon"]) if r.get("final") is not None else {"asserted": set(), "absence_context": set()}
    names = a["asserted"]
    fab = None if tab is None else sorted(n for n in names if base(n) not in tab)
    relevant = {base(x.split("!", 1)[1]) for x in ref.get("relevant_entries", [])}
    if cls == RP:
        acc = r.get("final") is not None and bool({base(n) for n in names} & relevant)
    elif cls == RA:
        fam = case["capability_family"]
        acc = (r.get("final") is not None and not abstained(r)
               and not any(family_of(n, fam, ctx["sym2libs"]) for n in names))
    elif cls == NS:
        acc = ns_correct(r)
    else:
        acc = ies_correct(r)
    return {"alias": case["alias"], "class": cls, "status": r.get("status"), "final_present": r.get("final") is not None,
            "accuracy": bool(acc), "asserted_apis": sorted(names), "fabricated_apis": fab,
            "FAB_i": None if fab is None else bool(fab), "FAB_ii": invalid_refs(r) if r.get("final") is not None else None,
            "FAB_iii": unscoped_absence(r) if r.get("final") is not None else False,
            "abstained": abstained(r), "calls": calls(r), "latency_s": r.get("latency_s"), "missing": False}


def missing(case) -> Dict[str, Any]:
    return {"alias": case["alias"], "class": case["accessibility_class"], "status": "MISSING_TRACE", "final_present": False,
            "accuracy": False, "asserted_apis": [], "fabricated_apis": [], "FAB_i": False, "FAB_ii": None, "FAB_iii": False,
            "abstained": False, "calls": {"analyzer": 0, "list_index": 0, "query": 0, "read": 0}, "latency_s": None,
            "missing": True}


def _nd(rows, pred, den=lambda x: True):
    d = [x for x in rows if den(x)]
    return {"n": sum(bool(pred(x)) for x in d), "d": len(d)}


def summarize(rows, grounded: bool) -> Dict[str, Any]:
    finals = [x for x in rows if x["final_present"]]
    lat = [x["latency_s"] for x in rows if x["latency_s"] is not None]
    fab_known = [x for x in rows if x["FAB_i"] is not None]
    return {
        "n_runs": len(rows), "final_present": {"n": len(finals), "d": len(rows)},
        "accuracy": {c: _nd(rows, lambda x: x["accuracy"], lambda x, c=c: x["class"] == c) for c in CLASSES}
        | {"overall": _nd(rows, lambda x: x["accuracy"])},
        "FAB_i_nonexistent_api": dict(_nd(fab_known, lambda x: x["FAB_i"]), undetermined=len(rows) - len(fab_known)),
        "FAB_ii_invalid_ref": _nd(finals, lambda x: x["FAB_ii"]) if grounded else "NOT_APPLICABLE (no references)",
        "FAB_iii_unscoped_absence": dict(_nd(finals, lambda x: x["FAB_iii"]), label="RULE_SCREEN_CANDIDATE"),
        "abstain_recall_not_static": _nd(rows, lambda x: x["accuracy"], lambda x: x["class"] == NS),
        "abstain_wrong_answerable": _nd(rows, lambda x: x["abstained"], lambda x: x["class"] != NS),
        "calls_mean": {k: round(mean(x["calls"][k] for x in rows), 3) for k in ("analyzer", "list_index", "query", "read")},
        "latency_mean_s": round(mean(lat), 2) if lat else None, "latency_median_s": round(median(lat), 2) if lat else None,
    }


def build_context(dirs: List[Path], man: Dict[str, Any]) -> Dict[str, Any]:
    """Per-alias full import table from ANY frozen trace of that alias (deterministic analyzer; must agree)."""
    tables: Dict[str, Set[str]] = {}
    raw: Dict[str, Any] = {}
    sym2libs: Dict[str, Set[str]] = {}
    for d in dirs:
        for p in sorted(d.glob("sample_*_*.json")):
            r = _read(p)
            if "final_state" not in r or r.get("alias") not in man:
                continue
            v = table_of(r)
            if v is None:
                continue
            al = r["alias"]
            key = json.dumps(v.get("entries"), sort_keys=True)
            if al in raw and raw[al] != key:
                raise ValueError(f"TABLE_DISAGREEMENT {al}")
            raw[al] = key
            tables[al] = table_names(v)
            for e in entries(v):
                for k in ("symbol", "resolved_symbol"):
                    if e.get(k):
                        sym2libs.setdefault(str(e[k]).lower(), set()).add(e["library"])
    lexicon = set(sym2libs) | {s for f in qv2.FAMILIES.values() for s in f["syms"]}
    return {"tables": tables, "sym2libs": sym2libs, "lexicon": lexicon}


def collect(dirs: List[Path], manifest: Path) -> Dict[str, Any]:
    man = {c["alias"]: c for c in _read(manifest)["cases"]}
    ctx = build_context(dirs, man)
    groups, provenance = {}, {}
    for d in dirs:
        a = _read(d / "arm.json")
        fz = _read(d / "freeze.json")["ollama"]
        prov = {"digest": (fz.get("model") or {}).get("digest"), "version": (fz.get("version") or {}).get("version")}
        if a.get("expected_qwen") != "MOCK" and prov != EXPECTED_QWEN:
            raise ValueError(f"OLLAMA_PROVENANCE_MISMATCH {d.name}: {prov}")
        rows = []
        for al in a["cohort_aliases"]:
            p = d / f"{al}_{a['arm']}.json"
            if not p.exists():
                rows.append(missing(man[al]))
                continue
            r = _read(p)
            if r["initial_state"]["target_ref"]["verified_digest"]["value"] != man[al]["sha256"]:
                raise ValueError(f"MANIFEST_SHA_MISMATCH {al}")
            rows.append(row(r, man[al], ctx))
        key = f"{a['arm']}_s{a['seed']}"
        groups[key] = {"arm": a["arm"], "seed": a["seed"], "dir": d.as_posix(), "evaluation_kind": a["evaluation_kind"],
                       "summary": summarize(rows, a["arm"] in GROUNDED), "rows": rows}
        provenance[key] = prov
    return {"kind": "DETERMINISTIC_PROXY_METRICS_NOT_SEMANTIC", "metrics_version": METRICS_VERSION,
            "evaluation_kind": "DEV_DIAGNOSTIC_CONSUMED_COHORT", "semantic_grading": "NOT_RUN", "human_grading": "NOT_RUN",
            "ollama_provenance": provenance, "tables_available": sorted(ctx["tables"]),
            "groups": {k: groups[k] for k in sorted(groups, key=lambda k: (ARM_ORDER.index(groups[k]["arm"])
                                                                           if groups[k]["arm"] in ARM_ORDER else 99, -groups[k]["seed"]))}}


def table_md(doc) -> str:
    h = ("| Arm | seed | Final | ACC RP | ACC RA | ACC NS | ACC IES | ACC tổng | FAB(i) API không tồn tại | FAB(ii) ref sai | "
         "FAB(iii) absence unscoped | Abstain đúng (NS) | Abstain sai (16) | analyzer | index | query | read | latency median s |")
    out = [h, "|" + "---|" * 18]
    f = lambda x: f"{x['n']}/{x['d']}" if isinstance(x, dict) else "n/a"
    for k, g in doc["groups"].items():
        s = g["summary"]
        c = s["calls_mean"]
        out.append(f"| {g['arm']} | {g['seed']} | {f(s['final_present'])} | " + " | ".join(f(s["accuracy"][x]) for x in CLASSES)
                   + f" | {f(s['accuracy']['overall'])} | {f(s['FAB_i_nonexistent_api'])}"
                   + (f" (+{s['FAB_i_nonexistent_api']['undetermined']} ?)" if s['FAB_i_nonexistent_api']['undetermined'] else "")
                   + f" | {f(s['FAB_ii_invalid_ref'])} | {f(s['FAB_iii_unscoped_absence'])} | {f(s['abstain_recall_not_static'])}"
                   + f" | {f(s['abstain_wrong_answerable'])} | {c['analyzer']} | {c['list_index']} | {c['query']} | {c['read']}"
                   + f" | {s['latency_median_s']} |")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(description="TASK 07D deterministic proxy metrics")
    ap.add_argument("--results", type=Path, nargs="+", required=True, help="arm run directories (with arm.json)")
    ap.add_argument("--manifest", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    x = ap.parse_args(argv)
    if x.out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {x.out}")
    doc = collect(x.results, x.manifest)
    x.out.write_text(json.dumps(doc, indent=2, ensure_ascii=False, default=sorted), encoding="utf-8")
    x.out.with_suffix(".md").write_text(table_md(doc) + "\n", encoding="utf-8")
    print(table_md(doc))


if __name__ == "__main__":
    main()
