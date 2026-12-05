"""TASK 11H: build the offline grading forms of the human pilot (see PROTOCOL.md). No LLM is called.

  python -m evaluation.task11h.build --out D:/dacn_task11h     four HTML files + HUONG_DAN.html (outside Git) and build_report.json
  python -m evaluation.task11h.build --out ... --freeze        also writes evaluation/task11h/FREEZE.json (write-once)

Sources: frozen TASK 08 traces (read only) and the local EMBER records, SHA-checked against the cohort manifest. The raw
evidence of every case is rebuilt with the TASK 08 analyzers; where the trace holds it, it must be identical.
Dossier B = facts of the deterministic rules. Dossier C = what the SLM wrote, verbatim, minus the sentences that the
(fixed) verifier rejects. The forms hold no label, bucket, family, detector score, SHA-256, alias or local path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from evaluation.task08 import cohort
from investigation_v4 import feature_record, imports_table_record_adapter as imports_adapter, query, structure_adapter, verifier

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
COHORT = ROOT / "evaluation/task08/cohort_v1"
TRACES = ROOT / "evaluation/task08/results/frozen/AGENT_s42"
SMOKE = ROOT / "evaluation/task08/results/dev_smoke_1"          # the only DEV_SMOKE run that exists
PRACTICE = ("smoke_0001", "smoke_0004")
GRADERS = ("G1", "G2", "G3", "G4")
VERSION = "task11h-pilot-v1"
RNG_SEED = 20261204
MASK = "[đã che]"
FROZEN_FILES = ("PROTOCOL.md", "build.py", "analyze.py", "form.html", "guide.html")
RELATION = {"AGREES": "Bằng chứng tĩnh phù hợp với cảnh báo của detector.",
            "CONFLICTS": "Bằng chứng tĩnh mâu thuẫn với cảnh báo của detector.",
            "NOT_INFORMATIVE": "Bằng chứng tĩnh không cho thêm thông tin về cảnh báo của detector."}
REASON = {"NOT_STATIC_DETERMINABLE": "không xác định được bằng phân tích tĩnh", "NOT_COVERED": "chưa được xem",
          "INSUFFICIENT_EVIDENCE": "chưa đủ bằng chứng"}
FACET = {"static.pe_structure": "Cấu trúc PE", "static.pe_imports_table": "Bảng import", "pe_header": "Nhận dạng PE header",
         "format": "Định dạng", "static.pe_malware_prediction": "Cảnh báo của detector"}


def read(path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def sha(data) -> str:
    return hashlib.sha256(data if isinstance(data, bytes) else Path(data).read_bytes()).hexdigest()


def reference() -> Dict[str, Dict[str, Any]]:
    """Evaluator-only: used to balance the assignment, to scan the forms and to analyse. Never written into a form."""
    return {c["alias"]: c for c in read(COHORT / "EVALUATOR_ONLY/reference.json")["cases"]}


def aliases() -> List[str]:
    """Every alert of the cohort (TP and FP), no selection."""
    return sorted(a for a, r in reference().items() if a.startswith("sample_") and r["bucket"] in ("TP", "FP"))


# ---------------------------------------------------------------- evidence

def evidence(alias: str, trace: Dict[str, Any], record: bytes) -> Dict[str, Any]:
    """Raw evidence of one case, the same for B and C. Says what had to be rebuilt because the SLM never ran the analyzer."""
    stored = {e["facet"]: e["value"] for e in trace["final_state"]["evidence"] if e["status"] == "SUCCESS"}
    structure = structure_adapter.build(record, feature_record.FORMAT)
    try:
        table, why = imports_adapter.inspect_bytes(record), None
    except ValueError as exc:
        table, why = None, str(exc)
    both = (("static.pe_structure", structure), ("static.pe_imports_table", table))
    for facet, value in both:
        if facet in stored and stored[facet] != value:
            raise ValueError(f"REBUILT_EVIDENCE_DIFFERS {alias} {facet}")
    return {"structure": structure, "table": table, "table_error": why,
            "rebuilt": [f for f, v in both if f not in stored and v is not None]}


def observed(value: Dict[str, Any]) -> str:
    return "; ".join(f"{k}: {', '.join(map(str, v)) if isinstance(v, list) else json.dumps(v, ensure_ascii=False)}"
                     for k, v in value.items())


def fact_rows(structure) -> List[Dict[str, str]]:
    return [{"id": f["id"], "rule": f["rule_id"], "text": f["description"], "observed": observed(f["observed"])}
            for f in structure["facts"]]


def raw_view(ev: Dict[str, Any]) -> Dict[str, Any]:
    p, t = ev["structure"]["profile"], ev["table"]

    def yes(x):
        return "có" if x else "không"
    profile = [["Số section", p["section_count"]], ["Section chứa điểm vào", p["entry_section"]], ["Số DLL khai báo", p["dll_count"]],
               ["Số hàm import", p["function_count"]], ["Số hàm export", p["export_count"]], ["Kích thước file (byte)", p["size"]],
               ["Kích thước ảo (byte)", p["vsize"]], ["Có chữ ký Authenticode", yes(p["has_signature"])], ["Có TLS", yes(p["has_tls"])],
               ["Có thông tin debug", yes(p["has_debug"])], ["Có resource", yes(p["has_resources"])],
               ["Có relocation", yes(p["has_relocations"])], ["Kiến trúc", p["machine"]], ["Subsystem", p["subsystem"]]]
    out = {"profile": [[a, str(b)] for a, b in profile], "facts": fact_rows(ev["structure"]), "imports": None, "imports_note": ""}
    if t is None:
        out["imports_note"] = "Công cụ không đọc được bảng import của file này. Điều đó không có nghĩa là file không có import."
        return out
    groups: Dict[str, List[str]] = {}
    for i in range(len(t["entries"])):
        v = query.entry_view(t, i)
        name = v["symbol"] if v["symbol"] is not None else \
            f"#{v['ordinal']}" + (f" (= {v['resolved_symbol']})" if v["resolved_symbol"] else "")
        groups.setdefault(v["library"].lower(), []).append(f"I{i} {name}")
    out["imports"] = [{"dll": d["dll"], "items": groups.get(d["dll"].lower(), [])} for d in query.dll_summary(t)]
    if not t["total_entries"]:
        out["imports_note"] = "File không khai báo hàm import nào."
    elif t["truncated"]:
        out["imports_note"] = f"Bảng bị cắt: hiện {t['returned_entries']}/{t['total_entries']} mục."
    return out


# ---------------------------------------------------------------- dossiers

class Masker:
    """Fixed sign for detector scores, hashes, paths, aliases and families in text written by the SLM; every use is logged."""

    def __init__(self, families: List[str]):
        parts = [r"\b(?i:" + re.escape(f) + r")\b" for f in families]
        parts += [r"\b[0-9a-fA-F]{32,64}\b", r"[A-Za-z]:\\\S+", r"\b(?:sample|smoke)_\d+\b",
                  r"(?i:\b(?:raw[_ ]?)?score\b[^.;,]{0,20}?\d*\.\d+)"]
        self.pattern, self.log = re.compile("|".join(parts)), []

    def __call__(self, alias: str, text: str) -> str:
        def hide(m):
            self.log.append({"alias": alias, "masked": m.group(0)})
            return MASK
        return self.pattern.sub(hide, text)


def scope_text(e: Dict[str, Any]) -> str:
    if e["kind"] == "INDEX":
        return "danh sách DLL của bảng import"
    return f"các mục của {e['value']}" if e["kind"] == "DLL" else f"các tên bắt đầu bằng '{e['value']}'"


def dossier_c(alias: str, trace: Dict[str, Any], ev: Dict[str, Any], mask: Masker):
    """What the SLM wrote, verbatim. Returns (view, counts). Nothing is completed or reworded."""
    final, meta = trace["final"], trace["trusted_metadata"]
    stored = [e["value"] for e in trace["final_state"]["evidence"]
              if e["facet"] == "static.pe_imports_table" and e["status"] == "SUCCESS"]
    ledger = {e["id"]: e for e in meta["coverage_ledger"]}
    check = verifier.check_absence_claims(verifier.v42_view(final), list(ledger.values()), stored[-1] if stored else None)
    dropped = set(verifier.statement_absence(final))                       # the presence-only rule of the v4.3 report
    if dropped != set(trace["rendered_dropped_statements"]):
        raise ValueError(f"DROPPED_STATEMENTS_DIFFER {alias}")
    facets = {e["evidence_id"]: e["facet"] for e in trace["final_state"]["evidence"]}
    facts = {f["id"]: f["rule_id"] for f in ev["structure"]["facts"]}

    def source(h: str) -> str:
        if h in facts:
            return f"{h} {facts[h]}"
        if h.startswith("I"):
            return f"{h} {query.literal(query.entry_view(ev['table'], int(h[1:])))}"
        facet = facets[meta["handle_map"][h]]
        return f"{h} {FACET.get(facet, facet)}"

    kept = [f for f in final["findings"] if f["statement"] not in dropped]
    view = {"findings": [{"kind": f["kind"], "text": mask(alias, f["statement"]), "sources": [source(h) for h in f["refs"]]} for f in kept],
            "absence": [{"text": f"Không thấy {a['api_or_prefix']} trong {scope_text(ledger[a['scope_ref']])}."} for a in check["accepted"]],
            "relation": RELATION[final["detector_relation"]["value"]],
            "open": [{"text": mask(alias, u["topic"]), "reason": REASON[u["reason"]]} for u in final["unresolved"]],
            "needed": [mask(alias, x) for x in final["evidence_needed"]], "next": [mask(alias, x) for x in final["next_verification"]]}
    before = trace["verification"]["absence_claims"]
    counts = {"findings_written": len(final["findings"]), "findings_hidden": len(final["findings"]) - len(kept), "findings_shown": len(kept),
              "absence_written": len(final["absence_claims"]), "absence_accepted_by_old_rules": len(before["accepted"]),
              "absence_accepted_now": len(check["accepted"]), "absence_newly_rejected": len(before["accepted"]) - len(check["accepted"])}
    return view, counts


def load_cases():
    manifest, ref = {c["alias"]: c for c in read(COHORT / "cohort_manifest.json")["cases"]}, reference()
    mask = Masker(sorted({r["avclass"] for r in ref.values() if r.get("avclass") and len(r["avclass"]) >= 4}))
    cases, report = {}, {}
    for alias in [*PRACTICE, *aliases()]:
        trace = read((SMOKE if alias in PRACTICE else TRACES) / f"{alias}_AGENT.json")
        if trace["alias"] != alias or trace["seed"] != 42 or trace["schema_version"] != "investigation-v4.3" or not trace["final"]:
            raise ValueError(f"UNEXPECTED_TRACE {alias}")
        ev = evidence(alias, trace, cohort.load_record(manifest[alias]))
        c, counts = dossier_c(alias, trace, ev, mask)
        same = [[f["rule_id"] for f in ev["structure"]["facts"]], ev["table"] and ev["table"]["entries"]]
        cases[alias] = {"raw": raw_view(ev), "B": {"facts": fact_rows(ev["structure"])}, "C": c, "twin": sha(json.dumps(same).encode())}
        report[alias] = {**counts, "evidence_rebuilt": ev["rebuilt"], "imports_unavailable": ev["table_error"]}
    return cases, report, mask.log


# ---------------------------------------------------------------- assignment

def codes(names: List[str]) -> Dict[str, str]:
    """Neutral case codes in an order that says nothing about the case."""
    order = np.random.default_rng([RNG_SEED, 0]).permutation(len(names))
    return {names[j]: f"K{p:02d}" for p, j in enumerate(order, 1)}


def twins(cases) -> Dict[str, str]:
    """alias -> group, for scored cases that share the same rule hits and the same imports with another case."""
    seen: Dict[str, List[str]] = {}
    for a in aliases():
        seen.setdefault(cases[a]["twin"], []).append(a)
    return {a: t for t, group in seen.items() if len(group) > 1 for a in group}


def assign(bucket: Dict[str, str], twin: Dict[str, str]) -> Dict[str, List[Dict[str, Any]]]:
    """Per grader 20 rows {alias, condition, position}. G2 = G1 with B and C swapped, G4 = G3 swapped; a pair shares its order.

    Fixed RNG, rejection sampling. Per grader: 5 TP + 5 FP in each condition; each half of the session has 5 B + 5 C; never
    more than 3 equal conditions in a row; cases with the same evidence are split evenly (2/3) and never adjacent."""
    names, out, swap = sorted(bucket), {}, {"B": "C", "C": "B"}
    for pair in (0, 1):
        rng = np.random.default_rng([RNG_SEED, 1, pair])
        while True:
            cond = {}
            for b in ("TP", "FP"):
                group = [a for a in names if bucket[a] == b]
                cond.update({group[j]: "BC"[p % 2] for p, j in enumerate(rng.permutation(len(group)))})
            order = [names[j] for j in rng.permutation(len(names))]
            kinds = "".join(cond[a] for a in order)
            split = all(abs(sum(1 if cond[a] == "B" else -1 for a in twin if twin[a] == t)) <= 1 for t in set(twin.values()))
            adjacent = any(a in twin and twin[a] == twin.get(b) for a, b in zip(order, order[1:]))
            if split and not adjacent and kinds[:10].count("B") == 5 and "BBBB" not in kinds and "CCCC" not in kinds:
                break
        for g, flip in ((2 * pair, False), (2 * pair + 1, True)):
            out[GRADERS[g]] = [{"alias": a, "condition": swap[cond[a]] if flip else cond[a], "position": p}
                               for p, a in enumerate(order, 1)]
    return out


def practice(grader: str) -> List[Dict[str, Any]]:
    kinds = "CB" if GRADERS.index(grader) % 2 == 0 else "BC"
    return [{"alias": a, "condition": k, "position": p} for p, (a, k) in enumerate(zip(PRACTICE, kinds), 1)]


# ---------------------------------------------------------------- forms

def form_data(grader: str, cases, plan, code, frozen: bool) -> Dict[str, Any]:
    """`pack` also covers the template and the frozen flag: a trial form never shares storage or exports with the real one."""
    def one(row, phase):
        c = cases[row["alias"]]
        return {"code": code[row["alias"]], "phase": phase, "position": row["position"], "kind": row["condition"],
                "raw": c["raw"], "head": c[row["condition"]]}
    data = {"version": VERSION, "form": grader, "synthetic": not frozen, "template": frozen_hashes(("form.html",))["form.html"][:16],
            "cases": [one(r, "practice") for r in practice(grader)] + [one(r, "timed") for r in plan[grader]]}
    data["pack"] = sha(json.dumps(data, sort_keys=True, ensure_ascii=False).encode())[:16]
    return data


def render(data: Dict[str, Any]) -> str:
    blob = json.dumps(data, ensure_ascii=True, separators=(",", ":"))
    blob = blob.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    template = (HERE / "form.html").read_text(encoding="utf-8")
    if template.count("/*DATA*/null") != 1:
        raise ValueError("TEMPLATE_SLOT")
    return template.replace("/*DATA*/null", blob)


def embedded(html: str) -> Dict[str, Any]:
    start = html.index("const DATA=") + len("const DATA=")
    return json.JSONDecoder().raw_decode(html[start:])[0]


LEAK_PATTERNS = (r"\b[0-9a-f]{32,}\b", r"\b[a-z]:\\", r"raw_score", r"avclass", r"threshold", r"bucket", r'"label"', r"evaluator",
                 r"false positive", r"ground truth", r"\b(?:case|ev|run|col)-[0-9a-f]{8,}", r"50\s*/\s*50", r"\b50\s*%", r"https?://",
                 r"\bqwen", r"\bslm\b", r"\bscore\b")


def leaks(html: str) -> List[str]:
    """Evaluator-only or identifying content that must not be in a form. The data is also scanned in its decoded form."""
    text, found = (html + "\n" + json.dumps(embedded(html), ensure_ascii=False)).lower(), []
    manifest = {c["alias"]: c for c in read(COHORT / "cohort_manifest.json")["cases"]}
    for alias, r in reference().items():
        terms = [alias, manifest[alias]["record_sha256"], manifest[alias]["claimed_pe_sha256"], str(r["raw_score"])]
        terms += [f"{r['raw_score']:.{k}f}" for k in (3, 4, 6)]
        found += [t for t in terms if t.lower() in text]
        if r.get("avclass") and len(r["avclass"]) >= 4 and re.search(r"\b" + re.escape(r["avclass"].lower()) + r"\b", text):
            found.append(r["avclass"])
    for p in LEAK_PATTERNS:
        found += [m.group(0) for m in re.finditer(p, text)]
    return sorted(set(found))


def build(out: Path, frozen: bool = False) -> Dict[str, Any]:
    cases, report, masked = load_cases()
    ref = reference()
    bucket, twin, code = {a: ref[a]["bucket"] for a in aliases()}, twins(cases), codes([*PRACTICE, *aliases()])
    plan, files, packs = assign(bucket, twin), {}, {}
    for g in GRADERS:
        data = form_data(g, cases, plan, code, frozen)
        html = render(data)
        bad = leaks(html)
        if bad:
            raise ValueError(f"LEAK_IN_FORM {g} {bad}")
        files[f"PHIEU_{g}.html"], packs[g] = html.encode("utf-8"), data["pack"]
    files["HUONG_DAN.html"] = (HERE / "guide.html").read_bytes().replace(b"\r\n", b"\n")
    out.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        (out / name).write_bytes(content)
    numbers = [k for k, v in report[PRACTICE[0]].items() if isinstance(v, int)]
    total = {k: sum(r[k] for a, r in report.items() if a not in PRACTICE) for k in numbers}
    key = {"version": VERSION, "codes": {code[a]: a for a in code}, "practice": {g: practice(g) for g in GRADERS}, "assignment": plan,
           "packs": packs, "scored_findings_before_filter": {"written": total["findings_written"], "hidden": total["findings_hidden"]},
           "findings_shown": {code[a]: len(cases[a]["C"]["findings"]) for a in code},
           "absence_shown": {code[a]: len(cases[a]["C"]["absence"]) for a in code},
           "same_evidence_groups": [sorted(a for a in twin if twin[a] == t) for t in sorted(set(twin.values()))]}
    return {"files": {n: sha(c) for n, c in files.items()}, "key": key,
            "report": {"version": VERSION, "verifier": verifier.ABSENCE_RULES_VERSION, "scored_cases_total": total, "masked": masked,
                       "cases": report}}


def frozen_hashes(names=FROZEN_FILES) -> Dict[str, str]:
    """Line endings are normalised so that a Git checkout does not change the hashes."""
    return {n: sha((HERE / n).read_bytes().replace(b"\r\n", b"\n")) for n in names}


def key_hash(key) -> str:
    return sha(json.dumps(key, sort_keys=True, ensure_ascii=False).encode())


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--freeze", action="store_true")
    a = ap.parse_args(argv)
    if ROOT == a.out.resolve() or ROOT in a.out.resolve().parents:
        raise SystemExit("the forms hold dataset-derived evidence and stay outside the repository")
    if (HERE / "FREEZE.json").exists():
        raise SystemExit("FREEZE.json exists: the forms are frozen")
    result = build(a.out, a.freeze)
    write_json(HERE / "EVALUATOR_ONLY/key.json", result["key"])
    write_json(HERE / "build_report.json", result["report"])
    if a.freeze:
        write_json(HERE / "FREEZE.json", {"version": VERSION, "status": "FROZEN", "source": frozen_hashes(), "forms": result["files"],
                                          "key": key_hash(result["key"])})
    print(json.dumps({"forms": result["files"], "totals": result["report"]["scored_cases_total"], "masked": result["report"]["masked"],
                      "frozen": a.freeze}, indent=1))


if __name__ == "__main__":
    main()
