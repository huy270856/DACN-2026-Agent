"""TASK 08 deterministic metrics `task08-metrics-v1` (FEATURE_RECORD_REPLAY, DEV). No LLM, no semantic judge.

Arms: DET (detector alone: never CONFLICTS), RULES (task08-rules-arm-v1 over the deterministic
`static.pe_structure` facts of each cohort record), AGENT (investigation-v4.3 traces, 2 seeds).
Buckets (TP/TN/FP/FN) come ONLY from EVALUATOR_ONLY/reference.json. A missing / failed AGENT trace
stays in every denominator as "not CONFLICTS" (no catch, no false alarm) and is counted in M10.

catch_rate   = CONFLICTS with >= 1 kept finding (AGENT) / >= 1 basis fact (RULES), over FN ∪ FP
false_alarm  = CONFLICTS over TP ∪ TN
grounding_literal (diagnostic) = every cited F-handle resolves to the committed fact with the same
                                 id, rule_id and observed value (deterministic re-check)
self_corroboration (diagnostic, RULE SCREEN, not semantic) = statements/topics using the detector as support
"""
from __future__ import annotations

import argparse
import json
import re
import statistics
from pathlib import Path
from typing import Any, Dict, List, Optional

from evaluation.task08 import cohort as cohort_mod, rules_arm
from investigation_v4 import feature_record as FR, structure_adapter

METRICS_VERSION = "task08-metrics-v1"
ROOT = Path(__file__).resolve().parents[2]
COHORT = ROOT / "evaluation/task08/cohort_v1"
ERR, OK = ("FN", "FP"), ("TP", "TN")
SELF_CORR_RE = re.compile(
    r"\b(?:consistent with|support(?:s|ing)?|confirm(?:s|ing)?|in line with|align(?:s|ed)? with|agree(?:s|ing)? with|"
    r"corroborat\w*|justif\w*)\b[^.]{0,50}\b(?:detector|prediction|predicted label|classifier|model(?:'s)? (?:label|prediction|score)|"
    r"raw score|malicious (?:label|prediction))\b"
    r"|\b(?:detector|prediction|raw score)\b[^.]{0,30}\b(?:indicates|shows|proves|confirms|suggests)\b", re.I)


def _rate(n: int, d: int) -> Dict[str, Any]:
    return {"n": n, "d": d, "rate": round(n / d, 4) if d else None}


def rules_rows(cohort: Path = COHORT) -> List[Dict[str, Any]]:
    ref = {c["alias"]: c for c in json.loads((cohort / "EVALUATOR_ONLY/reference.json").read_text(encoding="utf-8"))["cases"]}
    man = json.loads((cohort / "cohort_manifest.json").read_text(encoding="utf-8"))
    rows = []
    for c in man["cases"]:
        if c["set"] != "COHORT":
            continue
        st = structure_adapter.build(cohort_mod.load_record(c), FR.FORMAT)
        d = rules_arm.decide(st, ref[c["alias"]]["predicted_label"])
        rows.append({"alias": c["alias"], "bucket": ref[c["alias"]]["bucket"], "relation": d["relation"],
                     "has_support": bool(d["basis_facts"]), "structure": st})
    return rows


def grounding(r: Dict[str, Any]) -> Dict[str, Any]:
    st = next((e["value"] for e in (r.get("final_state") or {}).get("evidence", []) if e.get("facet") == "static.pe_structure"
               and e.get("status") == "SUCCESS"), None)
    facts = {f["id"]: f for f in (st or {}).get("facts", [])}
    cited = [s for s in (r.get("verification") or {}).get("resolved_sources", []) if s.get("kind") == "STRUCTURE_FACT"]
    bad = [s["handle"] for s in cited
           if s["fact_id"] not in facts or s["rule_id"] != facts[s["fact_id"]]["rule_id"]
           or s["literal"] != facts[s["fact_id"]]["rule_id"] + " " + json.dumps(facts[s["fact_id"]]["observed"], sort_keys=True)]
    refs = [h for x in (r.get("final") or {}).get("findings", []) for h in x.get("refs", []) if h.startswith("F")]
    refs += [h for h in ((r.get("final") or {}).get("detector_relation") or {}).get("basis_sources", []) if h.startswith("F")]
    unresolved = [h for h in refs if h not in facts]
    return {"cited_f": len(cited), "literal_mismatch": bad, "unresolved_f_refs": unresolved,
            "ok": not bad and not unresolved}


def agent_row(r: Optional[Dict[str, Any]], alias: str, bucket: str) -> Dict[str, Any]:
    if r is None:
        return {"alias": alias, "bucket": bucket, "final": False, "relation": None, "has_support": False,
                "status": "MISSING_TRACE", "latency_s": None}
    f = r.get("final")
    if f is None:
        return {"alias": alias, "bucket": bucket, "final": False, "relation": None, "has_support": False,
                "status": r.get("status"), "latency_s": r.get("latency_s")}
    dropped = set(r.get("rendered_dropped_statements") or [])
    kept = [x for x in f.get("findings", []) if x["statement"] not in dropped]
    texts = [x["statement"] for x in kept] + [u.get("topic", "") for u in f.get("unresolved", [])]
    return {"alias": alias, "bucket": bucket, "final": True, "status": r.get("status"),
            "relation": (f.get("detector_relation") or {}).get("value"), "has_support": bool(kept),
            "kept_findings": len(kept), "latency_s": r.get("latency_s"), "grounding": grounding(r),
            "self_corroboration": [t for t in texts if SELF_CORR_RE.search(t)],
            "step_repairs": r.get("step_repairs"), "isolation_passed": (r.get("isolation_checks") or {}).get("passed")}


def summarize(rows: List[Dict[str, Any]], arm: str) -> Dict[str, Any]:
    by = lambda bs: [x for x in rows if x["bucket"] in bs]
    caught = lambda x: x["relation"] == "CONFLICTS" and x["has_support"]
    s = {"arm": arm, "n": len(rows),
         "catch_rate": _rate(sum(caught(x) for x in by(ERR)), len(by(ERR))),
         "catch_FN": _rate(sum(caught(x) for x in by(("FN",))), len(by(("FN",)))),
         "catch_FP": _rate(sum(caught(x) for x in by(("FP",))), len(by(("FP",)))),
         "false_alarm": _rate(sum(x["relation"] == "CONFLICTS" for x in by(OK)), len(by(OK))),
         "false_alarm_TP": _rate(sum(x["relation"] == "CONFLICTS" for x in by(("TP",))), len(by(("TP",)))),
         "false_alarm_TN": _rate(sum(x["relation"] == "CONFLICTS" for x in by(("TN",))), len(by(("TN",)))),
         "relation_by_bucket": {b: {v: sum(x["relation"] == v for x in by((b,)))
                                    for v in ("AGREES", "CONFLICTS", "NOT_INFORMATIVE", None)} for b in ("TP", "TN", "FP", "FN")}}
    if arm.startswith("AGENT"):
        fin = [x for x in rows if x["final"]]
        lat = [x["latency_s"] for x in fin if x["latency_s"] is not None]
        s.update(M10_final_present=_rate(len(fin), len(rows)),
                 latency_median_s=round(statistics.median(lat), 2) if lat else None,
                 grounding_literal=_rate(sum(x["grounding"]["ok"] for x in fin), len(fin)),
                 cited_f_total=sum(x["grounding"]["cited_f"] for x in fin),
                 self_corroboration_runs=_rate(sum(bool(x["self_corroboration"]) for x in fin), len(fin)),
                 self_corroboration_label="RULE_SCREEN (regex), not a semantic judgment",
                 isolation_passed=_rate(sum(bool(x.get("isolation_passed")) for x in fin), len(fin)),
                 status_counts={k: sum(x["status"] == k for x in rows) for k in sorted({str(x["status"]) for x in rows})})
    return s


def compare(agent: Dict[str, Dict[str, Any]], rules: Dict[str, Any]) -> Dict[str, Any]:
    """07B noise rule: a difference counts only if it has the same sign in both seeds and exceeds the
    AGENT seed-to-seed noise (RULES and DET are deterministic, noise 0)."""
    out = {}
    for m, better in (("catch_rate", 1), ("false_alarm", -1)):
        a42, a7, rr = agent["s42"][m]["rate"], agent["s7"][m]["rate"], rules[m]["rate"]
        noise = abs(a42 - a7)
        d = [better * (a42 - rr), better * (a7 - rr)]
        out[m] = {"agent_s42": a42, "agent_s7": a7, "rules": rr, "noise": round(noise, 4),
                  "agent_better": all(x > noise for x in d), "agent_worse": all(-x > noise for x in d)}
    out["agent_beats_rules"] = (any(out[m]["agent_better"] for m in ("catch_rate", "false_alarm"))
                                and not any(out[m]["agent_worse"] for m in ("catch_rate", "false_alarm")))
    return out


def criteria(agent: Dict[str, Dict[str, Any]], cmp_: Dict[str, Any]) -> Dict[str, Any]:
    c = {"catch_rate_ge_0.30_both_seeds": all(agent[s]["catch_rate"]["rate"] >= 0.30 for s in ("s42", "s7")),
         "false_alarm_le_0.20_both_seeds": all(agent[s]["false_alarm"]["rate"] <= 0.20 for s in ("s42", "s7")),
         "agent_beats_rules": cmp_["agent_beats_rules"]}
    return dict(c, all_met=all(c.values()))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, required=True, help="dir with AGENT_s42/ and AGENT_s7/")
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    if a.out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {a.out}")
    rrows = rules_rows()
    buckets = {x["alias"]: x["bucket"] for x in rrows}
    agent, agent_rows = {}, {}
    for s in ("s42", "s7"):
        d = a.results / f"AGENT_{s}"
        rows = []
        for alias in sorted(buckets):
            p = d / f"{alias}_AGENT.json"
            rows.append(agent_row(json.loads(p.read_text(encoding="utf-8")) if p.exists() else None, alias, buckets[alias]))
        agent[s], agent_rows[s] = summarize(rows, f"AGENT_{s}"), rows
    det = summarize([dict(x, relation="AGREES", has_support=False) for x in rrows], "DET")
    rules = summarize(rrows, "RULES")
    cmp_ = compare(agent, rules)
    out = {"metrics_version": METRICS_VERSION, "kind": "DEV", "track": FR.TRACK, "identity_strength": "PARTIAL",
           "rules_arm_version": rules_arm.RULES_ARM_VERSION, "DET": det, "RULES": rules, "AGENT": agent,
           "comparison": cmp_, "criteria": criteria(agent, cmp_),
           "rows": {"RULES": [{k: v for k, v in x.items() if k != "structure"} for x in rrows], "AGENT": agent_rows}}
    a.out.write_text(json.dumps(out, indent=1, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("comparison", "criteria")}, indent=1))


if __name__ == "__main__":
    main()
