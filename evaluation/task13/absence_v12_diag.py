"""TASK 13A-2 DEV diagnostic: re-judge the TASK 11 absence claims with absence-rules-v1.1 and v1.2, read-only.

Reads D:\\dacn_task11\\runs (frozen, never written). Not an official re-scoring: TASK 11 numbers stay as reported.
Usage: python -m evaluation.task13.absence_v12_diag [runs_dir] [out.json]
"""
import glob
import json
import os
import subprocess
import sys

from investigation_v4 import verifier as V12
from investigation_v4.imports_table_tool import FACET as TABLE_FACET

RUNS = sys.argv[1] if len(sys.argv) > 1 else r"D:\dacn_task11\runs"
OUT = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(__file__), "absence_v12_diag.json")


def _v11():
    """absence-rules-v1.1 exactly as committed before TASK 13A-2 (loaded from git, not copied)."""
    src = subprocess.run(["git", "show", "334a01f:investigation_v4/verifier.py"], capture_output=True, text=True,
                         encoding="utf-8", check=True).stdout
    ns = {"__name__": "investigation_v4.verifier_v11", "__package__": "investigation_v4"}
    exec(compile(src, "verifier_v11.py", "exec"), ns)
    assert ns["ABSENCE_RULES_VERSION"] == "absence-rules-v1.1"
    return ns["_in_scope"]


def _table(home):
    for cs in glob.glob(os.path.join(home, "cases", "*", "case_state.json")):
        st = json.load(open(cs, encoding="utf-8"))
        ok = [e for e in st.get("evidence", []) if e.get("facet") == TABLE_FACET and e.get("status") == "SUCCESS"]
        if ok:
            return ok[-1]["value"]
    return None


def main():
    v11 = _v11()
    rows, reports = [], 0
    for raw in sorted(glob.glob(os.path.join(RUNS, "*", "attempt*", "raw", "*.json"))):
        if os.sep + "_DEV" + os.sep in raw:
            continue
        rep = (json.load(open(raw, encoding="utf-8")).get("report") or {})
        ab = (rep.get("verification") or {}).get("absence_claims")
        if not isinstance(ab, dict):
            continue
        reports += 1
        claims = [(c, None) for c in ab.get("accepted", [])] + [(c, c.get("reason")) for c in ab.get("rejected", [])]
        if not claims:
            continue
        tm = rep.get("trusted_metadata") or {}
        led = {e["id"]: e for e in (tm.get("coverage_ledger") or []) + (tm.get("strings_ledger") or [])}
        home = os.path.join(os.path.dirname(os.path.dirname(raw)), "homes", os.path.splitext(os.path.basename(raw))[0])
        table = _table(home)
        run = os.path.relpath(raw, RUNS).split(os.sep)[0]
        for c, trace_reason in claims:
            e = led.get(c.get("scope_ref"))
            row = {"run": run, "case": os.path.basename(raw)[:-5], "claim": c.get("api_or_prefix"),
                   "scope_ref": c.get("scope_ref"), "scope_kind": e and e["kind"], "scope_value": e and e.get("value"),
                   "trace": "ACCEPTED" if trace_reason is None else trace_reason.split(":")[0]}
            if e is None or str(e["kind"]).startswith("STR_") or not e.get("exhausted") or table is None:
                row["v11"] = row["v12"] = "NOT_REJUDGED (strings scope, unknown ref, not exhausted or no table: unchanged by v1.2)"
            else:
                r11, r12 = v11(c["api_or_prefix"], e, table), V12._in_scope(c["api_or_prefix"], e, table)
                row["v11"] = "ACCEPTED" if r11 is None else r11.split(":")[0]
                row["v12"] = "ACCEPTED" if r12 is None else r12.split(":")[0]
            rows.append(row)
    judged = [r for r in rows if not r["v11"].startswith("NOT_")]
    changed = [r for r in judged if r["v11"] != r["v12"]]
    out = {"kind": "DEV diagnostic, read-only; NOT an official re-scoring of TASK 11",
           "rules": {"old": "absence-rules-v1.1 (git 334a01f)", "new": V12.ABSENCE_RULES_VERSION},
           "source": RUNS, "reports_with_absence_check": reports, "claims_total": len(rows),
           "claims_rejudged": len(judged),
           "v11_reproduces_trace": sum(r["v11"] == r["trace"] for r in judged),
           "accepted_v11": sum(r["v11"] == "ACCEPTED" for r in judged),
           "accepted_v12": sum(r["v12"] == "ACCEPTED" for r in judged),
           "changed": changed, "rows": rows}
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print({k: v for k, v in out.items() if k not in ("rows", "changed")}, "changed:", len(changed))
    for r in changed:
        print(" ", r["run"], r["case"], repr(r["claim"]), r["scope_kind"], r["scope_value"], r["v11"], "->", r["v12"])


if __name__ == "__main__":
    main()
