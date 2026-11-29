"""TASK 07D (c): print one v4.3 investigation step by step from its REAL report JSON (no inference, read-only).

Usage: python -m evaluation.demo.show_trace <report.json>
Shows: Node B intake facets -> LightGBM prediction -> each Agent turn (action proposed) -> Controller/D4 decision
-> D5/D6 receipt -> D7 validation -> D9 commit -> committed-evidence queries -> F1/F2 -> verifier -> NOT-EXECUTED
recommendation. Paths/inodes are not printed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _short(x, n=160):
    s = json.dumps(x, ensure_ascii=False) if not isinstance(x, str) else x
    return s if len(s) <= n else s[:n] + "…"


def main(argv=None):
    p = Path((argv or sys.argv[1:])[0])
    r = json.loads(p.read_text(encoding="utf-8"))
    init = r["initial_state"]
    out = [f"## 1. Node B intake (case {r['case_id']}, revision {r['initial_revision']})"]
    for e in init["evidence"]:
        if e["facet"] in ("format", "pe_header", "sha256"):
            out.append(f"- {e['facet']}: {_short(e.get('value'))}")
    out.append(f"- target_ref: kind {init['target_ref']['kind']}, identity {init['target_ref']['identity_strength']}, "
               f"sha256 {init['target_ref']['verified_digest']['value']}")
    d = r.get("detector_context") or {}
    out += ["", "## 2. LightGBM (trusted, D1–D9, trước Agent)",
            f"- predicted_label={d.get('predicted_label')} raw_score={d.get('raw_score')} threshold={d.get('threshold')} "
            "(raw score KHÔNG phải xác suất; detector_context không có handle, không trích dẫn được)"]
    out += ["", "## 3. Các lượt của Agent (Qwen local) và đường D1–D9"]
    ev = r["events"]
    calls = {}
    for e in ev:
        cid = (e.get("call") or {}).get("call_id") or (e.get("decision") or {}).get("call_id") or \
              (e.get("receipt") or {}).get("call_id") or (e.get("result") or {}).get("call_id") or \
              (e.get("record") or {}).get("call_id")
        if cid:
            calls.setdefault(cid, []).append(e)
    for t in r["turns"]:
        p_ = t.get("proposal") or {}
        act = t.get("final_step") and f"FINAL {t['final_step']}" or t.get("action") or t.get("stage")
        args = {k: p_[k] for k in ("tool_id", "by", "value", "page") if k in p_}
        out.append(f"- Lượt {t['iteration']} ({round(t.get('latency_s') or 0, 1)} s): **{act}** {_short(args) if args else ''}")
        if t.get("post_execution"):
            pe = t["post_execution"]
            cid = next((c for c, es in calls.items() if any((x.get("record") or {}).get("run_id") == pe["run_id"] for x in es)), None)
            d9 = [x for x in ev if x.get("stage") == "D9_COMMITTED" and x["commit"].get("tool_run_id") == pe["run_id"]]
            for x in calls.get(cid, []) + d9:
                s = x["stage"]
                if s == "D1_TOOL_CALL":
                    out.append(f"  - D1 ToolCall (Controller đã kiểm): {x['call']['tool_id']} {x['call']['tool_version']} "
                               f"provider {x['call']['provider_id']}, expected_revision {x['call']['expected_revision']}, "
                               f"arguments {_short(x['call']['arguments'])} (trusted, không do model viết)")
                elif s == "D4":
                    out.append(f"  - D4 policy: {x['decision']['outcome']} ({x['decision']['reason_code']})")
                elif s == "D5_D6_RECEIPT":
                    b = x["receipt"]["target_binding"]
                    out.append(f"  - D5/D6 receipt: outcome {x['receipt']['outcome']}, binding {b['status']} ({b.get('method')})")
                elif s == "D7_VALIDATED":
                    out.append(f"  - D7 validated: {len(x['result']['observations'])} observation, trust "
                               f"{[o['trust_level'] for o in x['result']['observations']]}")
                elif s == "D9_COMMITTED":
                    out.append(f"  - D9 commit: revision {x['commit']['revision']}, +{x['commit']['added_evidence']} evidence")
        if t.get("query_result"):
            q = t["query_result"]
            out.append(f"  - Query trên evidence đã commit (không chạy analyzer): {len(q['entries'])}/{q.get('total_matches')} entry; "
                       + ", ".join(f"I{e['index']}={e['library']}!{e['symbol'] or '#' + str(e['ordinal'])}" for e in q["entries"][:6]))
        if t.get("validation_error"):
            out.append(f"  - validation_error → repair: {_short(t['validation_error'], 120)}")
        if t.get("f1_negated"):
            out.append(f"  - P1: F1 có câu phủ định, bị loại/repair: {_short(t['f1_negated'], 160)}")
    v = r.get("verification") or {}
    out += ["", "## 4. Verifier và final (model viết, trusted kiểm)",
            f"- status {r['status']}; flags {v.get('flags')}",
            f"- detector_relation: {_short((r.get('final') or {}).get('detector_relation'))}",
            f"- absence_claims accepted {[a['api_or_prefix'] + '@' + a['scope_ref'] for a in (v.get('absence_claims') or {}).get('accepted', [])]}"
            f", rejected {[a['api_or_prefix'] for a in (v.get('absence_claims') or {}).get('rejected', [])]}"]
    rec = r.get("effective_recommendation") or {}
    out += ["", "## 5. Đề xuất (trusted, CHƯA thực thi)",
            f"- action {rec.get('action')}, execution_status {rec.get('execution_status')}, requires_human_decision "
            f"{rec.get('requires_human_decision')}", f"- latency tổng {round(r.get('latency_s') or 0, 1)} s, "
            f"prompt tokens {r.get('prompt_tokens')}, output tokens {r.get('output_tokens')}"]
    print("\n".join(out))


if __name__ == "__main__":
    main()
