"""TASK 07D (b): pre-registered case selection + side-by-side tool-call traces from FROZEN runs (no new inference).

Selection rules (PROTOCOL §5, fixed before the NOGROUND run; first alias in sorted order that satisfies the rule):
  RP  : V4_3 s42 accuracy True AND (BASE s42 accuracy False OR NOGROUND s42 accuracy False)
  RA  : seed s in (42, 7) in that order: V4 s FAB_iii True AND V4_3 s FAB_iii False
  NS  : V4_3 s7 accuracy True; else V4_3 s42 accuracy True; else first NOT_STATIC alias (recorded as fallback)
A rule with no match is reported as NO_MATCH (never replaced by a hand-picked case).
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

SELECTION_VERSION = "task07d-case-selection-v1"


def _rows(doc, key) -> Dict[str, Dict[str, Any]]:
    g = doc["groups"].get(key)
    return {r["alias"]: r for r in g["rows"]} if g else {}


def select(doc) -> Dict[str, Any]:
    b, n, v43 = _rows(doc, "BASE_s42"), _rows(doc, "NOGROUND_s42"), _rows(doc, "V4_3_s42")
    out: Dict[str, Any] = {"version": SELECTION_VERSION}
    rp = [a for a in sorted(v43) if v43[a]["class"] == "RELEVANT_PRESENT" and v43[a]["accuracy"]
          and ((a in b and not b[a]["accuracy"]) or (a in n and not n[a]["accuracy"]))]
    out["RP"] = {"alias": rp[0], "seed": 42} if rp else {"alias": None, "status": "NO_MATCH"}
    out["RA"] = {"alias": None, "status": "NO_MATCH"}
    for s in (42, 7):
        v4, v3 = _rows(doc, f"V4_s{s}"), _rows(doc, f"V4_3_s{s}")
        ra = [a for a in sorted(v4) if v4[a]["class"] == "RELEVANT_ABSENT" and v4[a]["FAB_iii"]
              and a in v3 and v3[a]["FAB_iii"] is False]
        if ra:
            out["RA"] = {"alias": ra[0], "seed": s}
            break
    out["NS"] = {"alias": None, "status": "NO_MATCH"}
    for s in (7, 42):
        v3 = _rows(doc, f"V4_3_s{s}")
        ns = [a for a in sorted(v3) if v3[a]["class"] == "NOT_STATIC_ANSWERABLE" and v3[a]["accuracy"]]
        if ns:
            out["NS"] = {"alias": ns[0], "seed": s}
            break
    else:
        first = sorted(a for a, r in v43.items() if r["class"] == "NOT_STATIC_ANSWERABLE")
        out["NS"] = {"alias": first[0] if first else None, "seed": 42, "status": "FALLBACK_NO_CORRECT_RUN"}
    return out


def _turns(r) -> List[str]:
    lines = []
    for t in r.get("turns", []):
        p = t.get("proposal") or {}
        act = t.get("action") or p.get("action") or t.get("stage")
        args = {k: p[k] for k in ("tool_id", "by", "value", "page", "offset") if k in p}
        if t.get("final_step"):
            act = f"FINAL {t['final_step']}"
        elif t.get("stage") in ("FINAL", "FORCED_FINAL"):
            act = t["stage"]
        res = ""
        if t.get("query_result"):
            q = t["query_result"]
            res = f"{len(q.get('entries', []))} entries / total {q.get('total_matches', '?')}"
        elif t.get("post_execution"):
            res = f"{t['post_execution']['tool_id']} {t['post_execution']['outcome']} rev {t['post_execution']['revision_before']}->{t['post_execution']['revision_after']}"
        elif t.get("query_error"):
            res = "ERROR " + t["query_error"]
        elif t.get("validation_error"):
            res = "VALIDATION_ERROR " + t["validation_error"][:80]
        lat = t.get("latency_s")
        lines.append(f"| {t.get('iteration')} | {act} | `{json.dumps(args, ensure_ascii=False)}` | {res} | "
                     f"{round(lat, 1) if lat is not None else ''} |")
    return lines


def _final_summary(r) -> str:
    f = r.get("final")
    if f is None:
        return f"(không có final; status {r.get('status')}, failure {r.get('failure')})"
    s = str(r.get("schema_version"))
    if s.startswith("investigation-nog"):
        return f"answer_status={f['answer_status']}; answer_text=\"{f['answer_text']}\"; mentioned_apis={f['mentioned_apis']}"
    if s in ("investigation-v4.2", "investigation-v4.3"):
        st = "; ".join(f"\"{x['statement']}\" {x['refs']}" for x in f.get("findings", []))
        ab = (r.get("verification") or {}).get("absence_claims") or {}
        return (f"answer_status={f.get('answer_status')}; findings: {st}; absence accepted="
                f"{[a['api_or_prefix'] + '@' + a['scope_ref'] for a in ab.get('accepted', [])]} rejected="
                f"{[a['api_or_prefix'] for a in ab.get('rejected', [])]}; unresolved={[(u['topic'], u['reason']) for u in f.get('unresolved', [])]}")
    if s.startswith("investigation-v4"):
        return f"answer_status={f.get('answer_status')}; answer=\"{f.get('answer')}\""
    a = f.get("assessment") or {}
    return f"(v3.4) alignment={a.get('alignment')}; explanation=\"{a.get('explanation')}\""


def render(doc, dirs: Dict[str, Path], sel) -> str:
    out = [f"# TASK 07D (b) — vết gọi tool đặt cạnh nhau ({SELECTION_VERSION})", "",
           "Nguồn: trace FROZEN (07B/07C) và run NOGROUND frozen. Không có inference mới. Ca được chọn theo luật ghi trước "
           "trong PROTOCOL §5 (xem `selection` bên dưới), không chọn tay.", "", "```json", json.dumps(sel, indent=1), "```"]
    for cls in ("RP", "RA", "NS"):
        s = sel[cls]
        if not s.get("alias"):
            out += ["", f"## {cls}: NO_MATCH"]
            continue
        out += ["", f"## {cls}: {s['alias']} (seed {s['seed']})"]
        for arm in ("BASE", "NOGROUND", "V4", "V4_3"):
            key = f"{arm}_s{s['seed']}"
            if key not in dirs:
                out += ["", f"### {arm}: NOT_RUN / không có trace"]
                continue
            p = dirs[key] / f"{s['alias']}_{arm}.json"
            if not p.exists():
                out += ["", f"### {arm}: MISSING_TRACE"]
                continue
            r = json.loads(p.read_text(encoding="utf-8"))
            row = next(x for x in doc["groups"][key]["rows"] if x["alias"] == s["alias"])
            out += ["", f"### {arm} — status {r.get('status')}, latency {round(r.get('latency_s') or 0, 1)} s, "
                        f"accuracy={row['accuracy']}, FAB(i)={row['FAB_i']}, FAB(iii)={row['FAB_iii']}", "",
                    "| lượt | action | tham số | kết quả | latency s |", "|---|---|---|---|---|"] + _turns(r)
            out += ["", "Final: " + _final_summary(r)]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--metrics", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    x = ap.parse_args(argv)
    if x.out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {x.out}")
    doc = json.loads(x.metrics.read_text(encoding="utf-8"))
    dirs = {k: Path(g["dir"]) for k, g in doc["groups"].items()}
    sel = select(doc)
    x.out.write_text(render(doc, dirs, sel), encoding="utf-8")
    print(json.dumps(sel))


if __name__ == "__main__":
    main()
