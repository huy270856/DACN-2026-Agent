"""TASK 10 repeatability probe (DEV/DIAGNOSTIC, real local Qwen via Ollama loopback, RAW_PE_E2E, benign only).

Runs dacn.mvp.scan_file on the SAME path R times per file and records the trusted effective action, the
Agent proposal, risk, J consensus labels and, for diagnosis, SHA-256 of every prompt (system+user) the model
saw. Comparing prompt hashes across runs separates "prompt bytes differ" from "same prompt, different output".
Files are only read (Node B intake), never executed. Output JSON holds no PE bytes.
Usage: python evaluation/task10/repeatability.py --home <scratch> --files f1 f2 ... --runs 3 --out <json>
"""
from __future__ import annotations

import argparse, difflib, hashlib, json, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dacn.config import AppConfig  # noqa: E402
from dacn import mvp  # noqa: E402


def _h(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:16]


def prompts(report_json):
    """Full prompt texts (system + user) in order: SLM turns, then J groups. Benign PE content only."""
    rep = json.loads(Path(report_json).read_text(encoding="utf-8"))
    out = [[f"turn{i}:{t.get('stage')}:{t.get('final_step')}", t["context"]["system"] + "\n" + t["context"]["user"]]
           for i, t in enumerate(rep.get("turns", []))]
    out += [[f"J:{g}", v["context"]["system"] + "\n" + v["context"]["user"]]
            for g, v in (rep.get("group_judgments") or {}).get("groups", {}).items() if v.get("status") == "JUDGED"]
    return out


def prompt_diff(base, other):
    """Per prompt slot: identical, or a unified diff (JSON split on ', ') against run 0."""
    res = {}
    b, o = dict(map(tuple, base)), dict(map(tuple, other))
    for k in list(b) + [k for k in o if k not in b]:
        if b.get(k) == o.get(k):
            res[k] = "IDENTICAL"
        else:
            res[k] = list(difflib.unified_diff((b.get(k) or "").split(", "), (o.get(k) or "").split(", "),
                                               "run0", "this", lineterm="", n=0))[:60]
    return res


def probe(report_json):
    rep = json.loads(Path(report_json).read_text(encoding="utf-8"))
    turns = [{"stage": t.get("stage"), "step": t.get("final_step"),
              "prompt": _h(t["context"]["system"] + t["context"]["user"]),
              "raw": _h(str(t.get("raw_response") or t.get("raw") or ""))} for t in rep.get("turns", [])]
    groups = {}
    for g, v in (rep.get("group_judgments") or {}).get("groups", {}).items():
        if v.get("status") == "JUDGED":
            groups[g] = {"prompt": _h(v["context"]["system"] + v["context"]["user"]),
                         "votes": [r.get("label") if r.get("valid") else "INVALID" for r in v["runs"]],
                         "raws": [_h(r.get("raw") or "") for r in v["runs"]],
                         "consensus": v["consensus"]["label"]}
    return {"turns": turns, "groups": groups, "proposed": (rep.get("final") or {}).get("proposed_action")}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--home", required=True)
    ap.add_argument("--files", nargs="+", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--label", default="before")
    ap.add_argument("--out", required=True)
    ap.add_argument("--full-prompts", action="store_true",
                    help="store run-0 full prompts and per-run prompt diffs vs run 0 (verifiable artifact)")
    a = ap.parse_args()
    cfg = AppConfig.from_home(a.home)
    rows = []
    for f in a.files:
        for r in range(a.runs):
            t0 = time.monotonic()
            try:
                rec = mvp.scan_file(cfg, f)
                jp = (rec.get("report_paths") or {}).get("json")
                rows.append({"file": Path(f).name, "run": r, "effective_action": rec.get("effective_action"),
                             "agent_proposed_action": rec.get("agent_proposed_action"),
                             "risk": rec.get("risk_assessment"), "detector": rec.get("detector_verdict"),
                             "status": rec.get("overall_status"), "group_labels": rec.get("group_labels"),
                             "latency_s": round(time.monotonic() - t0, 1), "probe": probe(jp) if jp else None,
                             "_prompts": prompts(jp) if (jp and a.full_prompts) else None})
            except Exception as exc:  # recorded, never hidden
                rows.append({"file": Path(f).name, "run": r, "error": f"{type(exc).__name__}: {exc}"})
            print(json.dumps({k: rows[-1].get(k) for k in ("file", "run", "effective_action",
                                                         "agent_proposed_action", "risk", "latency_s", "error")}),
                  flush=True)
    if a.full_prompts:
        first = {}
        for x in rows:
            pr = x.pop("_prompts", None)
            if pr is None:
                continue
            if x["file"] not in first:
                first[x["file"]] = pr
                x["prompts_full"] = pr
            else:
                x["prompt_diff_vs_run0"] = prompt_diff(first[x["file"]], pr)
    else:
        for x in rows:
            x.pop("_prompts", None)
    by = {}
    for x in rows:
        by.setdefault(x["file"], []).append(x)
    summ = {f: {"effective_actions": [x.get("effective_action") for x in xs],
                "proposed": [x.get("agent_proposed_action") for x in xs],
                "risk": [x.get("risk") for x in xs],
                "effective_stable": len({x.get("effective_action") for x in xs}) == 1,
                "proposed_stable": len({x.get("agent_proposed_action") for x in xs}) == 1,
                "prompts_identical_across_runs": len({json.dumps([t["prompt"] for t in (x.get("probe") or {}).get("turns", [])]
                                                       + [v["prompt"] for v in ((x.get("probe") or {}).get("groups") or {}).values()])
                                                       for x in xs}) == 1}
            for f, xs in by.items()}
    out = {"label": a.label, "track": "RAW_PE_E2E", "kind": "DEV/DIAGNOSTIC real Qwen (local Ollama)",
           "runs_per_file": a.runs, "n_files": len(by),
           "files_effective_stable": sum(v["effective_stable"] for v in summ.values()),
           "files_proposed_stable": sum(v["proposed_stable"] for v in summ.values()),
           "summary": summ, "rows": rows}
    Path(a.out).write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("label", "n_files", "files_effective_stable", "files_proposed_stable")}))


if __name__ == "__main__":
    main()
