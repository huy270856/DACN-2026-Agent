"""TASK 24 measurement harness (DEV, benign host files only; files are read, never executed).

  python -m evaluation.task24.measure collect      # candidates_raw.json -> sample.json (.tmp/task24, never committed)
  python -m evaluation.task24.measure scan [--limit N]
  python -m evaluation.task24.measure codeview
  python -m evaluation.task24.measure malware      # TASK 14 run_001 stored scores, post-hoc
  python -m evaluation.task24.measure summarize    # -> .tmp/task24/summary.json (aggregates only)

Sampling rule (frozen in PROTOCOL.md before any score was computed):
  * candidates: .exe/.dll with 8 MiB < size <= 32 MiB, MZ + "PE\\0\\0" header, from the roots listed in PROTOCOL.md;
  * publisher = VersionInfo CompanyName normalised (NORMALISE); empty -> "folder:<root>\\<first sub-folder>";
  * order inside a publisher = sha256(path) ascending (no file content involved), duplicates by content SHA-256
    are skipped and the next file of the same publisher is taken;
  * per-publisher cap K = the largest K with K <= 0.15 * sum(min(n_p, K)), then lowered one step at a time until
    every publisher is <= 15% of the final sample after the duplicate skips.
Per-file SHA-256 lists stay in .tmp/task24 (gitignored); only aggregates are reported.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
OUT = REPO / ".tmp" / "task24"
MIB = 1024 * 1024
LO, HI, MID = 8 * MIB, 32 * MIB, 16 * MIB
CAP_SHARE = 0.15
THRESHOLD_ROUNDED = 0.6343   # as written in the decision rule; the exact product value comes from the manifest


def product_threshold() -> float:
    m = json.loads((REPO / "research/ember2024_detector/artifacts/model_manifest.json").read_text(encoding="utf-8"))
    return float(m["threshold_selection"]["primary_threshold"])
CODEVIEW_TARGETS_MIB = (10, 14, 18, 24, 30)
_DROP = re.compile(r"\(r\)|®|™|[.,]|\b(inc|ltd|llc|gmbh|co|corp|corporation|company|limited|s\.?a)\b")


def NORMALISE(company: str) -> str:
    return " ".join(_DROP.sub(" ", (company or "").lower()).split())


def publisher(row) -> str:
    name = NORMALISE(row.get("company") or "")
    if name:
        return name
    rel = Path(row["path"]).relative_to(row["root"]).parts
    return "folder:" + str(Path(row["root"]) / (rel[0] if len(rel) > 1 else ""))


def is_pe(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
        if head[:2] != b"MZ" or len(head) < 64:
            return False
        off = int.from_bytes(head[0x3C:0x40], "little")
        if off + 4 <= len(head):
            return head[off:off + 4] == b"PE\0\0"
        with open(path, "rb") as f:
            f.seek(off)
            return f.read(4) == b"PE\0\0"
    except OSError:
        return False


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(MIB), b""):
            h.update(block)
    return h.hexdigest()


def cap_k(sizes) -> int:
    best = 0
    for k in range(1, max(sizes) + 1):
        if k <= CAP_SHARE * sum(min(n, k) for n in sizes):
            best = k
    return best


def wilson(x: int, n: int, z: float = 1.959963984540054):
    if n == 0:
        return None
    p = x / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def rate(x, n):
    return {"x": x, "n": n, "rate": (x / n) if n else None, "wilson95": wilson(x, n)}


# ---------------------------------------------------------------------------------------------------- collect
def collect(_args):
    raw = json.loads((OUT / "candidates_raw.json").read_text(encoding="utf-8-sig"))
    groups = {}
    for row in raw:
        if LO < int(row["size"]) <= HI and Path(row["path"]).suffix.lower() in (".exe", ".dll"):
            groups.setdefault(publisher(row), []).append(row)
    for rows in groups.values():
        rows.sort(key=lambda r: hashlib.sha256(r["path"].encode("utf-8")).hexdigest())
    hashes = {}

    def pick(k):
        seen, sample, skipped = set(), [], {"not_pe": 0, "duplicate_sha": 0, "unreadable": 0}
        for pub in sorted(groups):
            taken = 0
            for row in groups[pub]:
                if taken >= k:
                    break
                if row["path"] not in hashes:
                    hashes[row["path"]] = (sha256_file(row["path"]) if is_pe(row["path"]) else "NOT_PE")
                sha = hashes[row["path"]]
                if sha == "NOT_PE":
                    skipped["not_pe"] += 1
                    continue
                if sha in seen:
                    skipped["duplicate_sha"] += 1
                    continue
                seen.add(sha)
                taken += 1
                sample.append({"path": row["path"], "size": int(row["size"]), "sha256": sha, "publisher": pub})
        shares = {}
        for x in sample:
            shares[x["publisher"]] = shares.get(x["publisher"], 0) + 1
        return sample, skipped, (max(shares.values()) / len(sample) if sample else 1.0)

    # K from the candidate counts, then lowered one step at a time until every publisher is <= 15% AFTER the
    # duplicate-SHA skips (fixed 2026-12-17 before any score existed: the first pass gave 16.8%).
    k0 = k = cap_k([len(v) for v in groups.values()])
    sample, skipped, share = pick(k)
    while share > CAP_SHARE and k > 1:
        k -= 1
        sample, skipped, share = pick(k)
    info = {"candidates": len(raw), "publishers": len(groups), "cap_k_initial": k0, "cap_k": k, "n": len(sample),
            "skipped": skipped, "max_publisher_share": share,
            "band_8_16": sum(1 for x in sample if x["size"] <= MID),
            "band_16_32": sum(1 for x in sample if x["size"] > MID)}
    (OUT / "sample.json").write_text(json.dumps({"info": info, "sample": sample}, indent=1), encoding="utf-8")
    print(json.dumps(info, indent=1))


# ------------------------------------------------------------------------------------------------------- scan
def _job_probe():
    """Record PeakJobMemoryUsed of every D6 job, tagged with the adapter script it ran (measurement only)."""
    from orchestrator import execution_control as EC
    log = []
    orig_run = EC.ExecutionControl.run
    orig_init, orig_close = EC.WindowsJob.__init__, EC.WindowsJob.close
    state = {"tag": None}

    def init(self, *a, **kw):
        orig_init(self, *a, **kw)
        self._t24_tag = state["tag"]

    def close(self):
        try:
            if getattr(self, "handle", None):
                log.append({"tool": self._t24_tag, "peak_bytes": int(self.peak_job_memory()),
                            "limit_bytes": self.memory_limit_bytes})
        except OSError:
            pass
        return orig_close(self)

    def run(self, argv, *a, **kw):
        script = next((Path(x).name for x in argv[1:] if str(x).endswith(".py")), Path(argv[0]).name)
        state["tag"] = script
        try:
            return orig_run(self, argv, *a, **kw)
        finally:
            state["tag"] = None
    EC.WindowsJob.__init__, EC.WindowsJob.close, EC.ExecutionControl.run = init, close, run
    return log


def scan(args):
    from dacn import commands
    from dacn.config import AppConfig
    data = json.loads((OUT / "sample.json").read_text(encoding="utf-8"))
    home = Path(tempfile.gettempdir()) / "t24_scan_home"
    home.mkdir(exist_ok=True)
    cfg = AppConfig.from_home(str(home))
    log = _job_probe()
    out_path = OUT / "scan_rows.jsonl"
    done = set()
    if out_path.exists():
        done = {json.loads(l)["sha256"] for l in out_path.read_text(encoding="utf-8").splitlines() if l.strip()}
    todo = [s for s in data["sample"] if s["sha256"] not in done][: args.limit or None]
    for i, s in enumerate(todo, 1):
        start, mark = time.monotonic(), len(log)
        try:
            rec = commands.scan_one(cfg, s["path"], fast=True)
            err = None
        except Exception as exc:   # recorded, never dropped
            rec, err = {}, f"{type(exc).__name__}: {exc}"[:300]
        row = {"sha256": s["sha256"], "size": s["size"], "publisher": s["publisher"],
               "wall_s": round(time.monotonic() - start, 2), "harness_error": err,
               "overall_status": rec.get("overall_status"), "triage_status": rec.get("triage_status"),
               "error": rec.get("error"), "detector_verdict": rec.get("detector_verdict"),
               "t0_missing": rec.get("t0_missing"), "latency_s": rec.get("latency_s"), "jobs": log[mark:]}
        row.update(_detector(cfg, rec.get("case_id")))
        with out_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        print(f"[{i}/{len(todo)}] {s['size'] / MIB:5.1f} MiB {row['overall_status']} {row.get('raw_score')} "
              f"{row['wall_s']}s", flush=True)


def _detector(cfg, case_id):
    """Raw score / threshold / label of the committed static prediction (trusted Node C record)."""
    if not case_id:
        return {"raw_score": None}
    import case_manager as cm
    state = cm.read_json(cm.case_path(cfg.cases_dir, case_id))
    for e in reversed(state.get("evidence", [])):
        v = e.get("value") if isinstance(e.get("value"), dict) else {}
        if "raw_score" in v and "threshold" in v:
            return {"raw_score": v["raw_score"], "threshold": v["threshold"], "predicted_label": v.get("predicted_label"),
                    "model_id": v.get("model_id")}
    return {"raw_score": None}


# --------------------------------------------------------------------------------------------------- codeview
def codeview(_args):
    """Real code_view_adapter.run() on 5 benign files near 10/14/18/24/30 MiB (only MAX_PE_BYTES lifted)."""
    from investigation_v4 import code_view_adapter as A
    from investigation_v4 import rea_tools as RT
    from orchestrator.execution_control import SCRATCH_JOB_MEMORY_LIMIT_BYTES, remove_generated_tree
    data = json.loads((OUT / "sample.json").read_text(encoding="utf-8"))["sample"]
    picks, used = [], set()
    for t in CODEVIEW_TARGETS_MIB:
        cands = [s for s in data if 10 * MIB <= s["size"] <= HI and s["sha256"] not in used]
        best = min(cands, key=lambda s: (abs(s["size"] - t * MIB), s["sha256"]))
        used.add(best["sha256"])
        picks.append(best)
    tools = RT.load()
    A.MAX_PE_BYTES = HI
    log = _job_probe()   # the adapter's own job around rea + Ghidra; D6 would add a 6 GiB job around it
    rows = []
    for s in picks:
        work = Path(tempfile.mkdtemp(prefix="t24cv-", dir=Path(tempfile.gettempdir())))
        target = work / "target.bin"
        target.write_bytes(Path(s["path"]).read_bytes())
        start, mark = time.monotonic(), len(log)
        out = A.run(Path(tools["local_path"]), target, dict(A.ARGS))
        rows.append({"size_mib": round(s["size"] / MIB, 1), "publisher": s["publisher"], "status": out["status"],
                     "error_code": out["error_code"], "partial": out["partial"], "functions": len(out["functions"]),
                     "candidates_total": out["candidates_total"], "timings": out["timings"],
                     "wall_s": round(time.monotonic() - start, 1),
                     "peak_mib": round(max([j["peak_bytes"] for j in log[mark:]] or [0]) / MIB, 1),
                     "scratch_cap_mib": SCRATCH_JOB_MEMORY_LIMIT_BYTES // MIB})
        remove_generated_tree(work)
        print(json.dumps(rows[-1]), flush=True)
    (OUT / "codeview_rows.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")


# ---------------------------------------------------------------------------------------------------- malware
def malware(_args):
    """TASK 14 run_001 stored EMBER2024 scores (VM export, verified by SHA-256), primary malware > 8 MiB."""
    from evaluation.task14_detector_eval import analyze as T14
    zip_path, labels_path = Path(r"D:\dacn_task14\in\safe_export_001.zip"), Path(r"D:\dacn_task14\in\labels_export.csv")
    results14 = json.loads((REPO / "evaluation/task14_detector_eval/run_001/results.json").read_text(encoding="utf-8"))
    expect = results14["inputs"]["results"]["input_sha256"]
    if not zip_path.is_file() or sha256_file(str(zip_path)) != expect:
        out = {"status": "NOT_RUN", "reason": "stored TASK 14 export missing or SHA-256 differs"}
    else:
        # Same population as TASK 14 run_001 "primary malware" (analyze.analyze): MALICIOUS, not dual-use, in plan.
        results, _meta = T14.load_results(zip_path)
        labels, _ = T14.load_labels(labels_path)
        plan, _ = T14.load_plan(Path(r"D:\dacn_task14\in\selection_plan.csv"))
        rows = T14.join(results, labels)
        primary = [r for r in rows if r["label"] == "MALICIOUS" and not r["dual_use"] and r["sha256"] in plan]
        thr = product_threshold()
        out = {"status": "ANALYZED", "kind": "DEV/post-hoc (stored scores, VM run 2026-12-13)", "threshold": thr,
               "check_gt8_matches_run001": None}
        for name, lo, hi in (("8_32", LO, HI), ("8_16", LO, MID), ("16_32", MID, HI), ("gt_8", LO, 1 << 62)):
            part = [r for r in primary if lo < r["size_bytes"] <= hi]
            ok = [r for r in part if r["status"] == "OK" and r["score2024"] is not None]
            hits = sum(r["score2024"] >= thr for r in ok)
            out[name] = {"n_planned": len(part), "n_scored": len(ok), "tpr_ok_only": rate(hits, len(ok)),
                         "tpr_itt": rate(hits, len(part))}
        out["check_gt8_matches_run001"] = (out["gt_8"]["n_planned"], out["gt_8"]["n_scored"]) == (59, 48)
    (OUT / "malware_posthoc.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


# -------------------------------------------------------------------------------------------------- summarize
def summarize(_args):
    rows = [json.loads(l) for l in (OUT / "scan_rows.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    out = {"n_rows": len(rows)}
    for name, lo, hi in (("all", LO, HI), ("8_16", LO, MID), ("16_32", MID, HI)):
        band = [r for r in rows if lo < r["size"] <= hi]
        scored = [r for r in band if isinstance(r.get("raw_score"), (int, float))]
        alerts = sum(r["raw_score"] >= r["threshold"] for r in scored)   # the committed product threshold
        jobs = [j for r in band for j in r["jobs"]]
        lat = sorted(r["wall_s"] for r in band)
        per_tool = {}
        for j in jobs:
            t = per_tool.setdefault(j["tool"] or "?", {"n": 0, "max_peak_mib": 0.0, "near_limit": 0})
            t["n"] += 1
            t["max_peak_mib"] = max(t["max_peak_mib"], round(j["peak_bytes"] / MIB, 1))
            t["near_limit"] += int(bool(j["limit_bytes"]) and j["peak_bytes"] >= j["limit_bytes"] - 8 * MIB)
        statuses = {}
        for r in band:
            statuses[str(r.get("overall_status"))] = statuses.get(str(r.get("overall_status")), 0) + 1
        missing = {}
        for r in band:
            for m in r.get("t0_missing") or []:
                key = f"{m.get('tool_id')}:{m.get('outcome')}:{m.get('reason_code')}"
                missing[key] = missing.get(key, 0) + 1
        out[name] = {"n": len(band), "scored": len(scored), "not_scored": len(band) - len(scored),
                     "fpr": rate(alerts, len(scored)), "statuses": statuses, "t0_missing": missing,
                     "wall_s_p50": statistics.median(lat) if lat else None,
                     "wall_s_p95": lat[min(len(lat) - 1, math.ceil(0.95 * len(lat)) - 1)] if lat else None,
                     "wall_s_max": lat[-1] if lat else None, "per_tool": per_tool,
                     "thresholds_seen": sorted({r.get("threshold") for r in scored})}
    (OUT / "summary.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps(out, indent=1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=("collect", "scan", "codeview", "malware", "summarize"))
    ap.add_argument("--limit", type=int, default=0)
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    {"collect": collect, "scan": scan, "codeview": codeview, "malware": malware, "summarize": summarize}[a.step](a)


if __name__ == "__main__":
    main()
