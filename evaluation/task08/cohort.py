"""TASK 08 S2: deterministic TP/TN/FP/FN cohort from the EMBER2018 v2 TEST split (FEATURE_RECORD_REPLAY).

Streams the jsonl (never copied into the repo). Selection is seed-keyed: for each label the K
records with the smallest sha256("task08-cohort-v1:<seed>:<sha>") are scored with the frozen
LightGBM model (vector from the record, as TASK 05C) at the locked threshold, bucketed by
correctness, TASK 05C audit SHAs are excluded, and the first 10 per bucket (by key) form the cohort;
the next 1 per bucket forms the DEV smoke set (outside the cohort).

Outputs (write-once, NEW directory):
  <records-dir>/<alias>.json       feature-only staged records (no label/avclass/appeared/md5), written ONLY
                                   under the gitignored runtime dir (review High, 2026-11-28); never committed
  cohort_manifest.json             alias, record sha256, claimed PE sha256 (no labels, no bucket)
  EVALUATOR_ONLY/reference.json    label, avclass, appeared, bucket, raw score, prediction, provenance
"""
from __future__ import annotations

import argparse
import hashlib
import heapq
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_JSONL = Path(r"D:\datasets\ember2018-v2\test_features.jsonl")
AUDIT_05C = ROOT / "evaluation/task05c/results/audit_manifest.json"
VERSION = "task08-cohort-v1"
BUCKETS = ("TP", "TN", "FP", "FN")
RECORDS = ROOT / "evaluation/task08/runtime/cohort_v1_records"   # gitignored


def record_path(alias: str, records_dir: Path = RECORDS) -> Path:
    return records_dir / f"{alias}.json"


def load_record(case, records_dir: Path = RECORDS) -> bytes:
    """Materialized record bytes, verified against the committed manifest SHA-256 (fail closed)."""
    p = record_path(case["alias"], records_dir)
    if not p.exists():
        raise FileNotFoundError(f"RECORD_NOT_MATERIALIZED {case['alias']}: run `python -m evaluation.task08.cohort materialize`")
    data = p.read_bytes()
    if hashlib.sha256(data).hexdigest() != case["record_sha256"]:
        raise ValueError(f"RECORD_SHA_MISMATCH {case['alias']}")
    return data


def materialize(cohort: Path, records_dir: Path = RECORDS, jsonl: Path = DEFAULT_JSONL) -> dict:
    """Re-extract the manifest's records from the EMBER jsonl (stream) into the runtime dir; verify SHA."""
    from investigation_v4 import feature_record as FR
    cases = json.loads((cohort / "cohort_manifest.json").read_text(encoding="utf-8"))["cases"]
    want = {c["claimed_pe_sha256"]: c for c in cases}
    records_dir.mkdir(parents=True, exist_ok=True)
    found = 0
    with open(jsonl, encoding="utf-8") as f:
        for line in f:
            sha = line[12:76] if line.startswith('{"sha256": "') else json.loads(line)["sha256"]
            c = want.get(sha)
            if c is None:
                continue
            data = FR.stage_bytes(json.loads(line))
            if hashlib.sha256(data).hexdigest() != c["record_sha256"]:
                raise ValueError(f"RECORD_SHA_MISMATCH {c['alias']}")
            record_path(c["alias"], records_dir).write_bytes(data)
            found += 1
    if found != len(cases):
        raise RuntimeError(f"materialized {found}/{len(cases)} records")
    return {"materialized": found, "records_dir": str(records_dir)}


def key(seed: int, sha: str) -> str:
    return hashlib.sha256(f"{VERSION}:{seed}:{sha}".encode()).hexdigest()


def bucket(label: int, pred: int) -> str:
    return {(1, 1): "TP", (0, 0): "TN", (0, 1): "FP", (1, 0): "FN"}[(label, pred)]


def select(jsonl: Path, seed: int, k: int):
    heaps = {0: [], 1: []}
    n = 0
    with open(jsonl, encoding="utf-8") as f:
        for line in f:
            sha = line[12:76] if line.startswith('{"sha256": "') else None
            rec = None
            if sha is None or len(sha) != 64:
                rec = json.loads(line)
                sha = rec["sha256"]
            label = None
            i = line.find('"label":')
            if i >= 0:
                label = int(line[i + 8:i + 12].strip().split(",")[0].strip())
            if label not in (0, 1):
                continue
            n += 1
            kk = key(seed, sha)
            h = heaps[label]
            item = (_neg(kk), sha, line)
            if len(h) < k:
                heapq.heappush(h, item)
            elif item[0] > h[0][0]:
                heapq.heapreplace(h, item)
    return heaps, n


def _neg(hexkey: str):
    return tuple(-b for b in bytes.fromhex(hexkey))  # max-heap on key


def main(argv=None):
    from research.independent_static_ml import ember_v2
    from investigation_v4 import feature_record as FR
    import lightgbm as lgb
    import numpy as np
    from dacn.investigation import MODEL_PATH, load_model_manifest

    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["materialize"]:
        mp = argparse.ArgumentParser(description="materialize cohort records into the gitignored runtime dir")
        mp.add_argument("--cohort", type=Path, default=ROOT / "evaluation/task08/cohort_v1")
        mp.add_argument("--jsonl", type=Path, default=DEFAULT_JSONL)
        m = mp.parse_args(argv[1:])
        print(json.dumps(materialize(m.cohort, jsonl=m.jsonl)))
        return
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--jsonl", type=Path, default=DEFAULT_JSONL)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--records-dir", type=Path, default=RECORDS)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--k", type=int, default=6000)
    ap.add_argument("--per-bucket", type=int, default=10)
    a = ap.parse_args(argv)
    if a.out.exists():
        raise FileExistsError(f"NEW_VERSION_REQUIRED: {a.out}")
    man = load_model_manifest()
    threshold = float(man["threshold_selection"]["primary_threshold"])
    excluded = {s["sha256"] for s in json.loads(AUDIT_05C.read_text(encoding="utf-8"))["audit_samples"]}
    heaps, n_labeled = select(a.jsonl, a.seed, a.k)
    cands = sorted(((key(a.seed, sha), sha, line) for h in heaps.values() for _, sha, line in h))
    booster = lgb.Booster(model_file=str(MODEL_PATH))
    recs = [json.loads(line) for _, _, line in cands]
    scores = booster.predict(np.vstack([ember_v2.process_raw_record(r) for r in recs]))
    by = {b: [] for b in BUCKETS}
    n_excl = 0
    for (kk, sha, _), rec, s in zip(cands, recs, scores):
        if sha in excluded:
            n_excl += 1
            continue
        by[bucket(int(rec["label"]), int(s >= threshold))].append((kk, rec, float(s)))
    pool = {b: len(v) for b, v in by.items()}
    for b in BUCKETS:
        if len(by[b]) < a.per_bucket + 1:
            raise RuntimeError(f"bucket {b} has only {len(by[b])} candidates; raise --k")
    cohort = sorted((x + (b,) for b in BUCKETS for x in by[b][:a.per_bucket]), key=lambda t: t[0])
    smoke = sorted((by[b][a.per_bucket] + (b,) for b in BUCKETS), key=lambda t: t[0])
    a.out.mkdir(parents=True)
    (a.out / "EVALUATOR_ONLY").mkdir()
    a.records_dir.mkdir(parents=True, exist_ok=True)
    manifest, ref = [], []
    for prefix, rows in (("sample", cohort), ("smoke", smoke)):
        for i, (kk, rec, s, b) in enumerate(rows, 1):
            alias = f"{prefix}_{i:04d}"
            data = FR.stage_bytes(rec)
            record_path(alias, a.records_dir).write_bytes(data)
            rsha = hashlib.sha256(data).hexdigest()
            manifest.append({"alias": alias, "set": "COHORT" if prefix == "sample" else "DEV_SMOKE",
                             "record_file": f"records/{alias}.json", "record_sha256": rsha,
                             "claimed_pe_sha256": rec["sha256"]})
            ref.append({"alias": alias, "set": manifest[-1]["set"], "record_sha256": rsha, "claimed_pe_sha256": rec["sha256"],
                        "label": int(rec["label"]), "avclass": rec.get("avclass"), "appeared": rec.get("appeared"),
                        "bucket": b, "raw_score": s, "predicted_label": "malicious" if s >= threshold else "benign",
                        "selection_key": kk})
    prov = {"version": VERSION, "dataset": "EMBER2018 v2 test split", "jsonl": str(a.jsonl), "seed": a.seed, "k": a.k,
            "per_bucket": a.per_bucket, "labeled_records_streamed": n_labeled, "threshold": threshold,
            "model_id": man["model_id"], "model_sha256": man["model_sha256"], "excluded_05c_in_candidates": n_excl,
            "excluded_05c_total": len(excluded), "candidate_pool_by_bucket": pool,
            "track": "FEATURE_RECORD_REPLAY", "identity_strength": "PARTIAL"}
    (a.out / "cohort_manifest.json").write_text(json.dumps({"provenance": {k: prov[k] for k in ("version", "dataset", "seed", "track", "identity_strength")},
                                                            "cases": manifest}, indent=1), encoding="utf-8")
    (a.out / "EVALUATOR_ONLY" / "reference.json").write_text(json.dumps({"provenance": prov, "cases": ref}, indent=1),
                                                             encoding="utf-8")
    print(json.dumps(prov, indent=1))


if __name__ == "__main__":
    main()
