"""TASK 16 step 2: EMBER2024 threshold v2 from the OFFICIAL EMBER2024 PE test set (Owner 2026-12-13).

Reads the official feature JSONL files (Win32/Win64/Dot_Net test zips, features + labels only, no binaries) straight
from the zips, vectorizes them with the SAME vendored thrember code the product uses, scores them with the product
model, and picks the score cut-off at FPR 1% and 0.1% on the test BENIGN rows. Rows with label null (unlabeled) are
excluded and counted. The official JSONL lists every file TWICE (two rows with the same sha256 and label that differ
only in the capa `caps` field), so rows are de-duplicated by sha256: the first row is kept, and the duplicate must carry
the same label and identical feature groups or the run fails. Per-row scores are written outside Git (--scores-out); only aggregates go to --out.

Rule (same as the product): score >= threshold => malicious. For a target FPR f over n benign rows the threshold is
the smallest float strictly above the (floor(f*n)+1)-th highest benign score, so at most floor(f*n) benign rows are
flagged (ties never push FPR above the target).
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import sys
import time
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

SCRIPT_VERSION = "task16-threshold-v2-script-v2"   # v2: dedupe by sha256 (v1 counted every file twice)
ZIPS = ("Win32_test.zip", "Win64_test.zip", "Dot_Net_test.zip")
TARGETS = (0.01, 0.001)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 22), b""):
            h.update(block)
    return h.hexdigest()


FEATURE_KEYS = None


def _feature_digest(obj):
    """Digest of the feature groups the extractor reads (metadata such as caps/family/tags excluded)."""
    keys = FEATURE_KEYS or sorted(obj)
    return hashlib.sha256(json.dumps({k: obj.get(k) for k in keys}, sort_keys=True).encode()).hexdigest()


def threshold_at(benign_desc, fpr):
    import numpy as np
    k = math.floor(fpr * len(benign_desc))
    return float(np.nextafter(benign_desc[k], np.float64(2.0))), k


def rates(scores, labels, t):
    import numpy as np
    mal, ben = scores[labels == 1], scores[labels == 0]
    return {"tpr": float((mal >= t).mean()), "tp": int((mal >= t).sum()), "n_malicious": int(mal.size),
            "fpr": float((ben >= t).mean()), "fp": int((ben >= t).sum()), "n_benign": int(ben.size)}


def wilson(k, n, z=1.959963984540054):
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def main(argv=None):
    import lightgbm as lgb
    import numpy as np
    from sklearn.metrics import roc_auc_score
    from dacn import investigation as inv
    from research.ember2024_detector import extractor as X

    ap = argparse.ArgumentParser()
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--scores-out", required=True, help="per-row scores (.npz), outside Git")
    ap.add_argument("--run001-zip", required=True, help="TASK 14 safe_export_001.zip (DEV comparison only)")
    ap.add_argument("--run001-labels", required=True)
    ap.add_argument("--batch", type=int, default=4096)
    args = ap.parse_args(argv)

    manifest = inv.load_model_manifest("ember2024")
    booster = lgb.Booster(model_file=str(inv.EMBER2024_MODEL_PATH))
    fx = X.load_features_module().PEFeatureExtractor()
    global FEATURE_KEYS
    FEATURE_KEYS = sorted(fe.name for fe in fx.features)
    data_dir = Path(args.data_dir)
    inputs, scores, labels, sources = [], [], [], []
    counts, seen = {}, {}
    t0 = time.time()
    for name in ZIPS:
        zpath = data_dir / name
        inputs.append({"file": name, "bytes": zpath.stat().st_size, "sha256": sha256_file(zpath)})
        c = counts[name] = {"rows": 0, "duplicate_rows": 0, "benign": 0, "malicious": 0, "unlabeled": 0,
                            "members": []}
        with zipfile.ZipFile(zpath) as z:
            for member in sorted(z.namelist()):
                if not member.endswith(".jsonl"):
                    continue
                c["members"].append(member)
                batch, blabels = [], []
                with z.open(member) as raw:
                    for line in io.TextIOWrapper(raw, encoding="utf-8"):
                        obj = json.loads(line)
                        c["rows"] += 1
                        fp = _feature_digest(obj)
                        prev = seen.get(obj["sha256"])
                        if prev is not None:
                            if prev != (obj.get("label"), fp):
                                raise SystemExit(f"duplicate sha256 with different label/features: {obj['sha256']}")
                            c["duplicate_rows"] += 1
                            continue
                        seen[obj["sha256"]] = (obj.get("label"), fp)
                        label = obj.get("label")
                        if label not in (0, 1):
                            c["unlabeled"] += 1
                            continue
                        c["benign" if label == 0 else "malicious"] += 1
                        batch.append(fx.process_raw_features(obj))
                        blabels.append(label)
                        if len(batch) >= args.batch:
                            scores.append(booster.predict(np.vstack(batch)))
                            labels.extend(blabels)
                            batch, blabels = [], []
                    if batch:
                        scores.append(booster.predict(np.vstack(batch)))
                        labels.extend(blabels)
                sources.extend([name] * (len(labels) - len(sources)))
                print(f"{member}: {c['rows']} rows so far, {time.time() - t0:.0f}s", flush=True)
    scores = np.concatenate(scores).astype(np.float64)
    labels = np.asarray(labels, dtype=np.int8)
    np.savez_compressed(args.scores_out, scores=scores, labels=labels, sources=np.asarray(sources))

    benign_desc = np.sort(scores[labels == 0])[::-1]
    result = {"script_version": SCRIPT_VERSION,
              "evidence": "Official EMBER2024 PE test set (features + labels from the dataset authors), scored "
                          "with the product extractor/model. Independent of TASK 14 run_001. Deterministic.",
              "dataset": {"repo": "https://huggingface.co/datasets/joyce8/EMBER2024",
                          "revision": "3d23efef7c0f0b702c5024400cfff4c3744a3832", "inputs": inputs,
                          "counts": counts},
              "model": {"model_id": manifest["model_id"], "model_sha256": manifest["model_sha256"]},
              "extractor_sha256": {"features.py": X.FEATURES_SHA256, "pefile_warnings.txt": X.WARNINGS_SHA256},
              "n_scored": int(scores.size), "n_benign": int((labels == 0).sum()),
              "n_malicious": int((labels == 1).sum()),
              "roc_auc": float(roc_auc_score(labels, scores)),
              "seconds": round(time.time() - t0, 1), "thresholds": {}}

    run001 = _run001(args.run001_zip, args.run001_labels)
    for f in TARGETS:
        t, k = threshold_at(benign_desc, f)
        r = rates(scores, labels, t)
        r["tpr_wilson95"] = wilson(r["tp"], r["n_malicious"])
        entry = {"target_fpr": f, "allowed_fp": k, "threshold": t, "test": r}
        for part in ZIPS:
            m = np.asarray(sources) == part
            entry.setdefault("test_by_file", {})[part] = rates(scores[m], labels[m], t)
        if run001:
            rr = rates(run001["scores"], run001["labels"], t)
            rr["tpr_wilson95"] = wilson(rr["tp"], rr["n_malicious"])
            entry["run_001_DEV"] = rr
        result["thresholds"][f"fpr_{f}"] = entry
    dev = 0.9
    result["dev_threshold_0_9"] = {"threshold": dev, "test": rates(scores, labels, dev),
                                   **({"run_001_DEV": rates(run001["scores"], run001["labels"], dev)} if run001 else {})}
    Path(args.out).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in result.items() if k in ("n_scored", "roc_auc", "thresholds", "dev_threshold_0_9")}, indent=1))


def _run001(zip_path, labels_path):
    """TASK 14 run_001 2024 scores (status OK only). DEV: the DEV threshold was chosen on this data."""
    import csv
    import numpy as np
    z = zipfile.ZipFile(zip_path)
    rows = list(csv.DictReader(io.TextIOWrapper(z.open("results.csv"), encoding="utf-8")))
    lab = {r["sample_id"]: r["label"] for r in csv.DictReader(open(labels_path, encoding="utf-8"))}
    s, y = [], []
    for r in rows:
        if r["status"] == "OK" and lab.get(r["sample_id"]) in ("BENIGN", "MALICIOUS"):
            s.append(float(r["score2024"]))
            y.append(1 if lab[r["sample_id"]] == "MALICIOUS" else 0)
    return {"scores": np.asarray(s), "labels": np.asarray(y)}


if __name__ == "__main__":
    main()
