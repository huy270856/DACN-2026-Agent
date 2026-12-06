"""Feature compatibility sanity check, NOT coordinate-wise equality verification.

Scores independent vectors using the official EMBER2018 model. High AUC shows
useful compatibility on the sampled records, but differences in unused or weak
features may preserve ranking and AUC. This cannot prove vector equality,
ordering equality, or raw-PE extractor parity. See PARITY_CORRECTION.md.

The official model is NOT the TASK 05A deliverable model. Historical artifact
parity_check.json is frozen and retains its original, overstated interpretation.

Usage (from repo root):
    python -m research.independent_static_ml.parity_check \
        --data D:/datasets/ember2018-v2 \
        --official-model D:/datasets/ember2018-v2/ember_model_2018.txt \
        --n 20000 \
        --out <new-output-path.json>
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from sklearn.metrics import roc_auc_score

from . import dataset, manifests


def main(argv=None):
    ap = argparse.ArgumentParser(description="EMBER v2 feature compatibility sanity check (not equality)")
    ap.add_argument("--data", required=True)
    ap.add_argument("--official-model", required=True)
    ap.add_argument("--n", type=int, default=20000)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)

    import lightgbm as lgb

    X, y, shas, appeared, stats = dataset.vectorize_files(
        args.data, dataset.TEST_FILES, keep_labels=(0, 1), max_records=args.n)
    booster = lgb.Booster(model_file=args.official_model)
    scores = booster.predict(np.asarray(X))
    auc = float(roc_auc_score(y, scores))

    report = {
        "check_version": "feature-compatibility-sanity-v1",
        "purpose": "feature compatibility sanity check only; NOT vector equality or the TASK 05A deliverable",
        "official_model_file": args.official_model,
        "official_model_sha256": manifests.sha256_file(args.official_model),
        "n_samples": int(X.shape[0]),
        "n_benign": int((y == 0).sum()),
        "n_malicious": int((y == 1).sum()),
        "independent_features_vs_official_model_auc": auc,
        "interpretation": ("High AUC supports compatibility with this official model on these records. "
                           "It does not prove coordinate-wise feature equality, correct ordering of every "
                           "feature, or parity of the raw-PE extractor."),
        "model_num_feature": int(booster.num_feature()),
    }
    # Historical/frozen results must never be overwritten by a diagnostic rerun.
    with Path(args.out).open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(json.dumps({"parity_auc": round(auc, 6),
                      "n": int(X.shape[0])}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
