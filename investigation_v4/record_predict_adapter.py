"""TASK 08 pinned D5 adapter: LightGBM prediction from a staged EMBER_FEATURE_RECORD (FEATURE_RECORD_REPLAY).

Same frozen model/threshold as research/independent_static_ml/d5_adapter.py. The 2381-dim vector is
built from the record's raw feature groups with ember_v2.process_raw_record (as in TASK 05C); no PE
is parsed. Rejects PE bytes. Emits static-prediction-v1; `target_sha256` is the SHA of the staged
record file (the bound identity); the dataset's PE SHA is reported only as a claim in limitations.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from investigation_v4 import feature_record  # noqa: E402
from research.independent_static_ml import FEATURE_COUNT, FEATURE_VERSION, ember_v2  # noqa: E402

EXTRACTOR = {"name": "ember_feature_record_replay", "version": "1"}


def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def _fail(msg):
    sys.stderr.write(f"record_predict_adapter: {msg}\n")
    sys.exit(2)


def main():
    ap = argparse.ArgumentParser()
    for k in ("--model", "--expected-model-sha256", "--model-id", "--target", "--arguments-json"):
        ap.add_argument(k, required=True)
    ap.add_argument("--threshold", required=True, type=float)
    a = ap.parse_args()
    if json.loads(a.arguments_json).get("feature_version") != FEATURE_VERSION:
        _fail("unsupported feature_version")
    model_sha = _sha(a.model)
    if model_sha != a.expected_model_sha256.lower():
        _fail("model digest mismatch; refusing to predict")
    with open(a.target, "rb") as f:
        data = f.read(feature_record.MAX_BYTES + 1)
    try:
        obj = feature_record.parse_bytes(data)
        vec = ember_v2.process_raw_record(feature_record.features(obj))
    except Exception as exc:
        _fail(f"record rejected: {type(exc).__name__}: {exc}")
    import lightgbm as lgb
    booster = lgb.Booster(model_file=a.model)
    if booster.num_feature() != FEATURE_COUNT:
        _fail("model/feature-count mismatch")
    score = float(booster.predict(vec.reshape(1, -1))[0])
    cls = int(score >= a.threshold)
    extractor = dict(EXTRACTOR, lief_version="N/A (EMBER2018 record; dataset built with LIEF 0.9.0)")
    payload = {"schema_version": "static-prediction-v1", "feature_version": FEATURE_VERSION,
               "feature_count": FEATURE_COUNT, "extractor": extractor,
               "target_sha256": hashlib.sha256(data).hexdigest(), "model_id": a.model_id, "model_sha256": model_sha,
               "threshold": a.threshold, "raw_score": score, "score_is_calibrated_probability": False,
               "predicted_label": "malicious" if cls else "benign", "predicted_class": cls, "parser_status": "OK",
               "limitations": ["FEATURE_RECORD_REPLAY: vector built from an EMBER2018 feature record (as TASK 05C); no PE bytes were parsed.",
                               "Bound identity is the staged record file; the PE SHA-256 is a dataset claim (identity_strength PARTIAL).",
                               "Raw LightGBM score; NOT a calibrated probability.",
                               "Static analysis only; no runtime/dynamic behaviour observed."]}
    sys.stdout.write(json.dumps(payload, ensure_ascii=True))


if __name__ == "__main__":
    main()
