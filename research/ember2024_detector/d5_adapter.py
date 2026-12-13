"""D5 provider adapter (TASK 16): official EMBER2024_PE LightGBM + thrember feature version 3 (read-only).

Invoked by the trusted D5 executor as a PINNED subprocess, same command shape as the 2018 adapter:

    <python.exe> -I <this script>
        --model <EMBER2024_PE.model> --expected-model-sha256 <hex>
        --model-id <id> --threshold <float>
        --target <staged-file> --arguments-json <canonical-object>

Contract (unchanged from research/independent_static_ml/d5_adapter.py):
  * The target is READ ONLY and never executed.
  * Model path, digest, id and threshold are TRUSTED installer values, never from the target or the agent.
  * Any extraction/parse failure exits NON-ZERO with a short stderr reason; no prediction, no fallback vector.
  * On success prints exactly one static-prediction-v2 JSON object to stdout.
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from research.ember2024_detector import (EXTRACTOR_NAME, EXTRACTOR_VERSION, FEATURE_COUNT,  # noqa: E402
                                         FEATURE_VERSION, SCHEMA_VERSION, SOURCE_REVISION)
from research.ember2024_detector import extractor  # noqa: E402


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _fail(msg, code=2):
    sys.stderr.write(f"d5_adapter_2024: {msg}\n")
    sys.exit(code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--expected-model-sha256", required=True)
    ap.add_argument("--model-id", required=True)
    ap.add_argument("--threshold", required=True, type=float)
    ap.add_argument("--target", required=True)
    ap.add_argument("--arguments-json", required=True)
    args = ap.parse_args()

    options = json.loads(args.arguments_json)
    if options.get("feature_version") != FEATURE_VERSION:
        _fail(f"unsupported feature_version: {options.get('feature_version')!r}")

    model_sha = _sha256_file(args.model)
    if model_sha != args.expected_model_sha256.lower():
        _fail("model digest mismatch; refusing to predict")

    try:
        res = extractor.extract_from_file(args.target)
    except extractor.ExtractorIntegrityError as exc:
        _fail(str(exc), code=3)
    if res.status != "OK":
        _fail(f"feature extraction refused (status={res.status}): {res.error}")

    try:
        import lightgbm as lgb
        import pefile
    except Exception as exc:  # pragma: no cover
        _fail(f"dependency unavailable: {exc!r}", code=3)
    booster = lgb.Booster(model_file=args.model)
    if booster.num_feature() != FEATURE_COUNT:
        _fail(f"model/feature-count mismatch: model={booster.num_feature()} expected={FEATURE_COUNT}")
    score = float(booster.predict(res.vector.reshape(1, -1))[0])
    predicted_class = int(score >= args.threshold)

    payload = {
        "schema_version": SCHEMA_VERSION,
        "detector": "ember2024",
        "feature_version": FEATURE_VERSION,
        "feature_count": FEATURE_COUNT,
        "extractor": {"name": EXTRACTOR_NAME, "version": EXTRACTOR_VERSION, "source_revision": SOURCE_REVISION,
                      "parser": f"pefile {pefile.__version__}"},
        "target_sha256": res.sha256,
        "model_id": args.model_id,
        "model_sha256": model_sha,
        "threshold": args.threshold,
        "raw_score": score,
        "score_is_calibrated_probability": False,
        "predicted_label": "malicious" if predicted_class == 1 else "benign",
        "predicted_class": predicted_class,
        "parser_status": "OK",
        "limitations": [
            "Raw LightGBM score; NOT a calibrated probability.",
            "Static analysis only; no runtime/dynamic behaviour observed.",
            "Official EMBER2024_PE benchmark model (untuned baseline per its authors); features from the "
            "official thrember code at the pinned revision.",
        ],
    }
    sys.stdout.write(json.dumps(payload, ensure_ascii=True))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
