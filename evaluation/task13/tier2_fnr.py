"""TASK 13A Bậc 2, condition 4: pre-registered FNR comparison by file size (protocol: TIER2_PROTOCOL.md).
DEV diagnostic on EMBER2018 test feature records (FEATURE_RECORD_REPLAY), locked model and threshold. Run ONCE.
Usage: python -m evaluation.task13.tier2_fnr [out.json]
"""
import hashlib
import json
import math
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EMBER_TEST = Path("D:/datasets/ember2018-v2/test_features.jsonl")
MIB = 1024 * 1024
SMALL_MAX, LARGE_MAX = 8 * MIB, 32 * MIB   # small: size <= 8 MiB; large: 8 MiB < size <= 32 MiB
MIN_LARGE_MALICIOUS = 300
MARGIN = 0.02
Z = 1.959963984540054   # two-sided 95 %


def wilson_upper(k, n, z=Z):
    if n == 0:
        return None
    p = k / n
    return (p + z * z / (2 * n) + z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))) / (1 + z * z / n)


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def main():
    sys.path.insert(0, str(REPO))
    import lightgbm as lgb
    from dacn import investigation as inv
    from investigation_v4 import feature_record
    from research.independent_static_ml import ember_v2
    m = inv.load_model_manifest()
    thr = float(m["threshold_selection"]["primary_threshold"])
    booster = lgb.Booster(model_file=str(inv.MODEL_PATH))
    groups = {"le_8mib": {"malicious": 0, "fn": 0}, "8_32mib": {"malicious": 0, "fn": 0}}
    counts = {"lines": 0, "labelled": 0, "unlabelled": 0, "benign": 0, "malicious": 0,
              "malicious_over_32mib": 0, "malicious_size_missing": 0, "record_rejected": 0}
    with EMBER_TEST.open("r", encoding="utf-8") as fh:
        for line in fh:
            counts["lines"] += 1
            obj = json.loads(line)
            label = obj.get("label")
            if label not in (0, 1):
                counts["unlabelled"] += 1
                continue
            counts["labelled"] += 1
            if label == 0:
                counts["benign"] += 1
                continue
            counts["malicious"] += 1
            size = (obj.get("general") or {}).get("size")
            if type(size) is not int or size < 0:
                counts["malicious_size_missing"] += 1
                continue
            if size > LARGE_MAX:
                counts["malicious_over_32mib"] += 1
                continue
            g = groups["le_8mib" if size <= SMALL_MAX else "8_32mib"]
            try:   # same steps as investigation_v4/record_predict_adapter.py, one row at a time
                staged = feature_record.parse_bytes(feature_record.stage_bytes(obj))
                vec = ember_v2.process_raw_record(feature_record.features(staged))
            except Exception:
                counts["record_rejected"] += 1
                continue
            score = float(booster.predict(vec.reshape(1, -1))[0])
            g["malicious"] += 1
            g["fn"] += int(score < thr)
    for g in groups.values():
        g["fnr"] = g["fn"] / g["malicious"] if g["malicious"] else None
        g["wilson95_upper"] = wilson_upper(g["fn"], g["malicious"])
    small, large = groups["le_8mib"], groups["8_32mib"]
    if large["malicious"] < MIN_LARGE_MALICIOUS:
        verdict = "INSUFFICIENT_DATA"
    else:
        verdict = "PASS" if large["wilson95_upper"] <= small["fnr"] + MARGIN else "FAIL"
    out = {"kind": "DEV diagnostic, single pre-registered run; data already used to report the detector",
           "protocol": "evaluation/task13/TIER2_PROTOCOL.md", "track": "FEATURE_RECORD_REPLAY",
           "dataset": str(EMBER_TEST), "dataset_sha256": sha256_file(EMBER_TEST),
           "model_sha256": m["model_sha256"], "model_file_sha256": sha256_file(inv.MODEL_PATH), "threshold": thr,
           "script_sha256": sha256_file(__file__), "size_field": "general.size", "small_max_bytes": SMALL_MAX,
           "large_max_bytes": LARGE_MAX, "criterion": "wilson95_upper(FNR 8-32) <= FNR(<=8) + 0.02",
           "min_large_malicious": MIN_LARGE_MALICIOUS, "counts": counts, "groups": groups, "verdict": verdict}
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).with_name("tier2_fnr_result.json")
    if dest.exists():
        raise SystemExit(f"{dest} exists: the protocol allows one run only")
    dest.write_text(json.dumps(out, indent=1), encoding="utf-8")
    print(json.dumps({k: out[k] for k in ("counts", "groups", "verdict")}, indent=1))


if __name__ == "__main__":
    main()
