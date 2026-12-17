"""TASK 08 pinned standalone read-only analyzer `static.pe_structure` (pe-structure-output-v1).

The SOURCE FORMAT is fixed by the trusted installer on the pinned command line (from Node B's
format facet), never by the model. RAW_PE: LIEF raw features of the staged PE (never executed).
EMBER_FEATURE_RECORD: the staged feature record. Each mode REJECTS the other format.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from investigation_v4 import feature_record, structure_rules  # noqa: E402

SCHEMA = "pe-structure-output-v1"
MAX_PE_BYTES = 16 * 1024 * 1024   # TASK 24 (task24-v1)
LIMITATIONS = [
    "Facts are deterministic structural observations (rules pe-structure-rules-v1), not a maliciousness verdict.",
    "Strings facts are counts only; string contents are not returned.",
]


def _raw_pe(data):
    if len(data) > MAX_PE_BYTES:
        raise ValueError("PE exceeds 16 MiB analyzer budget")
    if len(data) < 64 or data[:2] != b"MZ":
        raise ValueError("RAW_PE mode: target is not a PE image")
    from research.independent_static_ml import pe_extractor
    res = pe_extractor.extract_from_bytes(data)
    if res.status != "OK" or res.raw is None:
        raise ValueError(f"PE parse status {res.status}")
    return res.raw, None, "LIEF " + pe_extractor.lief_version()


RULES_FOR = {"RAW_PE": structure_rules.RULES_VERSION_14, feature_record.FORMAT: structure_rules.RULES_VERSION}


def build(data, source_format):
    sha = hashlib.sha256(data).hexdigest()
    if source_format == "RAW_PE":
        if data.startswith(feature_record.MAGIC):
            raise ValueError("RAW_PE mode: target is an EMBER feature record")
        raw, claimed, parser = _raw_pe(data)
        track, strength, extra = "RAW_PE_E2E", "STRONG", []
    elif source_format == feature_record.FORMAT:
        obj = feature_record.parse_bytes(data)   # rejects PE bytes / unknown or evaluator-only keys
        raw, claimed, parser = feature_record.features(obj), obj["claimed_pe_sha256"], "EMBER2018 feature record (LIEF 0.9.0 at dataset build)"
        track, strength = feature_record.TRACK, "PARTIAL"
        extra = ["FEATURE_RECORD_REPLAY: facts come from a dataset feature record, not from PE bytes; the PE SHA-256 is a dataset claim, not verified."]
    else:
        raise ValueError("unknown source format")
    return {"schema_version": SCHEMA, "target_sha256": sha, "source_format": source_format, "track": track,
            "identity_strength": strength, "claimed_pe_sha256": claimed, "parser": parser,
            "rules_version": RULES_FOR[source_format], "profile": structure_rules.profile(raw),
            "facts": structure_rules.facts(raw, RULES_FOR[source_format]), "limitations": LIMITATIONS + extra}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-format", required=True, choices=["RAW_PE", feature_record.FORMAT])
    ap.add_argument("--target", required=True)
    ap.add_argument("--arguments-json", required=True)
    a = ap.parse_args()
    try:
        if json.loads(a.arguments_json) != {"rules_version": RULES_FOR[a.source_format]}:
            raise ValueError("Invalid structure arguments")
        with open(a.target, "rb") as f:
            data = f.read(MAX_PE_BYTES + 1)
        sys.stdout.write(json.dumps(build(data, a.source_format), ensure_ascii=True, allow_nan=False,
                                    separators=(",", ":")))
    except Exception as exc:
        sys.stderr.write("structure_adapter: " + type(exc).__name__ + ": " + str(exc)[:200])
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
