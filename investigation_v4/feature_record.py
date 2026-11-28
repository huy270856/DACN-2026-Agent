"""TASK 08: staged EMBER_FEATURE_RECORD format (track FEATURE_RECORD_REPLAY, option A).

The staged file is canonical JSON whose bytes start with a fixed magic so Node B can recognise the
format from magic bytes alone (never the extension). It carries ONLY feature groups. Evaluator-only
fields (`label`, `avclass`, `appeared`) and `md5` are removed; the EMBER `sha256` is kept as
`claimed_pe_sha256`: it is a CLAIM from the dataset, not an identity Node B verified. The SHA-256
that D1-D9 bind is the SHA of this staged record file (identity_strength PARTIAL for the PE).
"""
from __future__ import annotations

import json
from typing import Any, Dict

FORMAT = "EMBER_FEATURE_RECORD"
FORMAT_VERSION = "EMBER_FEATURE_RECORD_V1"
TRACK = "FEATURE_RECORD_REPLAY"
MAGIC = b'{"dacn_record_format":"EMBER_FEATURE_RECORD_V1",'
FEATURE_KEYS = ("histogram", "byteentropy", "strings", "general", "header", "section", "imports", "exports",
                "datadirectories")
EVALUATOR_ONLY_KEYS = ("label", "avclass", "appeared")
MAX_BYTES = 4 * 1024 * 1024


def stage_bytes(record: Dict[str, Any]) -> bytes:
    """Feature-only staged bytes from a full EMBER record (label/avclass/appeared/md5 dropped)."""
    missing = [k for k in FEATURE_KEYS + ("sha256",) if k not in record]
    if missing:
        raise ValueError(f"EMBER record missing groups: {missing}")
    body = {"dacn_record_format": FORMAT_VERSION, "claimed_pe_sha256": str(record["sha256"]).lower()}
    body.update({k: record[k] for k in FEATURE_KEYS})
    data = json.dumps(body, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("ascii")
    if not data.startswith(MAGIC):
        raise AssertionError("staged record must start with MAGIC")
    return data


def parse_bytes(data: bytes) -> Dict[str, Any]:
    """Strict parse of a staged record. Rejects PE bytes, unknown keys and evaluator-only fields."""
    if len(data) > MAX_BYTES:
        raise ValueError("feature record exceeds byte budget")
    if not data.startswith(MAGIC):
        raise ValueError("not an EMBER_FEATURE_RECORD (magic mismatch)")
    obj = json.loads(data.decode("ascii"))
    expected = {"dacn_record_format", "claimed_pe_sha256", *FEATURE_KEYS}
    if set(obj) != expected:
        raise ValueError(f"unexpected record keys: {sorted(set(obj) ^ expected)}")
    sha = obj["claimed_pe_sha256"]
    if not (isinstance(sha, str) and len(sha) == 64 and all(c in "0123456789abcdef" for c in sha)):
        raise ValueError("claimed_pe_sha256 malformed")
    return obj


def parse_file(path) -> Dict[str, Any]:
    with open(path, "rb") as f:
        return parse_bytes(f.read(MAX_BYTES + 1))


def features(obj: Dict[str, Any]) -> Dict[str, Any]:
    """EMBER-raw-shaped dict (for ember_v2.process_raw_record and structure rules)."""
    return {"sha256": obj["claimed_pe_sha256"], **{k: obj[k] for k in FEATURE_KEYS}}
