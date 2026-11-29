"""TASK 08 pinned read-only import-TABLE analyzer over a staged EMBER_FEATURE_RECORD.

Emits the SAME pe-imports-table-output-v1 schema as imports_table_adapter (07B, unchanged; its
payload builder and pinned ordinal table are reused). Rejects PE bytes. EMBER2018 records do not
distinguish delay imports and merge duplicate DLL names; ordinals appear as `ordinal<N>`.
"""
import argparse
import json
from pathlib import Path
import sys

_REPO = Path(__file__).resolve().parents[1]
if str(_REPO) not in sys.path:
    sys.path.insert(0, str(_REPO))

from investigation_v4 import feature_record, imports_table_adapter as base  # noqa: E402

PARSER = "EMBER2018 feature record imports (LIEF 0.9.0 at dataset build)"
EXTRA_LIMITATIONS = [
    "FEATURE_RECORD_REPLAY: imports come from a dataset feature record, not from PE bytes.",
    "EMBER records do not mark delay imports (delay=false for all) and merge repeated DLL names.",
]


def blocks_from_record(obj):
    blocks, total = [], 0
    for lib, names in (obj["imports"] or {}).items():
        if not lib or len(lib) > 128:
            raise ValueError("Import library exceeds name budget")
        items = []
        for n in names:
            if n.startswith("ordinal") and n[7:].isdigit():
                items.append((None, int(n[7:])))
            else:
                if not n or len(n) > 160:
                    raise ValueError("Import symbol exceeds name budget")
                items.append((n, None))
            total += 1
        blocks.append((lib, False, items))
    return blocks, total


def inspect_bytes(data, budget=base.OUTPUT_BUDGET):
    import hashlib
    obj = feature_record.parse_bytes(data)
    table, lookup = base.load_ordinal_table()
    blocks, total = blocks_from_record(obj)
    sha = hashlib.sha256(data).hexdigest()
    payload = base.build_payload(blocks, total, PARSER, sha, table, lookup, base.MAX_ENTRIES)
    payload["limitations"] += EXTRA_LIMITATIONS
    if payload["truncated"]:
        payload["truncation_reason"] = "MAX_ENTRIES"
        payload["limitations"].append(f"Only the first {base.MAX_ENTRIES} declarations; absence beyond them is unknown.")
    if len(base.encode(payload)) > budget:
        raise ValueError("Import table output exceeds byte budget")
    return payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True)
    ap.add_argument("--arguments-json", required=True)
    a = ap.parse_args()
    try:
        if json.loads(a.arguments_json) != {"max_entries": base.MAX_ENTRIES}:
            raise ValueError("Invalid imports table arguments")
        with open(a.target, "rb") as f:
            data = f.read(feature_record.MAX_BYTES + 1)
        sys.stdout.write(base.encode(inspect_bytes(data)))
    except Exception as exc:
        sys.stderr.write("imports_table_record_adapter: " + type(exc).__name__ + ": " + str(exc)[:200])
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
