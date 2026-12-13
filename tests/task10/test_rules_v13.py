"""TASK 10: pe-structure-rules-v1.3 facts are byte-identical across analysis times; trigger unchanged vs v1.2."""
from __future__ import annotations

import json

from investigation_v4 import structure_rules as SR, structure_tool as ST
from investigation_v4.structure_adapter import RULES_FOR


def _raw(ts):
    return {"general": {"has_signature": True}, "imports": {"kernel32.dll": [f"F{i}" for i in range(20)]},
            "exports": [], "strings": {}, "header": {"coff": {"timestamp": ts, "characteristics": []}, "optional": {}},
            "section": {"entry": ".text", "sections": [{"name": ".text", "props": ["CNT_CODE", "MEM_EXECUTE"],
                                                         "size": 4096, "vsize": 4096, "entropy": 6.0}]}}


def test_v13_facts_byte_identical_across_times():
    raw = _raw(4_000_000_000)   # future timestamp (reproducible-build hash style) -> fact fires
    a = SR.facts(raw, SR.RULES_VERSION_13, now_ts=1_700_000_000)
    b = SR.facts(raw, SR.RULES_VERSION_13, now_ts=1_800_000_000)
    assert json.dumps(a, sort_keys=True).encode() == json.dumps(b, sort_keys=True).encode()
    (f,) = [x for x in a if x["rule_id"] == "HDR_TIMESTAMP_UNUSUAL"]
    assert f["observed"] == {"timestamp": 4_000_000_000}


def test_v12_history_unchanged():
    f = [x for x in SR.facts(_raw(0), SR.RULES_VERSION_12, now_ts=5) if x["rule_id"] == "HDR_TIMESTAMP_UNUSUAL"]
    assert f[0]["observed"] == {"timestamp": 0, "now_ts": 5}


def test_v13_trigger_same_as_v12():
    for ts, now in ((0, 10), (11, 10), (10, 10), (9, 10)):
        ids = lambda v: [x["rule_id"] for x in SR.facts(_raw(ts), v, now_ts=now)]  # noqa: E731
        assert ids(SR.RULES_VERSION_12) == ids(SR.RULES_VERSION_13)


def test_raw_pe_uses_v13_until_task15_then_v14():
    # TASK 15B superseded v1.3 by v1.4 for RAW_PE (only STR_EMBEDDED_MZ removed); see tests/test_task15_e2e_fixes.py.
    assert RULES_FOR["RAW_PE"] == SR.RULES_VERSION_14
    assert ST.ARGUMENTS_RAW == {"rules_version": SR.RULES_VERSION_14}
