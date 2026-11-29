"""TASK 08 S2: RULES arm — trusted heuristic over `static.pe_structure` facts, NO LLM.

Baseline for "does the SLM add anything over rules?". Defined BEFORE any cohort fact was inspected
(S2, 2026-11-28). It reads only committed structure facts + the detector's predicted_label (the
relation is ABOUT the detector, so using the prediction here is the comparison target, not evidence).
Never reads label/avclass.

relation = CONFLICTS  if predicted benign    and >= SUSPICIOUS_MIN distinct strong-indicator rules
           CONFLICTS  if predicted malicious and 0 strong-indicator rules and a signature is present
           AGREES     otherwise when >= 1 fact or a signature exists
           NOT_INFORMATIVE when the structure analyzer returned nothing usable
"""
from __future__ import annotations

from typing import Any, Dict, Optional

RULES_ARM_VERSION = "task08-rules-arm-v1"
STRONG = frozenset({"SEC_WX", "SEC_HIGH_ENTROPY", "SEC_VSIZE_RATIO", "ENTRY_NOT_CODE", "IMP_NONE", "IMP_FEW",
                    "IMP_DYNAMIC_RESOLVE", "STR_EMBEDDED_MZ", "HDR_TIMESTAMP_UNUSUAL"})
SUSPICIOUS_MIN = 3


def strong_rules(structure: Dict[str, Any]) -> list:
    out = set()
    for f in structure.get("facts", []):
        if f["rule_id"] == "SEC_HIGH_ENTROPY" and f["observed"].get("section", "").strip().lower() == ".rsrc":
            continue  # compressed resources are common in benign software
        if f["rule_id"] in STRONG:
            out.add(f["rule_id"])
    return sorted(out)


def decide(structure: Optional[Dict[str, Any]], predicted_label: str) -> Dict[str, Any]:
    if not structure:
        return {"relation": "NOT_INFORMATIVE", "strong_rules": [], "basis_facts": [], "version": RULES_ARM_VERSION}
    strong = strong_rules(structure)
    signed = bool(structure.get("profile", {}).get("has_signature"))
    basis = [f["id"] for f in structure.get("facts", []) if f["rule_id"] in strong]
    if predicted_label == "benign" and len(strong) >= SUSPICIOUS_MIN:
        rel = "CONFLICTS"
    elif predicted_label == "malicious" and not strong and signed:
        rel = "CONFLICTS"
    elif structure.get("facts") or signed:
        rel = "AGREES"
    else:
        rel = "NOT_INFORMATIVE"
    return {"relation": rel, "strong_rules": strong, "signed": signed, "basis_facts": basis, "version": RULES_ARM_VERSION}
