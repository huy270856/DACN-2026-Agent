"""TASK 09C: deterministic trusted `action-policy-v1` (investigation-v5.0). Never executes anything.

Inputs: detector label (LightGBM, unchanged), J consensus per group (model-authored labels, k-vote),
the Agent's F2 `proposed_action`, and the committed signature status. Output: effective_recommendation
with a step-by-step derivation. The policy only gates the ACTION enum; it never edits model text.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

POLICY = "action-policy-v1"
ACTIONS = ("ALLOW", "MONITOR", "MANUAL_REVIEW", "QUARANTINE_PROPOSED")


def _grounded(g: Dict[str, Any]) -> bool:
    c = g.get("consensus") or {}
    return bool(c.get("refs")) and all(r in g.get("handles", []) for r in c["refs"])


def decide(detector_label: Optional[str], j_groups: Dict[str, Dict[str, Any]], proposed: Optional[str],
           signature_status: Optional[str]) -> Dict[str, Any]:
    lab = {k: (v.get("consensus") or {}).get("label") for k, v in j_groups.items() if v.get("status") == "JUDGED"}
    suspicious = sorted(k for k, l in lab.items() if l == "SUSPICIOUS")
    grounded = [k for k in suspicious if _grounded(j_groups[k])]
    deriv = [f"detector={detector_label}; J={lab}; agent_proposed={proposed}; signature={signature_status}"]
    action = proposed if proposed in ACTIONS else None
    if action is None:
        action = "MANUAL_REVIEW"
        deriv.append("no valid Agent proposed_action -> MANUAL_REVIEW")
    if action == "QUARANTINE_PROPOSED" and len(grounded) < 2:
        action = "MANUAL_REVIEW"
        deriv.append(f"QUARANTINE_PROPOSED needs >=2 grounded SUSPICIOUS groups, have {grounded} -> MANUAL_REVIEW")
    if (action == "QUARANTINE_PROPOSED" and signature_status == "VALID"
            and lab.get("SIGNATURE_PUBLISHER") == "BENIGN_EXPLANATION" and lab.get("LOCATION_CONTEXT") != "SUSPICIOUS"):
        action = "MANUAL_REVIEW"
        deriv.append("signature VALID + SIGNATURE_PUBLISHER BENIGN_EXPLANATION + LOCATION not SUSPICIOUS -> no quarantine, MANUAL_REVIEW")
    if action == "ALLOW" and not (str(detector_label).lower() == "benign" and not suspicious):
        action = "MONITOR"
        deriv.append(f"ALLOW requires detector benign and no SUSPICIOUS group (suspicious={suspicious}) -> MONITOR")
    deriv.append(f"effective={action}")
    return {"policy": POLICY, "agent_proposed_action": proposed, "action": action,
            "suspicious_groups": suspicious, "grounded_suspicious_groups": grounded, "derivation": deriv,
            "requires_human_decision": True, "execution_status": "NOT_EXECUTED"}
