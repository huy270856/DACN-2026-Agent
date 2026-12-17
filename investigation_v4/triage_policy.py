"""TASK 12 K1: deterministic trusted `triage-policy-v1`, used ONLY by `scan/watch --fast` (no SLM).

It does not replace action-policy-v2.1, which stays the policy of the full v5.2 flow. Status follows the
detector label alone:
  malicious -> NEEDS_ATTENTION / MANUAL_REVIEW
  benign    -> NO_ALERT / MONITOR  (not ALLOW: "no alert seen" is not a statement that the file is safe)
  anything else -> ERROR / no action (fail-closed; never shown as "no alert")
triage-policy-v1.1 (TASK 13A-1, 1c) adds one state that is decided BEFORE the detector runs:
  file larger than the analyzer budget (TASK 24: 16 MiB with ember2024, 8 MiB with ember2018) -> NOT_ANALYZED_TOO_LARGE / no action (Node B identity only;
  not an error and never "no alert"). The three states above are unchanged.
T0 tools never change the status; a missing one is listed in `t0_missing`. No block proposal is ever produced.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

POLICY = "triage-policy-v1.1"
NEEDS_ATTENTION, NO_ALERT, ERROR = "NEEDS_ATTENTION", "NO_ALERT", "ERROR"
NOT_ANALYZED_TOO_LARGE = "NOT_ANALYZED_TOO_LARGE"
_BY_LABEL = {"malicious": (NEEDS_ATTENTION, "MANUAL_REVIEW"), "benign": (NO_ALERT, "MONITOR")}


def decide(detector_label: Optional[str], collection: List[Dict[str, Any]]) -> Dict[str, Any]:
    status, action = _BY_LABEL.get(detector_label, (ERROR, None))
    return {"policy": POLICY, "detector_label": detector_label, "triage_status": status, "action": action,
            "t0_missing": [{"tool_id": c["tool_id"], "outcome": c["outcome"], "reason_code": c.get("reason_code")}
                           for c in collection if c["outcome"] != "SUCCESS"],
            "error": None if action else "no usable detector result",
            "requires_human_decision": True, "execution_status": "NOT_EXECUTED"}


def too_large() -> Dict[str, Any]:
    """v1.1: no analyzer ran because the file is over the budget; the user still sees the case and SHA-256."""
    return {"policy": POLICY, "detector_verdict": None, "triage_status": NOT_ANALYZED_TOO_LARGE,
            "recommendation_action": None, "t0_missing": [], "trusted_collection": [], "error": None}
