"""TASK 09C: deterministic trusted `action-policy-v1` (investigation-v5.0). Never executes anything.

Inputs: detector label (LightGBM, unchanged), J consensus per group (model-authored labels, k-vote),
the Agent's F2 `proposed_action`, and the committed signature status. Output: effective_recommendation
with a step-by-step derivation. The policy only gates the ACTION enum; it never edits model text.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

POLICY = "action-policy-v1"
ACTIONS = ("ALLOW", "MONITOR", "MANUAL_REVIEW", "QUARANTINE_PROPOSED", "BLOCK_EXECUTION_PROPOSED")


def _grounded(g: Dict[str, Any]) -> bool:
    c = g.get("consensus") or {}
    return bool(c.get("refs")) and all(r in g.get("handles", []) for r in c["refs"])


def decide(detector_label: Optional[str], j_groups: Dict[str, Dict[str, Any]], proposed: Optional[str],
           signature_status: Optional[str], *, block: str = "QUARANTINE_PROPOSED") -> Dict[str, Any]:
    lab = {k: (v.get("consensus") or {}).get("label") for k, v in j_groups.items() if v.get("status") == "JUDGED"}
    suspicious = sorted(k for k, l in lab.items() if l == "SUSPICIOUS")
    grounded = [k for k in suspicious if _grounded(j_groups[k])]
    deriv = [f"detector={detector_label}; J={lab}; agent_proposed={proposed}; signature={signature_status}"]
    action = proposed if (proposed in ACTIONS and proposed != "QUARANTINE_PROPOSED") or proposed == block else None
    if proposed in ("QUARANTINE_PROPOSED", "BLOCK_EXECUTION_PROPOSED") and proposed != block:
        action = None   # wrong block enum for this policy version -> treated as no valid proposal
    if action is None:
        action = "MANUAL_REVIEW"
        deriv.append("no valid Agent proposed_action -> MANUAL_REVIEW")
    if action == block and len(grounded) < 2:
        action = "MANUAL_REVIEW"
        deriv.append(f"{block} needs >=2 grounded SUSPICIOUS groups, have {grounded} -> MANUAL_REVIEW")
    if (action == block and signature_status == "VALID"
            and lab.get("SIGNATURE_PUBLISHER") == "BENIGN_EXPLANATION" and lab.get("LOCATION_CONTEXT") != "SUSPICIOUS"):
        action = "MANUAL_REVIEW"
        deriv.append(f"signature VALID + SIGNATURE_PUBLISHER BENIGN_EXPLANATION + LOCATION not SUSPICIOUS -> no {block}, MANUAL_REVIEW")
    if action == "ALLOW" and not (str(detector_label).lower() == "benign" and not suspicious):
        action = "MONITOR"
        deriv.append(f"ALLOW requires detector benign and no SUSPICIOUS group (suspicious={suspicious}) -> MONITOR")
    deriv.append(f"effective={action}")
    return {"policy": POLICY, "agent_proposed_action": proposed, "action": action,
            "suspicious_groups": suspicious, "grounded_suspicious_groups": grounded, "derivation": deriv,
            "requires_human_decision": True, "execution_status": "NOT_EXECUTED"}


# ---- action-policy-v2 (TASK 09C rev 2) ----
POLICY_V2 = "action-policy-v2"
POLICY_V21 = "action-policy-v2.1"   # TASK 09A.2 v5.2: BLOCK_EXECUTION_PROPOSED replaces QUARANTINE_PROPOSED
FLAG_CLASSES_VERSION = "v5-flag-classes-1"
# Explicit, versioned lists. Any flag NOT listed is BLOCKING (fail-closed).
ADVISORY_FLAGS = frozenset({
    "free_text_absence_rejected",                    # negated sentences already dropped by P1 (not rendered as facts)
    "numeric_or_entropy_claim_suspected_unverified",  # raw numeric heuristic (regex screen), noted only
})
BLOCKING_FLAGS = frozenset({
    "source_not_visible", "observed_without_source", "finding_flags_present", "detector_relation_without_basis",
    "absence_claims_rejected", "absence_claim_without_imports_source_suspected", "absence_beyond_coverage_suspected",
    "score_as_probability_suspected", "no_valid_final", "j_invalid_vote", "j_group_not_judged",
})


def classify(flags) -> Dict[str, list]:
    adv = [f for f in flags if f in ADVISORY_FLAGS]
    blk = [f for f in flags if f not in ADVISORY_FLAGS]   # listed BLOCKING or unknown -> BLOCKING
    return {"version": FLAG_CLASSES_VERSION, "advisory": adv, "blocking": blk,
            "unknown_as_blocking": [f for f in blk if f not in BLOCKING_FLAGS]}


def j_flags(j_groups: Dict[str, Dict[str, Any]]) -> list:
    out = []
    for g, v in j_groups.items():
        if v.get("status") not in ("JUDGED", "NO_DATA"):
            out.append("j_group_not_judged")       # schema/budget error made a group with data missing
        elif v.get("status") == "JUDGED" and (v["consensus"].get("invalid_votes") or 0) > 0:
            out.append("j_invalid_vote")           # unknown / missing ref or schema error in a vote
    return sorted(set(out))


def decide_v2(detector_label: Optional[str], j_groups: Dict[str, Dict[str, Any]], proposed: Optional[str],
              signature_status: Optional[str], flags, *, version: str = "2") -> Dict[str, Any]:
    """v2: BLOCKING flags force MANUAL_REVIEW; ADVISORY flags are reported only. COMMON_IN_BENIGN is not suspicious.
    Otherwise the v1 rules apply (SIGNATURE_PUBLISHER benign = BENIGN_EXPLANATION or COMMON_IN_BENIGN)."""
    cls = classify(list(flags) + j_flags(j_groups))
    groups = {k: v for k, v in j_groups.items()}
    sp = (groups.get("SIGNATURE_PUBLISHER") or {}).get("consensus") or {}
    if sp.get("label") == "COMMON_IN_BENIGN":     # treat as benign for the signature rule (policy view only)
        groups["SIGNATURE_PUBLISHER"] = dict(groups["SIGNATURE_PUBLISHER"], consensus=dict(sp, label="BENIGN_EXPLANATION"))
    block = "BLOCK_EXECUTION_PROPOSED" if version == "2.1" else "QUARANTINE_PROPOSED"
    rec = decide(detector_label, groups, proposed, signature_status, block=block)
    if sp.get("label") == "COMMON_IN_BENIGN":
        rec["derivation"].insert(1, "SIGNATURE_PUBLISHER COMMON_IN_BENIGN treated as BENIGN_EXPLANATION by policy (label unchanged)")
    rec["derivation"].insert(1, f"flags {cls['version']}: blocking={cls['blocking']} advisory={cls['advisory']}")
    if cls["blocking"] and rec["action"] != "MANUAL_REVIEW":
        rec["derivation"].insert(-1, "BLOCKING flags present -> MANUAL_REVIEW")
        rec["action"] = "MANUAL_REVIEW"
        rec["derivation"][-1] = "effective=MANUAL_REVIEW"
    rec.update(policy=POLICY_V21 if version == "2.1" else POLICY_V2, flag_classes=cls)
    return rec
