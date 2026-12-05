"""TASK 12C: one illustrative alert case replayed from a frozen TASK 08 trace (opt-in: `dashboard --demo-replay`).

Read-only display. It never goes through Node C, D1-D9 or D8, never creates a case, and offers no investigate or
block action. The frozen trace is tracked in Git (commit d61ba32) and pinned by SHA-256 here; if it
differs, the case is not shown. Track FEATURE_RECORD_REPLAY: an EMBER2018 feature record, no PE bytes on this machine.
The evaluator-only reference label is never read."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional

from . import explain_vi as X
from .views import ACTION_VI, ATTENTION, STATUS_VI, as_dict as _d, as_list as _l, clean

REPLAY_ID = "REPLAY-TASK08-0017"
_DIR = Path(__file__).resolve().parents[2] / "evaluation" / "task08" / "results" / "frozen" / "AGENT_s42"
FILES = {  # name -> pinned SHA-256 of the frozen artifact
    "sample_0017_AGENT.json": "d8b32217b40265733c8ee67c4963dd9d1cfdf69f40558d7eca1528a45e4478f8",
}
LABEL = "Ca minh họa, phát lại từ bản ghi, không phải file thật trên máy này."
MAX_BYTES = 1024 * 1024


def _load(name: str, root: Path) -> Dict[str, Any]:
    data = (root / name).read_bytes()
    if len(data) > MAX_BYTES or hashlib.sha256(data).hexdigest() != FILES[name]:
        raise ValueError("frozen replay artifact changed")
    obj = json.loads(data.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("bad replay artifact")
    return obj


def load(root: Path = _DIR) -> Optional[Dict[str, Any]]:
    """Detail view of the replayed case, or None when the frozen files are missing or changed."""
    try:
        trace = _load("sample_0017_AGENT.json", root)
        state = trace["final_state"]   # the frozen CaseState after the replayed tool runs (rules v1 committed)
        if not isinstance(state, dict):
            raise ValueError("bad replay state")
    except (OSError, ValueError, KeyError, UnicodeDecodeError):
        return None
    det, rec, final = _d(trace.get("detector_context")), _d(trace.get("effective_recommendation")), _d(trace.get("final"))
    if det.get("predicted_label") != "malicious":
        return None
    sg = X.signs(state)
    for it in sg["items"] + sg["rest"]:
        it["values"] = [clean(v, 160) for v in it["values"]]
    sg["unexplained"] = [clean(v, 60) for v in sg["unexplained"]]
    action = rec.get("action")
    return {
        "id": REPLAY_ID, "name": "ca-minh-hoa-task08.bin", "status": ATTENTION, "status_text": STATUS_VI[ATTENTION],
        "scanned_at": clean(state.get("created_at")),
        "mode": "REPLAY", "source": "REPLAY", "case_id": None, "partial": False, "investigated": False, "replay": True,
        "headline": "Bộ phát hiện cho rằng mẫu này giống mã độc.",
        "next_step": "Đây là ca minh họa. Trên máy thật, bạn không nên mở file như thế này và nên nhờ người có chuyên môn xem.",
        "notes": [LABEL], "case_error": None, "signs": {**sg, "disclaimer": X.DISCLAIMER},
        "prevention": None, "investigation": None, "reports": [],
        "replay_view": {
            "label": LABEL, "track": clean(trace.get("track")), "workflow": clean(trace.get("workflow_version")),
            "action_text": {"CONSIDER_QUARANTINE": "Nên cân nhắc cách ly file (hệ thống không tự làm)"}.get(action) or ACTION_VI.get(action, "Không rõ"),
            "findings": [clean(_d(x).get("statement"), 600) for x in _l(final.get("findings"))][:12],
            "source": "evaluation/task08/results/frozen/AGENT_s42/sample_0017 (commit d61ba32)",
        },
        "technical": [
            {"label": "Nguồn", "value": "Phát lại bản ghi TASK 08 (FEATURE_RECORD_REPLAY), không có file PE"},
            {"label": "Nhãn bộ phát hiện", "value": clean(det.get("predicted_label"))},
            {"label": "Điểm thô LightGBM (không phải xác suất)", "value": clean(det.get("raw_score"))},
            {"label": "Ngưỡng đã khóa", "value": clean(det.get("threshold"))},
            {"label": "Đề xuất (policy)", "value": f"{clean(action)} ({clean(rec.get('policy'), 200)})"},
        ],
    }
