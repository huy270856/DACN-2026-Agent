"""TASK 09A: `--agent-mode v4.3` CLI path on a real benign PE (RAW_PE_E2E). MOCK_LLM: plumbing only."""
import json
from pathlib import Path

import pytest

from dacn import cli
from dacn.config import AppConfig
from investigation_v4 import application as v43
from tests.test_task08_harness import Mock08

WHOAMI = Path("C:/Windows/System32/whoami.exe")


@pytest.fixture
def cfg(tmp_path, monkeypatch):
    monkeypatch.setenv("DACN_DETECTOR", "ember2018")   # TASK 16: pins the 0.8322 (EMBER2018) summary text
    if not WHOAMI.exists():
        pytest.skip("Windows benign PE required")
    return AppConfig.from_home(tmp_path / "home")


def test_v43_cli_path_mock(cfg):
    res = v43.investigate(cfg, file=str(WHOAMI), planner=Mock08())
    assert res["overall_status"] == "COMPLETED" and res["agent_mode"] == "v4.3"
    assert res["summary"][0].startswith("Kết luận detector: BENIGN (raw score ") and "không phải xác suất" in res["summary"][0]
    assert "threshold 0.8322" in res["summary"][0] and res["summary"][1].startswith("Nhận định của Agent: ")
    assert "CHƯA thực thi" in res["summary"][2] and res["tool_attempts"] == 2
    md = Path(res["report_paths"]["markdown"]).read_text(encoding="utf-8")
    assert md.splitlines()[2].startswith("Kết luận detector: BENIGN")
    rep = json.loads(Path(res["report_paths"]["json"]).read_text(encoding="utf-8"))
    st = next(e["value"] for e in rep["final_state"]["evidence"] if e["facet"] == "static.pe_structure")
    assert st["rules_version"] == "pe-structure-rules-v1.4" and st["track"] == "RAW_PE_E2E"
    assert rep["effective_recommendation"]["execution_status"] == "NOT_EXECUTED"
    assert rep["detector_context"]["predicted_label"] == "benign"   # never relabelled


def test_v43_header_when_incomplete():
    h = v43.header({"predicted_label": "malicious", "raw_score": 0.9, "threshold": 0.8321860386013389},
                   None, {"action": "MANUAL_REVIEW", "priority": "HIGH"}, "INVESTIGATION_INCOMPLETE")
    lines = h.split("\n")
    assert lines[0] == "Kết luận detector: MALICIOUS (raw score 0.900000, không phải xác suất, threshold 0.8322)"
    assert "KHÔNG CÓ" in lines[1] and "MANUAL_REVIEW" in lines[2] and "INVESTIGATION_INCOMPLETE" in lines[3]


def test_cli_accepts_v43_mode():
    p = cli.build_parser()
    a = p.parse_args(["investigate", "--file", "x.exe", "--agent-mode", "v4.3"])
    assert a.agent_mode == "v4.3"
