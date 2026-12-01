"""TASK 10 contract freeze: legacy modes warn on stderr; product modes do not."""
from __future__ import annotations

import pytest

from dacn import cli
from dacn import application as app


@pytest.fixture
def fake_real(monkeypatch):
    calls = []

    def fake(config, *, file=None, case_id=None, agent_config=None, run_agent=True):
        calls.append({"file": file, "case_id": case_id, "run_agent": run_agent, "think": agent_config.think})
        return {"supported": True, "overall_status": "COMPLETED"}
    monkeypatch.setattr(app, "investigate_real", fake)
    return calls


@pytest.mark.parametrize("mode", ["v1"])
def test_legacy_mode_warns(tmp_path, capsys, fake_real, mode):
    assert cli.main(["--home", str(tmp_path), "investigate", "--file", "x.exe", "--agent-mode", mode]) == 0
    assert "LEGACY" in capsys.readouterr().err


def test_legacy_no_agent_does_not_warn(tmp_path, capsys, fake_real):
    assert cli.main(["--home", str(tmp_path), "investigate", "--file", "x.exe", "--agent-mode", "v1",
                     "--no-agent"]) == 0
    assert "LEGACY" not in capsys.readouterr().err
    assert fake_real[-1]["run_agent"] is False


def test_mode_sets():
    assert set(cli.LEGACY_AGENT_MODES) == {"v1", "multistep", "multistep-repair"}
    assert set(cli.PRODUCT_AGENT_MODES) == {"v5", "v4.3"}
