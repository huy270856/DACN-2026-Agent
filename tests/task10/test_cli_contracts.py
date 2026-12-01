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


# ---- TASK 10 default change: investigate defaults to v5 (investigation-v5.2)
def test_investigate_default_is_v5():
    a = cli.build_parser().parse_args(["investigate", "--file", "x.exe"])
    assert a.agent_mode == "v5"


@pytest.fixture
def fake_v5(monkeypatch):
    from investigation_v4 import application_v5 as v5
    calls = []

    def fake(config, *, file=None, case_id=None, agent_config_=None):
        calls.append({"file": file, "case_id": case_id, "think": agent_config_.think})
        return {"supported": True, "overall_status": "COMPLETED", "agent_mode": "v5"}
    monkeypatch.setattr(v5, "investigate", fake)
    return calls


def test_default_runs_v5_without_warning(tmp_path, capsys, fake_v5, fake_real):
    assert cli.main(["--home", str(tmp_path), "investigate", "--file", "x.exe"]) == 0
    assert fake_v5 == [{"file": "x.exe", "case_id": None, "think": False}] and not fake_real
    assert "LEGACY" not in capsys.readouterr().err


def test_default_think_and_case_id(tmp_path, fake_v5):
    assert cli.main(["--home", str(tmp_path), "investigate", "--case-id", "CASE-" + "a" * 32, "--think"]) == 0
    assert fake_v5[-1] == {"file": None, "case_id": "CASE-" + "a" * 32, "think": True}


def test_default_no_agent_skips_slm(tmp_path, capsys, fake_v5, fake_real):
    assert cli.main(["--home", str(tmp_path), "investigate", "--file", "x.exe", "--no-agent"]) == 0
    assert not fake_v5 and fake_real[-1]["run_agent"] is False
    assert "LEGACY" not in capsys.readouterr().err
