"""TASK 10 scan cache (scan-cache-v1): opt-in, exact-key reuse, invalidation on bytes/model/rules/contract/path."""
from __future__ import annotations

import pytest

from monitoring.cli import make_minimal_pe_bytes
from dacn import mvp
from dacn.config import AppConfig

BASE = {"slm_model": "qwen3.5:4b", "detector_model_sha256": "d" * 64, "rules": "pe-structure-rules-v1.2",
        "policy": "action-policy-v2.1/v5-flag-classes-1", "contract": "investigation-v5.2/investigation-v5.2-config-4",
        "absence_rules": "absence-rules-v1.1"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    versions = dict(BASE)

    def comps(path):
        return {"cache_version": mvp.SCAN_CACHE_VERSION, "target_sha256": mvp._sha256_file(path),
                "path": str(path), "motw_sha256": None, **versions}
    monkeypatch.setattr(mvp, "cache_components", comps)
    calls = []

    def fake(config, file):
        calls.append(file)
        return {"case_id": None, "overall_status": "COMPLETED", "detector_verdict": "benign",
                "agent_proposed_action": "ALLOW", "recommendation_action": "ALLOW", "risk_assessment": "LOW"}
    pe = tmp_path / "a.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    return AppConfig.from_home(tmp_path / "home"), pe, calls, fake, versions


def test_cache_off_by_default(env):
    cfg, pe, calls, fake, _ = env
    mvp.scan_file(cfg, str(pe), investigate=fake)
    r = mvp.scan_file(cfg, str(pe), investigate=fake)
    assert len(calls) == 2 and "cache_hit" not in r


def test_hit_on_identical_key(env):
    cfg, pe, calls, fake, _ = env
    a = mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    b = mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    assert len(calls) == 1 and a["cache_hit"] is False and b["cache_hit"] is True
    assert b["effective_action"] == a["effective_action"] and b["cached_from_scan_id"] == a["scan_id"]


@pytest.mark.parametrize("field", list(BASE))
def test_version_change_invalidates(env, field):
    cfg, pe, calls, fake, versions = env
    mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    versions[field] = versions[field] + "-changed"
    r = mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    assert len(calls) == 2 and r["cache_hit"] is False


def test_bytes_change_invalidates(env):
    cfg, pe, calls, fake, _ = env
    mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    pe.write_bytes(make_minimal_pe_bytes() + b"\x00")
    assert mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)["cache_hit"] is False
    assert len(calls) == 2


def test_not_completed_is_not_cached(env):
    cfg, pe, calls, _, _ = env

    def failing(config, file):
        calls.append(file)
        return {"overall_status": "MAX_ITERATIONS", "recommendation_action": "MANUAL_REVIEW"}
    mvp.scan_file(cfg, str(pe), investigate=failing, use_cache=True)
    mvp.scan_file(cfg, str(pe), investigate=failing, use_cache=True)
    assert len(calls) == 2


def test_tampered_entry_is_a_miss(env):
    cfg, pe, calls, fake, _ = env
    mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)
    (p,) = list((cfg.home / "mvp" / "scan_cache").glob("*.json"))
    p.write_text(p.read_text(encoding="utf-8").replace('"qwen3.5:4b"', '"other"'), encoding="utf-8")
    assert mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)["cache_hit"] is False


def test_real_components_include_all_parts(tmp_path):
    pe = tmp_path / "b.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    c = mvp.cache_components(str(pe))
    if c is None:
        pytest.skip("detector manifest unavailable on this host")
    assert {"target_sha256", "path", "motw_sha256", "slm_model", "detector_model_sha256", "rules", "policy",
            "contract", "cache_version"} <= set(c)


def test_real_key_changes_with_the_absence_rules_version(tmp_path, monkeypatch):
    """TASK 11H: a result stored under older absence rules must not be served."""
    from investigation_v4 import verifier
    pe = tmp_path / "a.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    now = mvp.cache_components(str(pe))
    monkeypatch.setattr(verifier, "ABSENCE_RULES_VERSION", "absence-rules-v1.0")
    old = mvp.cache_components(str(pe))
    without = {k: v for k, v in now.items() if k != "absence_rules"}        # the key before TASK 11H
    assert len({mvp._cache_key(x) for x in (now, old, without)}) == 3
