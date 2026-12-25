"""Scan cache v2: opt-in; identity invalidation and local metadata failure are fail-closed."""
from __future__ import annotations

import pytest

from monitoring.cli import make_minimal_pe_bytes
from dacn import mvp
from dacn.config import AppConfig

BASE = {"slm_model": "qwen3.5:4b", "detector_model_sha256": "d" * 64, "rules": "pe-structure-rules-v1.2",
        "policy": "action-policy-v2.1/v5-flag-classes-1", "contract": "investigation-v5.2/investigation-v5.2-config-4",
        "absence_rules": "absence-rules-v1.1", "slm_identity": {"model_digest": "a" * 64},
        "agent_config": {"think": False}}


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
    versions[field] = dict(versions[field], changed=True) if isinstance(versions[field], dict) else versions[field] + "-changed"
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


@pytest.fixture
def local_metadata(monkeypatch):
    identity = {"model_digest": "a" * 64, "runtime_version": "fixture", "model_settings_sha256": "b" * 64}
    monkeypatch.setattr(mvp, "_ollama_identity", lambda cfg: dict(identity))
    return identity


def test_real_components_include_all_parts(tmp_path, local_metadata):
    pe = tmp_path / "b.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    c = mvp.cache_components(str(pe))
    if c is None:
        pytest.skip("detector manifest unavailable on this host")
    assert {"target_sha256", "path", "motw_sha256", "slm_model", "detector_model_sha256", "rules", "policy",
            "contract", "cache_version", "slm_identity", "agent_config", "v4_config", "v5_config", "decoding",
            "detector", "detector_threshold", "evidence_rules"} <= set(c)
    assert c["cache_version"] == "scan-cache-v4"   # TASK 27: + evidence tool rules


def test_real_key_changes_with_the_absence_rules_version(tmp_path, monkeypatch, local_metadata):
    """TASK 11H: a result stored under older absence rules must not be served."""
    from investigation_v4 import verifier
    pe = tmp_path / "a.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    now = mvp.cache_components(str(pe))
    monkeypatch.setattr(verifier, "ABSENCE_RULES_VERSION", "absence-rules-v1.0")
    old = mvp.cache_components(str(pe))
    without = {k: v for k, v in now.items() if k != "absence_rules"}        # the key before TASK 11H
    assert len({mvp._cache_key(x) for x in (now, old, without)}) == 3


@pytest.mark.parametrize("field", ["model_digest", "runtime_version", "model_settings_sha256"])
def test_same_model_tag_different_identity_misses(tmp_path, local_metadata, field):
    pe = tmp_path / "fixture.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    before = mvp.cache_components(str(pe))
    local_metadata[field] += "changed"
    assert mvp._cache_key(before) != mvp._cache_key(mvp.cache_components(str(pe)))


def test_key_tracks_actual_scan_config_not_unconsumed_environment(tmp_path, monkeypatch, local_metadata):
    from dataclasses import asdict, replace
    from investigation_v4 import application as v43
    pe = tmp_path / "fixture.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    actual = v43.agent_config()
    monkeypatch.setenv("DACN_AGENT_MODEL", "qwen3:1.7b")
    now = mvp.cache_components(str(pe))
    assert now["agent_config"] == asdict(actual) and now["slm_model"] == actual.model
    monkeypatch.setattr(v43, "agent_config", lambda: replace(actual, think=not actual.think))
    assert mvp._cache_key(now) != mvp._cache_key(mvp.cache_components(str(pe)))


def test_missing_identity_disables_cache_without_breaking_scan(tmp_path, monkeypatch):
    monkeypatch.setattr(mvp, "_ollama_identity", lambda cfg: None)
    pe = tmp_path / "fixture.exe"
    pe.write_bytes(make_minimal_pe_bytes())
    cfg = AppConfig.from_home(tmp_path / "home")
    calls = []

    def fake(*args, **kwargs):
        calls.append(1)
        return {"overall_status": "COMPLETED", "recommendation_action": "ALLOW"}

    for _ in range(2):
        assert mvp.scan_file(cfg, str(pe), investigate=fake, use_cache=True)["cache_hit"] is False
    assert len(calls) == 2 and not (cfg.home / "mvp" / "scan_cache").exists()


def test_identity_changes_during_scan_are_not_stored(env, monkeypatch):
    cfg, pe, calls, fake, versions = env

    def changing(*args):
        versions["slm_identity"] = {"model_digest": "c" * 64}
        return fake(*args)

    mvp.scan_file(cfg, str(pe), investigate=changing, use_cache=True)
    assert not list((cfg.home / "mvp" / "scan_cache").glob("*.json"))


@pytest.mark.parametrize("failure", ["missing_digest", "malformed_digest", "duplicate", "timeout", "version", "show", "retarget"])
def test_metadata_identity_fails_closed(monkeypatch, failure):
    from agent.config import AgentConfig
    calls = []

    def fake(host, endpoint, *, data=None, timeout, max_bytes):
        calls.append(endpoint)
        assert host == "http://127.0.0.1:11434" and timeout == 1.0 and max_bytes == 1024 * 1024
        if failure == "timeout":
            raise TimeoutError()
        if endpoint == "/api/tags":
            model = {"name": "qwen3.5:4b", "digest": "a" * 64}
            if failure == "missing_digest": model.pop("digest")
            if failure == "malformed_digest": model["digest"] = "tag-only"
            if failure == "retarget" and len(calls) > 1: model["digest"] = "c" * 64
            return {"models": [model, model] if failure == "duplicate" else [model]}
        if endpoint == "/api/version": return {"version": None if failure == "version" else "fixture-runtime"}
        assert endpoint == "/api/show" and data == {"model": "qwen3.5:4b"}
        return {} if failure == "show" else {"template": "fixture-template", "parameters": "fixture"}

    monkeypatch.setattr("agent.planner.local_ollama_json", fake)
    assert mvp._ollama_identity(AgentConfig()) is None


def test_metadata_identity_uses_digest_and_runtime_without_inference(monkeypatch):
    from agent.config import AgentConfig
    calls = []

    def fake(host, endpoint, **kwargs):
        calls.append(endpoint)
        return {"/api/tags": {"models": [{"name": "qwen3.5:4b", "digest": "a" * 64}]},
                "/api/version": {"version": "fixture-runtime"},
                "/api/show": {"template": "fixture", "parameters": "temperature 0.1"}}[endpoint]

    monkeypatch.setattr("agent.planner.local_ollama_json", fake)
    identity = mvp._ollama_identity(AgentConfig())
    assert identity["model_digest"] == "a" * 64 and identity["runtime_version"] == "fixture-runtime"
    assert calls == ["/api/tags", "/api/version", "/api/show", "/api/tags"]
