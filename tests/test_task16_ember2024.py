"""TASK 16: EMBER2024 product detector (vendored thrember feature v3 + official EMBER2024_PE model).

Benign fixtures only (Windows system files, read and never executed). Tests that need the model file outside Git
skip when it is not installed; the rest run anywhere.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from d0.validate import ContractError, validate  # noqa: E402
from dacn import install_model as IM  # noqa: E402
from dacn import investigation as inv  # noqa: E402
from orchestrator.pe_prediction_result import CONTRACT_PAIRS  # noqa: E402
from research import ember2024_detector as E  # noqa: E402
from research.ember2024_detector import extractor as X  # noqa: E402

NOTEPAD = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "notepad.exe"
PING = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
MODEL_PRESENT = inv.EMBER2024_MODEL_PATH.exists()
needs_model = pytest.mark.skipif(not MODEL_PRESENT, reason="EMBER2024_PE.model not installed (outside Git)")
needs_notepad = pytest.mark.skipif(not NOTEPAD.exists(), reason="benign Windows fixture not present")


def _payload(**over):
    p = {"schema_version": "static-prediction-v2", "detector": "ember2024", "feature_version": 3,
         "feature_count": 2568,
         "extractor": {"name": "thrember", "version": "0ef753e8", "source_revision": E.SOURCE_REVISION,
                       "parser": "pefile 2024.8.26"},
         "target_sha256": "a" * 64, "model_id": "m", "model_sha256": "b" * 64, "threshold": 0.5,
         "raw_score": 0.1, "score_is_calibrated_probability": False, "predicted_label": "benign",
         "predicted_class": 0, "parser_status": "OK", "limitations": []}
    p.update(over)
    return p


# --- vendored source ------------------------------------------------------------------------------------------
def test_vendored_thrember_matches_the_pinned_official_source():
    poc = json.loads((REPO / "evaluation" / "ember2024_poc" / "source_file_manifest.json").read_text(encoding="utf-8")) \
        if (REPO / "evaluation" / "ember2024_poc" / "source_file_manifest.json").exists() else None
    assert X._sha256(E.FEATURES_PATH) == E.FEATURES_SHA256
    assert X._sha256(E.WARNINGS_PATH) == E.WARNINGS_SHA256
    if poc is not None:   # same digests as the official source zip recorded by the POC
        assert poc["source_revision"] == E.SOURCE_REVISION
        assert poc["files"]["features.py"] == E.FEATURES_SHA256
        assert poc["files"]["pefile_warnings.txt"] == E.WARNINGS_SHA256


def test_tampered_vendored_source_is_refused(monkeypatch, tmp_path):
    monkeypatch.setattr(X, "_MODULE", None)
    monkeypatch.setattr(X, "FEATURES_SHA256", "0" * 64)
    with pytest.raises(X.ExtractorIntegrityError):
        X.load_features_module()


def test_manifest_records_the_same_vendored_digests():
    m = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))
    files = m["extractor"]["vendored_files_sha256"]
    assert files["features.py"] == E.FEATURES_SHA256 and files["pefile_warnings.txt"] == E.WARNINGS_SHA256
    assert m["feature_version"] == E.FEATURE_VERSION and m["feature_count"] == E.FEATURE_COUNT
    assert m["score_is_calibrated_probability"] is False


# --- extraction (fail closed) ---------------------------------------------------------------------------------
@pytest.mark.parametrize("data,status", [(b"not a pe at all", "NOT_PE"), (b"MZ" + b"\0" * 62, "PARSE_FAILED")])
def test_non_pe_and_unparsable_pe_are_not_scored(tmp_path, data, status):
    f = tmp_path / "x.bin"
    f.write_bytes(data)
    res = X.extract_from_file(f)
    assert res.status == status and res.vector is None


def test_oversized_target_is_not_read(tmp_path):
    f = tmp_path / "big.bin"
    f.write_bytes(b"MZ" + b"\0" * 100)
    res = X.extract_from_file(f, max_bytes=50)
    assert res.status == "TOO_LARGE" and res.sha256 is None


@needs_notepad
def test_benign_fixture_gives_a_finite_2568_vector():
    res = X.extract_from_file(NOTEPAD)
    assert res.status == "OK" and res.vector.shape == (2568,) and str(res.vector.dtype) == "float32"


@needs_model
@needs_notepad
def test_adapter_subprocess_scores_benign_fixtures_under_isolated_python(tmp_path):
    m = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))
    for target in (NOTEPAD, PING):
        out = subprocess.run(
            [sys.executable, "-I", str(REPO / "research" / "ember2024_detector" / "d5_adapter.py"),
             "--model", str(inv.EMBER2024_MODEL_PATH), "--expected-model-sha256", m["model_sha256"],
             "--model-id", m["model_id"], "--threshold", "0.5", "--target", str(target),
             "--arguments-json", '{"feature_version":3}'], capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stderr
        payload = json.loads(out.stdout)
        validate("static-prediction-v2", payload)
        assert payload["predicted_label"] == "benign" and payload["raw_score"] < 0.2


@needs_model
def test_adapter_refuses_wrong_feature_version_and_wrong_model_digest(tmp_path):
    base = [sys.executable, "-I", str(REPO / "research" / "ember2024_detector" / "d5_adapter.py"),
            "--model", str(inv.EMBER2024_MODEL_PATH), "--model-id", "m", "--threshold", "0.5",
            "--target", str(NOTEPAD)]
    sha = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))["model_sha256"]
    r1 = subprocess.run(base + ["--expected-model-sha256", sha, "--arguments-json", '{"feature_version":2}'],
                        capture_output=True, text=True, timeout=60)
    r2 = subprocess.run(base + ["--expected-model-sha256", "0" * 64, "--arguments-json", '{"feature_version":3}'],
                        capture_output=True, text=True, timeout=60)
    assert r1.returncode != 0 and r1.stdout == "" and r2.returncode != 0 and r2.stdout == ""


# --- contracts --------------------------------------------------------------------------------------------------
def test_v2_payload_validates_and_v1_v2_cannot_be_mixed():
    validate("static-prediction-v2", _payload())
    validate("pe-predict-input-v2", {"feature_version": 3})
    for bad in (_payload(feature_count=2381), _payload(feature_version=2), _payload(detector="ember2018"),
                _payload(parser_status="MALFORMED"), _payload(score_is_calibrated_probability=True)):
        with pytest.raises(ContractError):
            validate("static-prediction-v2", bad)
    with pytest.raises(ContractError):
        validate("static-prediction-v1", _payload())
    with pytest.raises(ContractError):
        validate("pe-predict-input-v2", {"feature_version": 2})
    assert CONTRACT_PAIRS == {("pe-predict-input-v1", "static-prediction-v1"),
                              ("pe-predict-input-v2", "static-prediction-v2")}


# --- detector selection / manifest ----------------------------------------------------------------------------
def test_default_detector_is_ember2024_and_unknown_names_fail_closed(monkeypatch):
    monkeypatch.delenv("DACN_DETECTOR", raising=False)
    assert inv.active_detector() == "ember2024"
    monkeypatch.setenv("DACN_DETECTOR", "ember2018")
    assert inv.active_detector() == "ember2018"
    assert inv.prediction_arguments() == {"feature_version": 2}
    monkeypatch.setenv("DACN_DETECTOR", "ember9999")
    with pytest.raises(inv.DetectorUnavailableError):
        inv.active_detector()


def _fake_2024(monkeypatch, tmp_path, threshold):
    model = tmp_path / "m.model"
    model.write_bytes(b"model")
    m = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))
    m["model_sha256"] = IM._sha256(model)
    m["threshold_selection"]["primary_threshold"] = threshold
    man = tmp_path / "manifest.json"
    man.write_text(json.dumps(m), encoding="utf-8")
    monkeypatch.setattr(inv, "EMBER2024_MODEL_PATH", model)
    monkeypatch.setattr(inv, "EMBER2024_MANIFEST_PATH", man)


@pytest.mark.parametrize("threshold", [None, 0, 1.0, "0.9", True])
def test_unlocked_or_invalid_threshold_fails_closed(monkeypatch, tmp_path, threshold):
    _fake_2024(monkeypatch, tmp_path, threshold)
    with pytest.raises(inv.DetectorUnavailableError):
        inv.load_model_manifest("ember2024")


def test_locked_threshold_loads_and_names_the_detector(monkeypatch, tmp_path):
    _fake_2024(monkeypatch, tmp_path, 0.9)
    m = inv.load_model_manifest("ember2024")
    assert m["detector"] == "ember2024" and m["threshold_selection"]["primary_threshold"] == 0.9


def test_install_model_picks_the_detector_from_the_file_digest(monkeypatch, tmp_path):
    _fake_2024(monkeypatch, tmp_path, 0.9)
    src = tmp_path / "copy.model"
    src.write_bytes(b"model")
    assert IM.detector_for(src) == "ember2024"
    src.write_bytes(b"something else")
    with pytest.raises(ValueError):
        IM.detector_for(src)


# --- D1-D9 end to end (benign fixture) ------------------------------------------------------------------------
@needs_model
@needs_notepad
@pytest.mark.skipif(os.name != "nt", reason="D5 executor is Windows-only")
def test_real_d1_d9_prediction_commits_a_v2_evidence(monkeypatch, tmp_path):
    import case_manager as cm
    from dacn import application as app
    from dacn.config import AppConfig
    m = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))
    if m["threshold_selection"]["primary_threshold"] is None:   # before the lock: exercise the path with a test value
        m["threshold_selection"]["primary_threshold"] = 0.5
        man = tmp_path / "manifest.json"
        man.write_text(json.dumps(m), encoding="utf-8")
        monkeypatch.setattr(inv, "EMBER2024_MANIFEST_PATH", man)
    monkeypatch.delenv("DACN_DETECTOR", raising=False)
    cfg = AppConfig.from_home(tmp_path / "home")
    intake = app.intake_file(str(NOTEPAD), cfg)
    path = cm.case_path(cfg.cases_dir, intake["case_id"])
    state = cm.validate_case(cm.read_json(path))
    _, orch = inv.build_detector_backend(cfg)
    rec = inv.run_static_prediction(cfg, orch, path, state)
    assert rec.outcome == "SUCCESS", rec.reason_code
    v = inv.read_prediction_evidence(cm.validate_case(cm.read_json(path)))["value"]
    assert v["schema_version"] == "static-prediction-v2" and v["detector"] == "ember2024"
    assert v["model_sha256"] == m["model_sha256"] and v["predicted_label"] == "benign"
    assert v["threshold"] == m["threshold_selection"]["primary_threshold"]


def test_replay_track_always_uses_the_2018_detector(monkeypatch):
    monkeypatch.delenv("DACN_DETECTOR", raising=False)
    call = inv._prediction_tool_call("CASE-x", 1, {"kind": "FILE"}, inv.RECORD_PROVIDER_ID, "ember2018")
    assert call["arguments"] == {"feature_version": 2} and call["tool_version"] == inv.TOOL_VERSION


def test_dashboard_names_the_detector_for_old_and_new_cases():
    from dacn.web import views
    assert views._detector_name({"detector": "ember2024"}).startswith("EMBER2024")
    assert views._detector_name({"schema_version": "static-prediction-v1"}).startswith("EMBER2018")
    assert views._detector_name({}) is None


def test_report_markdown_renders_both_payload_versions():
    assert inv._parser_text({"parser": "pefile 2024.8.26"}) == "pefile 2024.8.26"
    assert inv._parser_text({"lief_version": "0.15.1"}) == "LIEF 0.15.1"


def test_false_alarm_note_only_for_ember2024_and_never_claims_agent_filtering():
    from dacn import commands
    note = inv.detector_note({"detector": "ember2024"})
    assert note and "1%" in note and ".NET" in note and "2,5%" in note and "5 file" in note
    assert "chưa được chứng minh" in note
    assert inv.detector_note({"schema_version": "static-prediction-v1"}) is None and inv.detector_note(None) is None
    assert commands.detector_note({"detector": "ember2024"}) == note


def test_manifest_locks_threshold_v2_with_both_candidates_and_its_source():
    ts = json.loads(inv.EMBER2024_MANIFEST_PATH.read_text(encoding="utf-8"))["threshold_selection"]
    assert ts["version"] == "threshold-2024-v2" and ts["status"] == "LOCKED" and ts["target_fpr"] == 0.01
    assert ts["primary_threshold"] == ts["candidates"]["fpr_0.01"]["threshold"]
    assert "fpr_0.001" in ts["candidates"] and ts["history"][0]["version"] == "threshold-2024-dev-v1"
    assert "3d23efef7c0f0b702c5024400cfff4c3744a3832" in ts["source"]["dataset"] and ts["source"]["n_benign"] == 269940
    res = REPO / "evaluation" / "task16" / "threshold_v2_results.json"
    if res.exists():
        assert json.loads(res.read_text(encoding="utf-8"))["thresholds"]["fpr_0.01"]["threshold"] == ts["primary_threshold"]
