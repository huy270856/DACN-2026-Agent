"""TASK 13B: model install checks SHA-256 against the manifest; runtime requirements are pinned."""
import hashlib
import json
from pathlib import Path

import pytest

from dacn import install_model as IM

REPO = Path(__file__).resolve().parents[1]


def _setup(tmp_path, content=b"locked model bytes"):
    src = tmp_path / "shared" / "model_lightgbm.txt"
    src.parent.mkdir()
    src.write_bytes(content)
    manifest = tmp_path / "model_manifest.json"
    manifest.write_text(json.dumps({"model_sha256": hashlib.sha256(b"locked model bytes").hexdigest()}), encoding="utf-8")
    return src, tmp_path / "artifacts" / "model_lightgbm.txt", manifest


def test_matching_model_is_installed(tmp_path):
    src, target, manifest = _setup(tmp_path)
    target.parent.mkdir()
    assert IM.install(src, target, manifest) == hashlib.sha256(b"locked model bytes").hexdigest()
    assert target.read_bytes() == b"locked model bytes"


def test_mismatching_model_is_refused_and_nothing_is_left(tmp_path):
    src, target, manifest = _setup(tmp_path, b"retrained model")
    target.parent.mkdir()
    with pytest.raises(ValueError, match="không khớp"):
        IM.install(src, target, manifest)
    assert list(target.parent.iterdir()) == []


def test_missing_source_and_cli_exit_codes(tmp_path, capsys):
    _, target, manifest = _setup(tmp_path)
    with pytest.raises(ValueError):
        IM.install(tmp_path / "nope.txt", target, manifest)
    assert IM.main([]) == 2
    assert IM.main([str(tmp_path / "nope.txt")]) == 1 and "Lỗi cài model" in capsys.readouterr().err


def test_runtime_requirements_are_pinned_and_complete():
    lines = [l.strip() for l in (REPO / "requirements.txt").read_text(encoding="utf-8").splitlines()
             if l.strip() and not l.startswith("#")]
    pins = dict(l.split("==") for l in lines)
    assert all("==" in l for l in lines)
    for pkg in ("psutil", "jsonschema", "numpy", "scipy", "scikit-learn", "lightgbm", "lief"):
        assert pkg in pins, pkg
    assert pins["lightgbm"] == "4.5.0" and pins["lief"] == "0.15.1" and pins["numpy"] == "2.5.4"


def test_setup_cmd_installs_requirements_and_verifies_the_model():
    s = (REPO / "setup.cmd").read_text(encoding="ascii")
    assert "pip install -r requirements.txt" in s and "dacn.install_model" in s and "THIEU MODEL" in s


def test_wrong_source_is_refused_even_when_a_good_model_is_already_installed(tmp_path):
    src, target, manifest = _setup(tmp_path)
    target.parent.mkdir()
    IM.install(src, target, manifest)
    src.write_bytes(b"other model")
    with pytest.raises(ValueError):
        IM.install(src, target, manifest)
    assert target.read_bytes() == b"locked model bytes"   # the good model stays


@pytest.mark.parametrize("encoding", ["cp1252", "cp437"])
def test_cli_success_survives_a_redirected_legacy_codepage(tmp_path, encoding):
    """Review M1: the model is installed, so the exit code must be 0 even when the message cannot be encoded."""
    import os
    import subprocess
    import sys
    src, target, manifest = _setup(tmp_path)
    target.parent.mkdir()
    code = ("import sys; from pathlib import Path; from dacn import install_model as IM, investigation as inv; "
            f"inv.MODEL_PATH = Path(r'{target}'); inv.MANIFEST_PATH = Path(r'{manifest}'); "
            f"sys.exit(IM.main([r'{src}']))")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONUTF8", "PYTHONIOENCODING")}
    env["PYTHONIOENCODING"] = encoding
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True)
    assert r.returncode == 0, r.stderr
    assert target.read_bytes() == b"locked model bytes"


def test_failed_copy_leaves_no_partial_file(tmp_path, monkeypatch):
    src, target, manifest = _setup(tmp_path)
    target.parent.mkdir()

    def broken(a, b):
        Path(b).write_bytes(b"half")
        raise OSError("disk full")
    monkeypatch.setattr(IM.shutil, "copyfile", broken)
    with pytest.raises(OSError):
        IM.install(src, target, manifest)
    assert list(target.parent.iterdir()) == []


def test_relative_source_is_resolved_from_the_current_folder(tmp_path, monkeypatch):
    src, target, manifest = _setup(tmp_path)
    target.parent.mkdir()
    monkeypatch.chdir(src.parent)
    IM.install("model_lightgbm.txt", target, manifest)
    assert target.read_bytes() == b"locked model bytes"


@pytest.mark.skipif(__import__("os").name != "nt", reason="cmd.exe")
def test_setup_cmd_resolves_a_relative_model_path_from_the_callers_folder(tmp_path):
    """Review L1: run the real head of setup.cmd (up to the first tool call) from another folder."""
    import subprocess
    lines = (REPO / "setup.cmd").read_text(encoding="ascii").splitlines()
    head = lines[:next(i for i, l in enumerate(lines) if l.startswith("where py"))]
    repo = tmp_path / "repo"
    caller = tmp_path / "caller"
    repo.mkdir()
    caller.mkdir()
    probe = repo / "probe.cmd"
    crlf = chr(13) + chr(10)
    probe.write_bytes((crlf.join(head + ["echo MODEL_SRC=%MODEL_SRC%", "popd"]) + crlf).encode("ascii"))
    out = subprocess.run(["cmd", "/c", str(probe), "m.txt"], cwd=caller, capture_output=True, text=True).stdout
    assert f"MODEL_SRC={caller / 'm.txt'}" in out, out


def test_installing_copy_and_model_are_git_ignored():
    import subprocess
    for rel in ("research/independent_static_ml/artifacts/model_lightgbm.txt",
                "research/independent_static_ml/artifacts/model_lightgbm.txt.installing"):
        assert subprocess.run(["git", "check-ignore", "-q", rel], cwd=REPO).returncode == 0, rel
