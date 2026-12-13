"""TASK 13B: install the locked LightGBM model shared by the team outside Git.

Usage: python -m dacn.install_model [--detector ember2024|ember2018] <path-to-model-file>
TASK 16: the default detector is ember2024 (EMBER2024_PE.model, manifest research/ember2024_detector/artifacts/);
ember2018 installs model_lightgbm.txt (manifest research/independent_static_ml/artifacts/).
The file is copied to a temporary name next to the target, its SHA-256 is checked against
the detector's model_manifest.json, and only then renamed into place.
A mismatch is refused and nothing is installed. The model is never uploaded anywhere.
"""
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

from dacn import investigation as inv


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while b := f.read(1 << 20):
            h.update(b)
    return h.hexdigest()


def detector_for(source) -> str:
    """No --detector given: pick the detector whose manifest lists this file's SHA-256 (TASK 13B usage unchanged)."""
    got = _sha256(Path(source).resolve())
    for name in ("ember2024", "ember2018"):
        manifest = Path(inv.detector_spec(name)["manifest_path"])
        if manifest.exists() and json.loads(manifest.read_text(encoding="utf-8"))["model_sha256"].lower() == got:
            return name
    raise ValueError(f"SHA-256 của model không khớp manifest nào (ember2024, ember2018), KHÔNG cài. File này là {got}.")


def install(source, target: Path = None, manifest: Path = None, detector: str = "ember2018") -> str:
    spec = inv.detector_spec(detector)
    target = Path(target or spec["model_path"])
    manifest = Path(manifest or spec["manifest_path"])
    want = json.loads(manifest.read_text(encoding="utf-8"))["model_sha256"].lower()
    source = Path(source).resolve()   # a relative path means the caller's current folder
    if not source.is_file():
        raise ValueError(f"Không tìm thấy file model: {source}")
    tmp = target.with_name(target.name + ".installing")
    try:
        shutil.copyfile(source, tmp)
        got = _sha256(tmp)   # check the copy, not the source: what is installed is what was checked
        if got != want:
            raise ValueError(f"SHA-256 của model không khớp manifest, KHÔNG cài. Cần {want}, file này là {got}.")
        os.replace(tmp, target)
    finally:
        if tmp.exists():   # never leave a partial or rejected copy behind
            tmp.unlink()
    return got


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):   # review M1: a redirected cp1252 stream must not turn success into exit 1
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    argv = list(sys.argv[1:] if argv is None else argv)
    detector = None
    if len(argv) == 3 and argv[0] == "--detector":
        detector, argv = argv[1], argv[2:]
    if len(argv) != 1:
        print("Cách dùng: python -m dacn.install_model [--detector ember2024|ember2018] <đường dẫn tới file model>\n"
              "  ember2024: EMBER2024_PE.model; ember2018: model_lightgbm.txt do nhóm chia sẻ;\n"
              "  bỏ --detector thì chọn theo SHA-256 của file",
              file=sys.stderr)
        return 2
    try:
        if not Path(argv[0]).is_file():
            raise ValueError(f"Không tìm thấy file model: {Path(argv[0]).resolve()}")
        sha = install(argv[0], detector=detector or detector_for(argv[0]))
    except (OSError, ValueError, KeyError, inv.DetectorUnavailableError) as exc:
        print(f"Lỗi cài model: {exc}", file=sys.stderr)
        return 1
    print(f"Đã cài model, SHA-256 khớp manifest: {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
