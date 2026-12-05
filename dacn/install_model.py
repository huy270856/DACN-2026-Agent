"""TASK 13B: install the locked LightGBM model shared by the team outside Git.

Usage: python -m dacn.install_model <path-to-model_lightgbm.txt>
The file is copied to a temporary name next to the target, its SHA-256 is checked against
research/independent_static_ml/artifacts/model_manifest.json, and only then renamed into place.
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


def install(source, target: Path = None, manifest: Path = None) -> str:
    target = Path(target or inv.MODEL_PATH)
    manifest = Path(manifest or inv.MANIFEST_PATH)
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
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        print("Cách dùng: python -m dacn.install_model <đường dẫn tới model_lightgbm.txt do nhóm chia sẻ>",
              file=sys.stderr)
        return 2
    try:
        sha = install(argv[0])
    except (OSError, ValueError, KeyError) as exc:
        print(f"Lỗi cài model: {exc}", file=sys.stderr)
        return 1
    print(f"Đã cài model, SHA-256 khớp manifest: {sha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
