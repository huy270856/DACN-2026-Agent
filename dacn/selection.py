"""Trusted human selections, opaque IDs and read-only identity revalidation."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys


def snapshot(path, kind):
    p = Path(path)
    if not p.is_absolute() or str(p).startswith("\\\\"):
        raise ValueError("LOCAL_ABSOLUTE_TARGET_REQUIRED")
    resolved = p.resolve(strict=True)
    for part in [p, *p.parents]:
        if part.is_symlink() or getattr(part.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("REPARSE_SELECTION_DENIED")
    st = resolved.stat()
    if kind not in ("FILE", "FOLDER") or (kind == "FILE" and not resolved.is_file()) or (kind == "FOLDER" and not resolved.is_dir()):
        raise ValueError("SELECTION_KIND_MISMATCH")
    if kind == "FOLDER" and resolved == Path(resolved.anchor):
        raise ValueError("DRIVE_ROOT_SELECTION_DENIED")
    out = {"path": str(resolved), "kind": kind, "device": st.st_dev, "inode": st.st_ino}
    if kind == "FILE":
        out.update(size=st.st_size, mtime_ns=st.st_mtime_ns)
        # Large files retain Node B's existing too-large outcome. Do not pre-read
        # arbitrary-sized bytes in the picker; Node B owns authoritative hashing.
        if st.st_size <= 16 * 1024 * 1024:
            with resolved.open("rb") as handle:
                before = os.fstat(handle.fileno())
                value = handle.read(16 * 1024 * 1024 + 1)
                after = os.fstat(handle.fileno())
            sig = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns)
            if len(value) > 16 * 1024 * 1024 or sig(st) != sig(before) or sig(before) != sig(after) or sig(after) != sig(resolved.stat()):
                raise ValueError("SELECTED_TARGET_CHANGED")
            out["sha256"] = hashlib.sha256(value).hexdigest()
    return out


def revalidate(value):
    if snapshot(value["path"], value["kind"]) != value:
        raise ValueError("SELECTED_TARGET_CHANGED")
    return value["path"]


def native_pick(kind):
    """Only invoked by a foreground user click; tests replace this function."""
    import json
    if kind not in ("FILE", "FOLDER"):
        raise ValueError("INVALID_SELECTION_KIND")
    result = subprocess.run([sys.executable, str(Path(__file__).with_name("picker.py")), kind],
                            capture_output=True, encoding="utf-8", timeout=180,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode or len(result.stdout) > 32768:
        raise RuntimeError("NATIVE_PICKER_UNAVAILABLE")
    value = json.loads(result.stdout)
    return value.get("path")
