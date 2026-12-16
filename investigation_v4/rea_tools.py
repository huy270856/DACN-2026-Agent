"""TASK 22A: locate the REA toolchain (Node + rea-agents + Ghidra + JDK) that lives OUTSIDE Git.

Same pattern as the detector model (dacn.install_model): the expected SHA-256 values are in Git
(rea_tools_manifest.json); the tools are installed by the operator; `python -m dacn.install_rea` checks every file of
each component against the manifest (tree digest) and only then writes rea_tools.local.json (gitignored) with the
absolute paths. At run time D5 re-checks the SHA-256 of the entry files (`runtime_pins`) on every run; the rest of the
trees is checked at install time only (known limit, like the Python stdlib of the analyzers).

Anything missing or different -> NotAvailable: the code view reports NOT_AVAILABLE and the app works without it.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Tuple

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
MANIFEST = HERE / "rea_tools_manifest.json"
LOCAL = REPO / "rea_tools.local.json"
MANIFEST_VERSION = "rea-tools-manifest-v1"
LOCAL_VERSION = "rea-tools-local-v1"
COMPONENTS = ("node", "rea", "ghidra", "jdk")


class NotAvailable(Exception):
    pass


def file_sha(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> Tuple[str, int]:
    """SHA-256 over 'relative/posix/path NUL sha256 LF' of every regular file, sorted. Links are not followed."""
    root = Path(root)
    rows: List[str] = []
    for base, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in files:
            p = Path(base) / name
            if p.is_symlink():
                continue
            rows.append(f"{p.relative_to(root).as_posix()}\0{file_sha(p)}\n")
    rows.sort()
    return hashlib.sha256("".join(rows).encode("utf-8")).hexdigest(), len(rows)


def load_manifest(path: Path = MANIFEST) -> dict:
    m = json.loads(Path(path).read_text(encoding="utf-8"))
    if m.get("manifest_version") != MANIFEST_VERSION or set(m.get("components", {})) != set(COMPONENTS):
        raise NotAvailable("rea tools manifest invalid")
    return m


def load(local: Path = LOCAL, manifest: Path = MANIFEST) -> dict:
    """The verified tool locations, with runtime pins re-hashed now. Raises NotAvailable (fail closed)."""
    try:
        m = load_manifest(manifest)
        loc = json.loads(Path(local).read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise NotAvailable("REA chưa được cài (chưa có rea_tools.local.json; chạy python -m dacn.install_rea)")
    except (ValueError, OSError) as exc:
        raise NotAvailable(f"rea tools config unreadable: {type(exc).__name__}")
    if loc.get("local_version") != LOCAL_VERSION or loc.get("manifest_sha256") != file_sha(manifest):
        raise NotAvailable("rea_tools.local.json was written for another manifest; run python -m dacn.install_rea")
    pins = []
    for comp in COMPONENTS:
        root = Path(loc["roots"][comp])
        for rel, want in m["components"][comp]["runtime_files"].items():
            p = (root / rel).resolve()
            if not p.is_file():
                raise NotAvailable(f"{comp}: missing {rel}")
            if file_sha(p) != want:
                raise NotAvailable(f"{comp}: SHA-256 of {rel} differs from the manifest")
            pins.append((str(p), want))
    roots = {c: str(Path(loc["roots"][c]).resolve()) for c in COMPONENTS}
    return {"roots": roots, "pins": pins, "local_path": str(Path(local).resolve()),
            "node_exe": str((Path(roots["node"]) / m["components"]["node"]["entry"]).resolve()),
            "rea_entry": str((Path(roots["rea"]) / m["components"]["rea"]["entry"]).resolve()),
            "jdk_home": roots["jdk"], "ghidra_dir": roots["ghidra"],
            "rea_version": m["components"]["rea"]["version"], "ghidra_version": m["components"]["ghidra"]["version"]}


def adapter_config(tools: dict) -> dict:
    """What the adapter reads from rea_tools.local.json (absolute, verified paths only)."""
    return {k: tools[k] for k in ("node_exe", "rea_entry", "jdk_home", "ghidra_dir", "rea_version", "ghidra_version")}
