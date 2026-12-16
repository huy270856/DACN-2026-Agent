"""TASK 22A: register the REA toolchain installed outside Git (Node, rea-agents, Ghidra, JDK) for the code view.

Usage:
  python -m dacn.install_rea [--node DIR] [--rea DIR] [--ghidra DIR] [--jdk DIR]
Defaults are the DEV machine layout (C:\\dacn-tools, global npm). Every file of rea/Ghidra/JDK is hashed and compared
with investigation_v4/rea_tools_manifest.json (tree digest; node: node.exe only). Only when all match is
rea_tools.local.json written (gitignored). Nothing is downloaded and nothing is sent anywhere.
Without it the code view ("Xem sâu") reports NOT_AVAILABLE and the rest of the app works.

  python -m dacn.install_rea --write-manifest   (DEV only) record the current install as the manifest.
"""
import argparse
import json
import os
import sys
from pathlib import Path

from investigation_v4 import rea_tools as RT

DEFAULTS = {
    "node": r"C:\Program Files\nodejs",
    "rea": str(Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules" / "rea-agents"),
    "ghidra": r"C:\dacn-tools\ghidra_x\ghidra_12.1.4_PUBLIC",
    "jdk": r"C:\dacn-tools\jdk_x\jdk-21.0.13+9",
}
ENTRIES = {"node": "node.exe", "rea": "scripts/rea.mjs", "ghidra": "Ghidra/application.properties",
           "jdk": "bin/java.exe"}
RUNTIME = {"node": ["node.exe"], "rea": ["scripts/rea.mjs", "package.json"],
           "ghidra": ["Ghidra/application.properties"], "jdk": ["bin/java.exe"]}
TREE = ("rea", "ghidra", "jdk")   # node: only node.exe (its folder also holds npm, which the code view never runs)


def _versions(roots):
    pkg = json.loads((Path(roots["rea"]) / "package.json").read_text(encoding="utf-8"))
    props = (Path(roots["ghidra"]) / "Ghidra" / "application.properties").read_text(encoding="utf-8")
    gver = next((l.split("=", 1)[1].strip() for l in props.splitlines() if l.startswith("application.version=")), "?")
    return {"rea": pkg.get("version", "?"), "ghidra": gver, "jdk": Path(roots["jdk"]).name, "node": "?"}


def write_manifest(roots, path=RT.MANIFEST):
    ver = _versions(roots)
    comps = {}
    for c in RT.COMPONENTS:
        tree = RT.tree_digest(Path(roots[c])) if c in TREE else (None, None)
        comps[c] = {"version": ver[c], "entry": ENTRIES[c], "tree_sha256": tree[0], "tree_files": tree[1],
                    "runtime_files": {r: RT.file_sha(Path(roots[c]) / r) for r in RUNTIME[c]}}
    m = {"manifest_version": RT.MANIFEST_VERSION,
         "note": "SHA-256 of the REA toolchain used by static.code_view_rea (TASK 22). Tools live outside Git.",
         "components": comps}
    Path(path).write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    return m


def install(roots, manifest=RT.MANIFEST, local=RT.LOCAL):
    m = RT.load_manifest(manifest)
    for c in RT.COMPONENTS:
        spec, root = m["components"][c], Path(roots[c]).resolve()
        if not root.is_dir():
            raise RT.NotAvailable(f"{c}: không tìm thấy thư mục {root}")
        for rel, want in spec["runtime_files"].items():
            if not (root / rel).is_file() or RT.file_sha(root / rel) != want:
                raise RT.NotAvailable(f"{c}: {rel} thiếu hoặc SHA-256 không khớp manifest, KHÔNG cài")
        if spec.get("tree_sha256"):
            got, n = RT.tree_digest(root)
            if got != spec["tree_sha256"]:
                raise RT.NotAvailable(f"{c}: nội dung thư mục khác manifest ({n} file), KHÔNG cài")
    roots = {c: str(Path(roots[c]).resolve()) for c in RT.COMPONENTS}
    loc = {"local_version": RT.LOCAL_VERSION, "manifest_sha256": RT.file_sha(manifest), "roots": roots,
           "node_exe": str(Path(roots["node"]) / m["components"]["node"]["entry"]),
           "rea_entry": str((Path(roots["rea"]) / m["components"]["rea"]["entry"]).resolve()),
           "jdk_home": roots["jdk"], "ghidra_dir": roots["ghidra"],
           "rea_version": m["components"]["rea"]["version"], "ghidra_version": m["components"]["ghidra"]["version"]}
    tmp = Path(str(local) + ".installing")
    tmp.write_text(json.dumps(loc, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, local)
    return loc


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(prog="python -m dacn.install_rea")
    for c in RT.COMPONENTS:
        ap.add_argument("--" + c, default=DEFAULTS[c])
    ap.add_argument("--write-manifest", action="store_true")
    a = ap.parse_args(argv)
    roots = {c: getattr(a, c) for c in RT.COMPONENTS}
    try:
        if a.write_manifest:
            write_manifest(roots)
            print(f"Đã ghi manifest: {RT.MANIFEST}")
        else:
            install(roots)
            RT.load()
            print("REA đã cài và khớp SHA-256: tính năng Xem sâu sẵn sàng.")
    except (RT.NotAvailable, OSError, ValueError, KeyError) as exc:
        print(f"REA KHÔNG sẵn sàng: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
