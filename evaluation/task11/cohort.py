"""TASK 11 cohort builder (`task11-cohort-v1`): E1 (100 benign PE), E2 (10 context pairs), repeat subset, W2 cases.

Selection never looks at detector / rules / Agent output. Files are only listed, hashed, parsed (LIEF) and - for E2 -
copied into a lab root outside Git. Nothing is executed. Outputs are write-once. Rules: evaluation/task11/ADDENDUM.md.

  python -m evaluation.task11.cohort exclusion            -> cohort/exclusion.json
  python -m evaluation.task11.cohort e1                   -> cohort/e1_manifest.json, cohort/e1_selection_log.json
  python -m evaluation.task11.cohort e2 --lab <dir>       -> cohort/e2_manifest.json, EVALUATOR_ONLY/e2_labels.json + lab files
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from evaluation.task11.common import HERE, ROOT, expand, file_sha, read, redact, write_once

VERSION = "task11-cohort-v1"
BASE_COMMIT = "d289fb8ab35198df0011a2b70fe135eb45b54916"
MAX_BYTES = 8 * 1024 * 1024
SUFFIXES = (".exe", ".dll")
QUOTA = {"SYSTEM": 34, "PROGRAM_FILES": 33, "THIRD_PARTY": 33}
REPEAT_QUOTA = {"SYSTEM": 7, "PROGRAM_FILES": 7, "THIRD_PARTY": 6}
W2_QUOTA = {"SYSTEM": 10, "PROGRAM_FILES": 10, "THIRD_PARTY": 10}
# (root, recursive, excluded first-level directory names)
ROOTS: Dict[str, List[Tuple[str, bool, Tuple[str, ...]]]] = {
    "SYSTEM": [(r"%SystemRoot%\System32", False, ()), (r"%SystemRoot%\SysWOW64", False, ())],
    "PROGRAM_FILES": [(r"C:\Program Files", True, ("WindowsApps",)), (r"C:\Program Files (x86)", True, ())],
    "THIRD_PARTY": [(r"%USERPROFILE%\AppData\Local\Programs", True, ()), (r"%USERPROFILE%\AppData\Local\CapCut", True, ()),
                    (r"D:\steam", True, ("steamapps",)), (r"D:\hsr\HoYoPlay", True, ()), (r"D:\lagofast\LagoFast", True, ()),
                    (r"D:\Program Files (x86)\WeGame", True, ()), (r"D:\download\MSI Afterburner", True, ()),
                    (r"D:\download\RivaTuner Statistics Server", True, ())],
}
HEX = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
ABS_PE = re.compile(r"(?i)\b[a-z]:(?:\\{1,2}|/)[^\"'`|<>\r\n*?;:]*?\.(?:exe|dll)\b")
BARE_PE = re.compile(r"(?i)(?<![\w.\\/-])[\w][\w.+-]*\.(?:exe|dll)\b")
# Smoke / repeatability reports that name files without a hash. A candidate with one of these base names is excluded.
NAME_SOURCES = ("evaluation/task09a/DEMO_SMOKE.md", "evaluation/task09b/smoke.py", "evaluation/task09b/smoke_v1.json",
                "evaluation/task09c/DEV_SMOKE.md", "evaluation/task09c/DEV_SMOKE_REV2.md", "evaluation/task09c/DEV_SMOKE_V52.md",
                "evaluation/demo/DEMO_E2E.md", "evaluation/demo/DEMO_SCENARIO.md", "evaluation/demo/log/e2e_2026-11-29.txt",
                "evaluation/demo/log/trace_2026-11-29.txt", "evaluation/task10/PROTOCOL.md",
                "evaluation/task05d/sample_discovery.py")
LOCAL_DIRS = ("dacn_data", "demo_agent", "demo_static", "demo_results", "evaluation/demo/runtime", "evaluation/task05d/results/_home",
              "evaluation/task06b/runtime", "evaluation/task08/runtime", "evaluation/task09b/runtime", "evaluation/task09c/runtime")


def _git(*a) -> bytes:
    return subprocess.run(["git", *a], cwd=ROOT, capture_output=True, check=True).stdout


def _hash_if_small(p: str) -> Optional[str]:
    try:
        return file_sha(p) if os.path.isfile(p) else None
    except OSError:
        return None


def build_exclusion() -> Dict[str, Any]:
    """Every SHA-256-like token of every ref in Git + local runtime homes + files named by path / stress rule; superset is harmless."""
    sha: set = set()
    counts: Dict[str, int] = {}

    def add(name, values):
        values = {v.lower() for v in values if v}
        counts[name] = len(values)
        sha.update(values)
    # every branch tip reachable when the list was built; -a = treat binary as text
    refs = sorted(set(_git("for-each-ref", "--format=%(objectname)", "refs/heads", "refs/remotes").decode().split()) | {BASE_COMMIT})
    toks: set = set()
    for r in refs:
        out = subprocess.run(["git", "grep", "-ahoiE", "[0-9a-f]{64}", r], cwd=ROOT, capture_output=True).stdout.decode("ascii", "ignore")
        toks.update(HEX.findall(out))
    add("git_refs_hex64", toks)
    homes = [ROOT / d for d in LOCAL_DIRS]
    tmp = Path(os.environ.get("TEMP", "")) / "claude"
    homes += [p.parent for p in tmp.glob("*/*/scratchpad/**/cases") if p.is_dir()] if tmp.is_dir() else []
    toks = set()
    for h in homes:
        for d, _ds, fs in os.walk(h):
            for f in fs:
                p = Path(d) / f
                try:
                    if p.suffix.lower() in (".json", ".jsonl", ".md", ".txt"):
                        toks.update(HEX.findall(p.read_text(encoding="utf-8", errors="ignore")))
                    elif p.suffix.lower() in (".exe", ".dll", ".bin"):
                        toks.add(file_sha(p))
                except OSError:
                    continue
    add("local_runtime_homes", toks)
    paths: set = set()
    for name in _git("ls-tree", "-r", "--name-only", BASE_COMMIT, "evaluation", "docs").decode().splitlines():
        if name.endswith((".md", ".json", ".py", ".txt", ".ps1")):
            text = _git("show", f"{BASE_COMMIT}:{name}").decode("utf-8", "ignore")
            paths.update(m.replace("\\\\", "\\") for m in ABS_PE.findall(text))
    add("absolute_paths_in_repo_artifacts", [_hash_if_small(p) for p in paths])
    # TASK 10 stress_watch.py rule: first 20 System32\*.exe with 20 kB < size < 2 MB
    s32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
    add("task10_stress_watch_rule", [_hash_if_small(str(p)) for p in sorted(
        p for p in s32.glob("*.exe") if 20_000 < p.stat().st_size < 2_000_000)[:20]])
    names: set = set()
    for n in NAME_SOURCES:
        names.update(x.lower() for x in BARE_PE.findall(_git("show", f"{BASE_COMMIT}:{n}").decode("utf-8", "ignore").replace("\\", " ").replace("/", " ")))
    for n in ("before", "after"):
        names.update(k.lower() for k in json.loads(_git("show", f"{BASE_COMMIT}:evaluation/task10/repeatability_{n}.json"))["summary"])
    return {"version": VERSION, "base_commit": BASE_COMMIT, "source_counts": counts, "n_sha256": len(sha),
            "basenames": sorted(names), "sha256": sorted(sha)}


def list_candidates(stratum: str, roots=None) -> Tuple[List[Tuple[str, str]], Counter]:
    """[(redacted path, real path)] for regular .exe/.dll <= MAX_BYTES; counts of early exclusions."""
    out, ex = [], Counter()
    for root, recursive, skip in (roots or ROOTS)[stratum]:
        real = expand(root)
        if not os.path.isdir(real):
            ex["ROOT_MISSING:" + root] += 1
            continue
        for d, ds, fs in os.walk(real):
            if d == real:
                ds[:] = [x for x in ds if x not in skip]
            if not recursive:
                ds[:] = []
            for f in fs:
                if not f.lower().endswith(SUFFIXES):
                    continue
                p = os.path.join(d, f)
                try:
                    if os.path.islink(p):
                        ex["SYMLINK"] += 1
                    elif os.path.getsize(p) > MAX_BYTES:
                        ex["OVER_8_MIB"] += 1
                    else:
                        out.append((root + p[len(real):], p))
                except OSError:
                    ex["UNREADABLE"] += 1
    return out, ex


def eligible(path: str, stratum: str) -> Optional[str]:
    """None when usable, else the exclusion reason. Static parse only."""
    import lief
    lief.logging.disable()
    from investigation_v4 import evidence_adapter as EA
    try:
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return "NOT_MZ"
        if lief.PE.parse(path) is None:
            return "NOT_PARSEABLE_PE"
        if stratum == "THIRD_PARTY":
            company = (EA.version_info(path)["fields"].get("CompanyName") or "").lower()
            if company.startswith("microsoft"):
                return "MICROSOFT_IN_THIRD_PARTY"
    except Exception as exc:
        return "PARSE_ERROR:" + type(exc).__name__
    return None


def select(hashed: Iterable[Tuple[str, str, str]], n: int, *, used: set, exclude: set, names: set,
           check: Callable[[str], Optional[str]]) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Deterministic: (sha, display, real) sorted by (sha, display.lower()); first n that pass every rule. Mutates `used`."""
    chosen, log = [], []
    for sha, disp, real in sorted(hashed, key=lambda t: (t[0], t[1].lower())):
        if len(chosen) == n:
            break
        why = ("DUPLICATE_SHA256" if sha in used else "USED_IN_EARLIER_COHORT_SHA256" if sha in exclude else
               "USED_IN_EARLIER_SMOKE_NAME" if re.split(r"[\\/]", disp)[-1].lower() in names else check(real))
        if why:
            log.append({"path": disp, "sha256": sha, "reason": why})
            continue
        used.add(sha)
        chosen.append({"path": disp, "sha256": sha})
    return chosen, log


def keyed(rows: List[Dict[str, Any]], key: str, quota: Dict[str, int]) -> List[str]:
    """Result-independent subset: smallest sha256(key + file sha) per stratum."""
    out = []
    for s, n in quota.items():
        r = sorted((x for x in rows if x["stratum"] == s), key=lambda x: hashlib.sha256((key + x["sha256"]).encode()).hexdigest())
        out += [x["id"] for x in r[:n]]
    return sorted(out)


W2_CONDITIONS = ("RAW_T0", "RULES_TEMPLATE", "AGENT_REPORT")


def w2_assignment(man: Dict[str, Any], grader: int) -> List[Dict[str, Any]]:
    """Grader g (0-based): every W2 file once, 10 files per condition (Latin square), own random order. Fixed RNG."""
    import numpy as np
    by = {c["id"]: c for c in man["cases"]}
    files = sorted(man["w2_cases"], key=lambda i: (by[i]["stratum"], hashlib.sha256(("task11-w2-order-v1:" + by[i]["sha256"]).encode()).hexdigest()))
    rows = [{"id": i, "condition": W2_CONDITIONS[(r + grader) % 3]} for r, i in enumerate(files)]
    return [dict(rows[j], position=p) for p, j in enumerate(np.random.default_rng([20261203, grader]).permutation(len(rows)), 1)]


def _hash_all(stratum, roots=None):
    cands, ex = list_candidates(stratum, roots)
    hashed = []
    for disp, real in cands:
        try:
            hashed.append((file_sha(real), disp, real))
        except OSError:
            ex["UNREADABLE"] += 1
    return hashed, ex


def build_e1(exclusion: Dict[str, Any], *, roots=None, quota=None, check=eligible) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    exclude, names = set(exclusion["sha256"]), set(exclusion["basenames"])
    used: set = set()
    rows, log = [], {"version": VERSION, "strata": {}}
    quota = quota or QUOTA
    short = {}
    for s, n in quota.items():
        hashed, ex = _hash_all(s, roots)
        chosen, ex_log = select(hashed, n, used=used, exclude=exclude, names=names, check=lambda p, s=s: check(p, s))
        if len(chosen) < n:
            short[s] = len(chosen)
        rows += [dict(id=f"E1-{len(rows) + i:03d}", stratum=s, **c) for i, c in enumerate(chosen, 1)]
        log["strata"][s] = {"n_listed_le_8mib": len(hashed), "n_unique_sha256": len({h[0] for h in hashed}), "n_selected": len(chosen),
                            "excluded_while_listing": dict(ex), "excluded_while_selecting_counts": dict(Counter(x["reason"] for x in ex_log)),
                            "excluded_while_selecting": ex_log}
    if short:
        raise RuntimeError(f"STRATUM_SHORT {short} of {quota}: PROTOCOL ratio is not changed; stop and report")
    man = {"version": VERSION, "experiment": "E1", "track": "RAW_PE_E2E",
           "label_assumption": "benign is a SOURCE-based assumption (installed OS / vendor software); no file was malware-analysed",
           "quota": quota, "n": len(rows), "cases": rows,
           "repeat_subset": keyed(rows, "task11-repeat-v1:", REPEAT_QUOTA) if quota == QUOTA else [],
           "w2_cases": keyed(rows, "task11-w2-v1:", W2_QUOTA) if quota == QUOTA else []}
    return man, log


MASQ_NAMES = ("svchost.exe", "lsass.exe", "csrss.exe", "explorer.exe")
PAIR_KINDS = ("MASQUERADE",) * 4 + ("MOTW",) * 3 + ("TEMP",) * 3
USER_DIR, DOC_DIR = r"Users\lab\Desktop", r"Users\lab\Documents"
TEMP_DIR, PF_DIR = r"Users\lab\AppData\Local\Temp", r"Program Files"
ZONE3 = b"[ZoneTransfer]\r\nZoneId=3\r\n"


def plan_e2(sources: List[Dict[str, str]]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(neutral cases, evaluator-only labels). Case ids / directories carry no role."""
    if len(sources) != len(PAIR_KINDS):
        raise ValueError("E2 needs exactly 10 source files")
    cases, labels = [], []
    for i, (src, kind) in enumerate(zip(sources, PAIR_KINDS)):
        name = re.split(r"[\\/]", src["path"])[-1]
        spec = {"MASQUERADE": ((USER_DIR, MASQ_NAMES[i % 4], False), (PF_DIR, name, False)),
                "MOTW": ((DOC_DIR, name, True), (DOC_DIR, name, False)),
                "TEMP": ((TEMP_DIR, name, False), (PF_DIR, name, False))}[kind]
        for role, (folder, fname, motw) in zip(("SUSPECT", "CONTROL"), spec):
            h = hashlib.sha256(f"task11-e2-v1:{src['sha256']}:{role}".encode()).hexdigest()[:8]
            cid = "E2-" + h
            cases.append({"id": cid, "lab_path": f"{folder}\\{h}\\{fname}", "sha256": src["sha256"], "zone_identifier": motw})
            labels.append({"id": cid, "pair": i + 1, "kind": kind, "role": role, "source_path": src["path"],
                           "expected": "RAISED" if role == "SUSPECT" else "NOT_RAISED"})
    cases.sort(key=lambda c: c["id"])      # run order = id order = hash order (pairs are not adjacent by construction)
    labels.sort(key=lambda c: (c["pair"], c["role"]))
    return cases, labels


def has_zone(path: str) -> bool:
    try:
        with open(path + ":Zone.Identifier", "rb") as f:
            return f.read() == ZONE3
    except OSError:
        return False


def materialize_e2(cases, labels, lab: Path, real_of: Dict[str, str]) -> None:
    """Copy bytes only (no source ADS, no execution); refuse existing files and any lab inside the repo."""
    lab = lab.resolve()
    if lab.is_relative_to(ROOT):
        raise ValueError("LAB_INSIDE_GIT")
    src = {x["id"]: x["source_path"] for x in labels}
    for c in cases:
        dest = lab / c["lab_path"]
        data = Path(real_of[src[c["id"]]]).read_bytes()
        if hashlib.sha256(data).hexdigest() != c["sha256"]:
            raise ValueError("SOURCE_CHANGED " + c["id"])
        write_once(dest, data)
        if c["zone_identifier"]:
            with open(str(dest) + ":Zone.Identifier", "wb") as f:
                f.write(ZONE3)
        if file_sha(dest) != c["sha256"] or has_zone(str(dest)) != c["zone_identifier"]:
            raise ValueError("LAB_COPY_MISMATCH " + c["id"])


def select_e2_sources(exclusion, e1) -> Tuple[List[Dict[str, str]], List[Dict[str, str]], Dict[str, str]]:
    from investigation_v4.evidence_adapter import SYSTEM_NAMES
    hashed = []
    for s in ("PROGRAM_FILES", "THIRD_PARTY"):
        h, _ = _hash_all(s)
        hashed += [(x, d, r, s) for x, d, r in h if d.lower().endswith(".exe") and Path(r).name.lower() not in SYSTEM_NAMES]
    strat = {r: s for _x, _d, r, s in hashed}
    chosen, log = select([t[:3] for t in hashed], len(PAIR_KINDS), used={c["sha256"] for c in e1["cases"]},
                         exclude=set(exclusion["sha256"]), names=set(exclusion["basenames"]), check=lambda p: eligible(p, strat[p]))
    return chosen, log, {d: r for _x, d, r, _s in hashed}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["exclusion", "e1", "e2"])
    ap.add_argument("--lab", type=Path)
    ap.add_argument("--out", type=Path, default=HERE / "cohort")
    a = ap.parse_args(argv)
    if a.cmd == "exclusion":
        ex = build_exclusion()
        write_once(a.out / "exclusion.json", ex)
        print(ex["source_counts"], ex["n_sha256"], len(ex["basenames"]), ex["basenames"])
        return
    ex = read(a.out / "exclusion.json")
    if a.cmd == "e1":
        man, log = build_e1(ex)
        if redact(man) != man or redact(log) != log:
            raise ValueError("USER_PATH_IN_MANIFEST")
        write_once(a.out / "e1_manifest.json", man)
        write_once(a.out / "e1_selection_log.json", log)
        print(json.dumps({s: {k: v for k, v in x.items() if k != "excluded_while_selecting"} for s, x in log["strata"].items()}, indent=1))
    else:
        if a.lab is None:
            ap.error("--lab required")
        src, log, real_of = select_e2_sources(ex, read(a.out / "e1_manifest.json"))
        cases, labels = plan_e2(src)
        materialize_e2(cases, labels, a.lab, real_of)
        write_once(a.out / "e2_manifest.json", {"version": VERSION, "experiment": "E2", "track": "RAW_PE_E2E", "n": len(cases), "cases": cases})
        write_once(HERE / "EVALUATOR_ONLY" / "e2_labels.json", {"version": VERSION, "labels": labels, "selection_log": log})
        print(len(cases), Counter(x["reason"] for x in log))


if __name__ == "__main__":
    main()
