"""TASK 11 harness (`task11-harness-v2`) for E1 / E2 / E4.

  run    one arm, one seed, one repetition over a frozen cohort (confirmatory). Refuses: --use-cache, a dirty tree,
         HEAD != --freeze-commit, a changed PROTOCOL, an ADDENDUM that is not FROZEN, a wrong Ollama / model / detector,
         changed input files, an arm that already completed.
  check  every guard of `run` without starting anything.
  seal   add the missing marker + manifest to an attempt whose process was killed (new files only).
  smoke  DEV only, files outside the cohort.
  export compact, path-redacted records of a finished run -> evaluation/task11/results/ (Git).

Run directories are write-once and never resumed. Raw traces and per-case homes stay outside Git.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from evaluation.task11 import arms as A
from evaluation.task11.common import HERE, ROOT, expand, file_sha, has_user_path, read, redact, write_once

VERSION = "task11-harness-v2"
DEFAULT_RUNS = Path(r"D:\dacn_task11\runs")
DEFAULT_LAB = Path(r"D:\dacn_task11\e2_lab")
PROTOCOL_SHA = "a951a17dd7f6c6ef2ce7ec29516e29247fa5a22e30d31673ce143d171de66a17"
CONFIRMATORY, DEV = "INDEPENDENT_CONFIRMATORY", "DEV_SMOKE"
# The only untracked paths tolerated (owner files that existed before TASK 11; no run imports or reads them).
ALLOWED_UNTRACKED = (".claude/", "docs/ARCHITECTURE.md", "docs/HANDOFF.md", "docs/REVIEW.md", "docs/TASK.md")
MIN_FREE_BYTES = 5 * 1024 ** 3
# cohort -> allowed (arm, seed, rep). rep 1 = main run; reps 2 and 3: every SLM arm, seed 42, on the 20-file subset.
PLAN = {"E1": [("DET", None, 1), ("RULES", None, 1), ("AGENT", 42, 1), ("AGENT", 7, 1), ("NOGROUND", 42, 1), ("NOGROUND", 7, 1)],
        "E1_REPEAT20": [("AGENT", 42, 2), ("AGENT", 42, 3), ("NOGROUND", 42, 2), ("NOGROUND", 42, 3)],
        "E2": [("AGENT", 42, 1)]}


class GuardError(RuntimeError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


# ------------------------------------------------------------------------------------------------ guards
def git(*a) -> str:
    return subprocess.run(["git", "-c", "core.quotepath=false", *a], cwd=ROOT, capture_output=True,
                          check=True).stdout.decode("utf-8", "replace")


def tree_problems(porcelain: str) -> List[str]:
    """`git status --porcelain --untracked-files=all` -> refused entries: every tracked change, and every untracked
    file that is not one of the named pre-existing owner files."""
    bad = []
    for line in porcelain.splitlines():
        if not line.strip():
            continue
        path = line[3:].strip().strip('"')
        if line[:2] == "??" and any(path == a or (a.endswith("/") and path.startswith(a)) for a in ALLOWED_UNTRACKED):
            continue
        bad.append(line)
    return bad


def check_guards(*, use_cache: bool, freeze_commit: str, head: str, porcelain: str, protocol: bytes, addendum: str) -> None:
    if use_cache:
        raise GuardError("CACHE_FORBIDDEN: --use-cache is not allowed in E1-E4")
    if not re.fullmatch(r"[0-9a-f]{40}", freeze_commit or ""):
        raise GuardError("FREEZE_COMMIT_REQUIRED: full 40-hex commit id")
    if head != freeze_commit:
        raise GuardError(f"HEAD_NOT_FREEZE: HEAD {head} != {freeze_commit}")
    bad = tree_problems(porcelain)
    if bad:
        raise GuardError("DIRTY_TREE: " + "; ".join(bad[:10]))
    if hashlib.sha256(protocol).hexdigest() != PROTOCOL_SHA:
        raise GuardError("PROTOCOL_CHANGED")
    if not re.search(r"(?m)^- \*\*Trạng thái:\*\* FROZEN\b", addendum):
        raise GuardError("ADDENDUM_NOT_FROZEN")


def confirmatory_guard(freeze_commit: str, use_cache: bool) -> None:
    protocol = subprocess.run(["git", "show", "HEAD:evaluation/task10/PROTOCOL.md"], cwd=ROOT, capture_output=True,
                              check=True).stdout
    check_guards(use_cache=use_cache, freeze_commit=freeze_commit, head=git("rev-parse", "HEAD").strip(),
                 porcelain=git("status", "--porcelain", "--untracked-files=all"), protocol=protocol,
                 addendum=(HERE / "ADDENDUM.md").read_text(encoding="utf-8"))


def blob_sha(rel: str) -> str:
    """SHA-256 of the committed content (`git show HEAD:<rel> | sha256sum`): independent of core.autocrlf."""
    return hashlib.sha256(subprocess.run(["git", "show", f"HEAD:{rel}"], cwd=ROOT, capture_output=True, check=True).stdout).hexdigest()


def end_check(freeze_commit: str) -> Dict[str, Any]:
    """HEAD and tree re-checked when a run ends. Recorded with the run and repeated in the metrics file."""
    head, bad = git("rev-parse", "HEAD").strip(), tree_problems(git("status", "--porcelain", "--untracked-files=all"))
    return {"head": head, "head_is_freeze": head == freeze_commit, "tree_problems": bad, "ok": head == freeze_commit and not bad}


def outside_git(p: Path) -> Path:
    p = Path(p).resolve()
    if p.is_relative_to(ROOT) or any((q / ".git").exists() for q in [p, *p.parents]):
        raise GuardError(f"RUNS_ROOT_INSIDE_GIT: {p}")
    return p


# ------------------------------------------------------------------------------------------------ environment
def probe() -> Dict[str, Any]:
    from evaluation.task06b_j import runner
    return runner.probe_ollama()


def check_ollama(info) -> None:
    from evaluation.task07b.harness import check_qwen   # pinned model digest + Ollama version used since 07B
    check_qwen(info)


def environment(ollama: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    from importlib import metadata
    from dacn import investigation as inv
    from investigation_v4 import action_policy as AP, contract, structure_rules as SR, v5_judge as J
    mm = inv.load_model_manifest()
    libs = {}
    for n in ("numpy", "scipy", "scikit-learn", "lightgbm", "lief", "jsonschema", "psutil", "pytest"):
        try:
            libs[n] = metadata.version(n)
        except metadata.PackageNotFoundError:
            libs[n] = None
    return {"python": sys.version, "venv": sys.prefix != sys.base_prefix, "libraries": libs, "os": platform.platform(),
            "cpu": platform.processor(), "cpu_logical": os.cpu_count(), "ollama": ollama,
            "detector": {"model_sha256": mm["model_sha256"], "threshold": mm["threshold_selection"]["primary_threshold"]},
            "contracts": {"agent": contract.VERSION_52, "agent_config": J.V52_CONFIG.version,
                          "noground": contract.VERSION_NOG2, "policy": AP.POLICY_V21,
                          "flag_classes": AP.FLAG_CLASSES_VERSION, "rules": SR.RULES_VERSION_13,
                          "rules_map": A.MAP_VERSION, "cache": "FORBIDDEN"}}


class Sampler:
    """1 Hz resource samples. The measuring tool is recorded with the numbers."""
    TOOLS = {"cpu_ram": "psutil: system-wide cpu_percent and virtual_memory().used; RSS sum of the harness process "
                        "tree and all ollama / llama-server processes",
             "vram": "nvidia-smi --query-gpu=memory.used,utilization.gpu -lms 1000 (whole GPU, includes the desktop)"}

    def __init__(self, interval=1.0):
        self.interval = interval
        self.cpu, self.ram, self.rss, self.vram, self.gpu = [], [], [], [], []
        self.stop_ev, self.proc, self.threads = threading.Event(), None, []

    @staticmethod
    def _rss(psutil):
        me = psutil.Process()
        procs = {me.pid: me}
        procs.update({p.pid: p for p in me.children(recursive=True)})
        for p in psutil.process_iter(["name"]):
            if any(k in (p.info["name"] or "").lower() for k in ("ollama", "llama")):
                procs[p.pid] = p
        total = 0
        for p in procs.values():
            try:
                total += p.memory_info().rss
            except psutil.Error:
                pass
        return total

    def _cpu_loop(self):
        import psutil
        psutil.cpu_percent()
        while not self.stop_ev.wait(self.interval):
            try:
                sample = psutil.cpu_percent(), psutil.virtual_memory().used, self._rss(psutil)
            except psutil.Error:
                continue
            for series, v in zip((self.cpu, self.ram, self.rss), sample):
                series.append(v)

    def _gpu_loop(self):
        for line in self.proc.stdout:
            try:
                m, u = (float(x) for x in line.split(","))
            except ValueError:
                continue
            self.vram.append(m)
            self.gpu.append(u)

    def __enter__(self):
        self.threads = [threading.Thread(target=self._cpu_loop, daemon=True)]
        try:
            self.proc = subprocess.Popen(["nvidia-smi", "--query-gpu=memory.used,utilization.gpu",
                                          "--format=csv,noheader,nounits", "-lms", "1000"],
                                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            self.threads.append(threading.Thread(target=self._gpu_loop, daemon=True))
        except OSError:
            self.proc = None
        for t in self.threads:
            t.start()
        return self

    def __exit__(self, *exc):
        self.stop_ev.set()
        if self.proc:
            self.proc.kill()
        for t in self.threads:
            t.join(timeout=5)

    def summary(self) -> Dict[str, Any]:
        def s(v, div=1.0):
            return {"n": len(v), "first": round(v[0] / div, 1), "mean": round(sum(v) / len(v) / div, 1),
                    "peak": round(max(v) / div, 1)} if v else None
        mb = 1024 ** 2
        return {"tools": self.TOOLS, "system_cpu_percent": s(self.cpu), "system_ram_used_mib": s(self.ram, mb),
                "harness_plus_ollama_rss_mib": s(self.rss, mb), "gpu_memory_used_mib": s(self.vram),
                "gpu_util_percent": s(self.gpu)}

    def samples(self):
        return {"system_cpu_percent": self.cpu, "system_ram_used": self.ram, "harness_plus_ollama_rss": self.rss,
                "gpu_memory_used_mib": self.vram, "gpu_util_percent": self.gpu}


# ------------------------------------------------------------------------------------------------ cohort loading
def load_cohort(cohort: str, lab: Path) -> List[Dict[str, Any]]:
    """[{id, stratum, path (display), real, sha256, zone}]. Never opens EVALUATOR_ONLY."""
    if cohort == "E2":
        return [{"id": c["id"], "stratum": None, "path": "<E2_LAB>\\" + c["lab_path"], "real": str(Path(lab) / c["lab_path"]),
                 "sha256": c["sha256"], "zone": c["zone_identifier"]}
                for c in read(HERE / "cohort" / "e2_manifest.json")["cases"]]
    man = read(HERE / "cohort" / "e1_manifest.json")
    rows = [{"id": c["id"], "stratum": c["stratum"], "path": c["path"], "real": expand(c["path"]), "sha256": c["sha256"],
             "zone": None} for c in man["cases"]]
    if cohort == "E1_REPEAT20":
        rows = [r for r in rows if r["id"] in set(man["repeat_subset"])]
    return rows


def input_problem(c: Dict[str, Any]) -> Optional[str]:
    from evaluation.task11.cohort import has_zone
    try:
        if file_sha(c["real"]) != c["sha256"]:
            return "SHA_CHANGED"
    except OSError as exc:
        return type(exc).__name__
    if c["zone"] is not None and has_zone(c["real"]) != c["zone"]:
        return "ZONE_IDENTIFIER_CHANGED"
    return None


# ------------------------------------------------------------------------------------------------ attempts
def run_name(cohort, arm, seed, rep):
    return f"{cohort}_{arm}" + (f"_s{seed}" if seed is not None else "") + (f"_rep{rep}" if rep != 1 else "")


STATES = ("HARNESS_ABORT", "INFRA_ABORT", "COMPLETE")


def attempt_state(d: Path) -> str:
    """UNSEALED = still running, or killed before its marker / manifest was written."""
    if not (d / "MANIFEST_SHA256.json").exists():
        return "UNSEALED"
    return next((s for s in STATES if (d / f"{s}.json").exists()), "UNSEALED")


def _alive(meta: Dict[str, Any]) -> bool:
    import psutil
    try:
        return abs(psutil.Process(meta["process"]["pid"]).create_time() - meta["process"]["create_time"]) < 1
    except (KeyError, psutil.Error):
        return False


def seal(d: Path, reason: str) -> str:
    """Killed attempt -> INFRA_ABORT marker + manifest. Creates new files only; refuses a sealed or running attempt."""
    if not re.fullmatch(r"attempt\d+", d.name) or not d.is_dir():
        raise GuardError(f"NOT_AN_ATTEMPT_DIRECTORY: {d}")
    if attempt_state(d) != "UNSEALED":
        raise GuardError(f"ALREADY_SEALED: {d}")
    if not (d / "run_meta.json").exists():
        write_once(d / "run_meta.json", {"kind": CONFIRMATORY, "run_name": d.parent.name, "attempt": int(d.name[7:]),
                                         "freeze_commit": None, "n": None, "case_ids": [],
                                         "note": "process was killed before run_meta.json existed; written by seal"})
    elif _alive(read(d / "run_meta.json")):
        raise GuardError(f"ATTEMPT_STILL_RUNNING: {d}")
    if not any((d / f"{s}.json").exists() for s in STATES):
        write_once(d / "INFRA_ABORT.json", {
            "status": "INFRA_ABORT", "reason": redact(f"KILLED_WITHOUT_MARKER: {reason}"), "sealed_at": now(),
            "n_done": len(list((d / "cases").glob("*.json"))), "n_planned": read(d / "run_meta.json").get("n"),
            "finished_at": None, "wall_s": None, "throughput_files_per_min": None, "resources": None, "end_check": None})
    write_once(d / "MANIFEST_SHA256.json", manifest(d))
    return attempt_state(d)


def next_attempt(root: Path, name: str) -> Path:
    """A new directory per attempt. Refused after COMPLETE (every arm runs exactly once), after HARNESS_ABORT (a harness
    bug: stop and report), and while an attempt is UNSEALED."""
    base = root / name
    old = sorted(base.glob("attempt*"), key=lambda p: int(p.name[7:])) if base.is_dir() else []
    states = {p.name: attempt_state(p) for p in old}
    if "COMPLETE" in states.values():
        raise GuardError(f"ARM_ALREADY_COMPLETE: {name}; PROTOCOL section 6 forbids a second run")
    if "HARNESS_ABORT" in states.values():
        raise GuardError(f"HARNESS_ABORT_NEEDS_DECISION: {name} {states}; no automatic rerun, stop and report")
    if "UNSEALED" in states.values():
        raise GuardError(f"ATTEMPT_NOT_SEALED: {name} {states}; use `seal` if its process was killed")
    return base / f"attempt{len(old) + 1}"


# ------------------------------------------------------------------------------------------------ execution
def execute(out: Path, cases: List[Dict[str, Any]], *, arm: str, seed: Optional[int], meta: Dict[str, Any],
            runner: Optional[Callable] = None, infra_check: Optional[Callable[[], None]] = None,
            final_check: Optional[Callable[[], Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Run every case once, write-once. InfraError / input drift / interrupt / trace I/O error -> INFRA_ABORT; any other
    exception outside a case runner -> HARNESS_ABORT (harness bug, no rerun). The directory is kept, never resumed. A
    per-case exception is recorded, counted, and gets the fail-closed MANUAL_REVIEW action."""
    from dacn.config import AppConfig
    import psutil
    runner = runner or A.RUNNERS[arm]
    out.mkdir(parents=True)   # FileExistsError if this attempt exists
    write_once(out / "run_meta.json", dict(meta, harness_version=VERSION, arm=arm, seed=seed, n=len(cases),
                                           process={"pid": os.getpid(), "create_time": psutil.Process().create_time()},
                                           started_at=now(), case_ids=[c["id"] for c in cases]))
    done, status, reason, tb, t_run, sampler = 0, "COMPLETE", None, None, time.monotonic(), Sampler()
    try:
        with sampler:
            for c in cases:
                if shutil.disk_usage(out).free < MIN_FREE_BYTES:
                    raise A.InfraError("DISK_LOW")
                bad = input_problem(c)
                if bad:
                    raise A.InfraError(f"INPUT_DRIFT {c['id']} {bad}")
                started, t0 = now(), time.monotonic()
                try:
                    res = runner(AppConfig.from_home(out / "homes" / c["id"]), c["real"], seed)
                    lost = A.transport_failure(res["raw"])
                except A.InfraError:
                    raise
                except Exception as exc:
                    lost = None
                    res = {"record": A.make_record("HARNESS_EXCEPTION", {}, None, A.FAIL_CLOSED,
                                                   failure=f"{type(exc).__name__}: {exc}",
                                                   valid_final=False if arm in A.SLM_ARMS else None,
                                                   citations_checkable=False if arm == "AGENT" else None),
                           "raw": {"traceback": traceback.format_exc()}}
                rec = {"id": c["id"], "stratum": c["stratum"], "path": c["path"], "sha256": c["sha256"], "arm": arm,
                       "seed": seed, "rep": meta.get("rep", 1), "started_at": started,
                       "latency_s": round(time.monotonic() - t0, 3), **res["record"]}
                rec["raw_sha256"] = write_once(out / "raw" / f"{c['id']}.json", dict(res["raw"], case_meta=dict(rec)))
                write_once(out / "cases" / f"{c['id']}.json", redact(rec))
                done += 1
                print(c["id"], arm, seed, rec["status"], rec["detector_label"], rec["proposed_action"], "->",
                      rec["effective_action"], rec["latency_s"], ascii(redact(str(rec["failure"] or ""))[:120]), flush=True)
                if lost:
                    raise A.InfraError("OLLAMA_TRANSPORT_FAILURE: " + lost[:200])
                if infra_check:
                    infra_check()
    except BaseException as exc:   # every end of a run gets a marker and a manifest
        infra = isinstance(exc, (A.InfraError, KeyboardInterrupt, OSError)) and not isinstance(exc, FileExistsError)
        status, reason, tb = "INFRA_ABORT" if infra else "HARNESS_ABORT", f"{type(exc).__name__}: {exc}", traceback.format_exc()
    wall = time.monotonic() - t_run
    try:
        end = final_check() if final_check else None
    except Exception as exc:
        end = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    res = {"status": status, "reason": redact(reason), "traceback": redact(tb), "end_check": redact(end), "n_done": done,
           "n_planned": len(cases), "finished_at": now(), "wall_s": round(wall, 2),
           "throughput_files_per_min": round(done / wall * 60, 3) if done and wall else None, "resources": sampler.summary()}
    write_once(out / "resources_samples.json", sampler.samples())
    write_once(out / f"{status}.json", res)
    write_once(out / "MANIFEST_SHA256.json", manifest(out))
    return res


def manifest(out: Path) -> Dict[str, str]:
    files = [p for p in out.glob("*.json") if p.name != "MANIFEST_SHA256.json"]
    files += [*(out / "cases").glob("*.json"), *(out / "raw").glob("*.json")]
    return {p.relative_to(out).as_posix(): file_sha(p) for p in sorted(files)}


def verify_manifest(out: Path) -> None:
    if read(out / "MANIFEST_SHA256.json") != manifest(out):
        raise GuardError(f"TRACE_TAMPERED_OR_INCOMPLETE: {out}")


def ollama_infra_check() -> None:
    for i in range(3):
        info = probe()
        if info["status"] == "AVAILABLE":
            try:
                return check_ollama(info)
            except (ValueError, RuntimeError) as exc:
                raise A.InfraError(f"OLLAMA_CHANGED: {exc}") from exc
        time.sleep(5)
    raise A.InfraError("OLLAMA_UNAVAILABLE")


def check_all(a) -> Dict[str, Any]:
    """Every guard of `run`, for all cohorts, without creating a directory or calling the model."""
    confirmatory_guard(a.freeze_commit, False)
    outside_git(a.runs_root)
    n = {}
    for cohort in PLAN:
        cases = load_cohort(cohort, a.lab)
        bad = {c["id"]: p for c in cases if (p := input_problem(c))}
        if bad:
            raise GuardError(f"INPUT_DRIFT_BEFORE_RUN: {cohort} {bad}")
        n[cohort] = len(cases)
    info = probe()
    check_ollama(info)
    environment(info)   # verifies the detector artifact
    runs = {run_name(c, *r): [attempt_state(p) for p in sorted((a.runs_root / run_name(c, *r)).glob("attempt*"))]
            for c, rs in PLAN.items() for r in rs}
    return {"status": "READY", "freeze_commit": a.freeze_commit, "inputs_verified": n, "ollama": info["version"], "attempts": runs}


def run_confirmatory(a) -> Dict[str, Any]:
    confirmatory_guard(a.freeze_commit, a.use_cache)
    if (a.arm, a.seed, a.rep) not in PLAN[a.cohort]:
        raise GuardError(f"NOT_IN_PLAN: {a.cohort} {a.arm} seed={a.seed} rep={a.rep}")
    root, slm = outside_git(a.runs_root), a.arm in A.SLM_ARMS
    cases = load_cohort(a.cohort, a.lab)
    bad = {c["id"]: p for c in cases if (p := input_problem(c))}
    if bad:
        raise GuardError(f"INPUT_DRIFT_BEFORE_RUN: {bad}")
    info = probe() if slm else None
    if slm:
        check_ollama(info)
    name = run_name(a.cohort, a.arm, a.seed, a.rep)
    out = next_attempt(root, name)
    man = "evaluation/task11/cohort/" + ("e2_manifest.json" if a.cohort == "E2" else "e1_manifest.json")
    meta = {"kind": CONFIRMATORY, "track": "RAW_PE_E2E", "cohort": a.cohort, "rep": a.rep, "run_name": name,
            "attempt": int(out.name[7:]),
            "previous_attempts": {p.name: attempt_state(p) for p in sorted(out.parent.glob("attempt*"))},
            "freeze_commit": a.freeze_commit, "protocol_sha256": PROTOCOL_SHA,
            "addendum_sha256": blob_sha("evaluation/task11/ADDENDUM.md"), "cohort_manifest_sha256": blob_sha(man),
            "environment": environment(info)}
    return dict(execute(out, cases, arm=a.arm, seed=a.seed, meta=meta, infra_check=ollama_infra_check if slm else None,
                        final_check=lambda: end_check(a.freeze_commit)), dir=str(out))


def run_smoke(a) -> Dict[str, Any]:
    """DEV: files whose bytes are outside E1 / E2. Never touches confirmatory run directories."""
    if a.use_cache:
        raise GuardError("CACHE_FORBIDDEN")
    root, slm = outside_git(a.runs_root) / "_DEV", a.arm in A.SLM_ARMS
    used = {c["sha256"] for n in ("e1_manifest.json", "e2_manifest.json") for c in read(HERE / "cohort" / n)["cases"]}
    cases = [{"id": f"DEV-{i}", "stratum": None, "path": redact(f), "real": f, "sha256": file_sha(f), "zone": None}
             for i, f in enumerate(a.files, 1)]
    if any(c["sha256"] in used for c in cases):
        raise GuardError("SMOKE_FILE_IN_COHORT")
    info = probe() if slm else None
    if slm:
        check_ollama(info)
    name = run_name("SMOKE", a.arm, a.seed, 1) + "_" + datetime.now().strftime("%Y%m%d-%H%M%S")
    meta = {"kind": DEV, "track": "RAW_PE_E2E", "cohort": "NONE", "rep": 1, "run_name": name,
            "head": git("rev-parse", "HEAD").strip(),
            "tree_problems": tree_problems(git("status", "--porcelain", "--untracked-files=all")),
            "environment": environment(info)}
    return dict(execute(root / name, cases, arm=a.arm, seed=a.seed, meta=meta,
                        infra_check=ollama_infra_check if slm else None), dir=str(root / name))


# ------------------------------------------------------------------------------------------------ export to Git
def export(run_dir: Path, dest_root: Path = HERE / "results") -> Path:
    """Compact records + metadata only (no model text, strings or PE bytes). Aborted attempts are exported too."""
    if attempt_state(run_dir) == "UNSEALED":
        raise GuardError(f"ATTEMPT_NOT_SEALED: {run_dir}; use `seal` if its process was killed")
    verify_manifest(run_dir)
    meta = read(run_dir / "run_meta.json")
    end = read(run_dir / f"{attempt_state(run_dir)}.json")
    payload = redact({"meta": meta, "end": end, "raw_trace_manifest_sha256": file_sha(run_dir / "MANIFEST_SHA256.json"),
                      "raw_trace_manifest": read(run_dir / "MANIFEST_SHA256.json"),
                      "per_file": [read(p) for p in sorted((run_dir / "cases").glob("*.json"))]})
    if has_user_path(json.dumps(payload, ensure_ascii=False).replace("\\\\", "\\")):
        raise GuardError("USER_PATH_LEFT_AFTER_REDACTION")
    dest = dest_root / (f"{meta['run_name']}_{run_dir.name}.json" if meta["kind"] == CONFIRMATORY
                        else f"DEV_{meta['run_name']}.json")
    write_once(dest, payload)
    return dest


def export_all(root: Path, dest_root: Path = HERE / "results") -> List[Path]:
    """Every attempt of every confirmatory run, aborted ones included. Nothing is written if one attempt is unsealed."""
    dirs = [d for d in sorted(Path(root).glob("*/attempt*")) if d.parent.name != "_DEV"]
    bad = [str(d) for d in dirs if attempt_state(d) == "UNSEALED"]
    if bad:
        raise GuardError(f"ATTEMPT_NOT_SEALED: {bad}")
    return [export(d, dest_root) for d in dirs]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for n in ("run", "smoke"):
        p = sub.add_parser(n)
        p.add_argument("--arm", choices=A.ARMS, required=True)
        p.add_argument("--seed", type=int, choices=A.SEEDS)
        p.add_argument("--runs-root", type=Path, default=DEFAULT_RUNS)
        p.add_argument("--use-cache", action="store_true", help="always refused (PROTOCOL section 0)")
        if n == "run":
            p.add_argument("--cohort", choices=list(PLAN), required=True)
            p.add_argument("--rep", type=int, default=1)
            p.add_argument("--freeze-commit", required=True)
            p.add_argument("--lab", type=Path, default=DEFAULT_LAB)
        else:
            p.add_argument("--files", nargs="+", required=True)
    e = sub.add_parser("export")
    g = e.add_mutually_exclusive_group(required=True)
    g.add_argument("--run-dir", type=Path)
    g.add_argument("--all", action="store_true")
    e.add_argument("--runs-root", type=Path, default=DEFAULT_RUNS)
    s = sub.add_parser("seal")
    s.add_argument("--run-dir", type=Path, required=True)
    s.add_argument("--reason", required=True)
    k = sub.add_parser("check")
    k.add_argument("--freeze-commit", required=True)
    k.add_argument("--runs-root", type=Path, default=DEFAULT_RUNS)
    k.add_argument("--lab", type=Path, default=DEFAULT_LAB)
    a = ap.parse_args(argv)
    if a.cmd in ("export", "seal", "check"):
        try:
            if a.cmd == "check":
                print(json.dumps(check_all(a), indent=1))
            elif a.cmd == "seal":
                print(seal(a.run_dir, a.reason))
            else:
                for p in export_all(a.runs_root) if a.all else [export(a.run_dir)]:
                    print(ascii(str(p)))
            return 0
        except (GuardError, ValueError, RuntimeError) as exc:
            print("REFUSED", ascii(str(exc)), file=sys.stderr)
            return 2
    if (a.seed is None) == (a.arm in A.SLM_ARMS):
        ap.error("--seed is required for SLM arms and forbidden for DET / RULES")
    try:
        res = run_confirmatory(a) if a.cmd == "run" else run_smoke(a)
    except GuardError as exc:
        print("REFUSED", ascii(str(exc)), file=sys.stderr)
        return 2
    print(json.dumps({k: v for k, v in res.items() if k not in ("resources", "traceback")}))
    return 0 if res["status"] == "COMPLETE" else 3


if __name__ == "__main__":
    raise SystemExit(main())
