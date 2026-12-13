"""TASK 15C: live QUARANTINE_FILE engine (`prevention-live-v1`).

Moves one scanned file into the DACN quarantine folder, after stopping the processes started from it, and
denies Execute on the quarantined copy. Every check fails closed (default-deny). The engine never decides
on its own: callers (D8 approval in dacn/mvp.py, wired later) pass an already approved request whose target
path comes from Node B's `target_ref`, never from the model. Nothing here executes the target.

Not a real-time blocker, not a driver: a file already copied elsewhere, or a process started from another path,
is out of scope. Process matching needs the process image path; processes whose path cannot be read
(other users / protected) cannot be matched and are only counted (`unreadable_count`) - a known limitation.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

VERSION = "prevention-live-v1"
ACTION = "QUARANTINE_FILE"
ACTION_ID = re.compile(r"QACT-[0-9a-f]{32}\Z")
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
MAX_BYTES = 512 * 1024 * 1024
PROTECTED_NAMES = frozenset({"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
                             "services.exe", "lsass.exe", "lsaiso.exe"})
PROTECTED_PIDS = frozenset({0, 4})
EVERYONE_SID = "*S-1-1-0"   # icacls well-known SID form; fixed argument, never user supplied
DRIVE_FIXED = 3


class LiveError(Exception):
    def __init__(self, code: str, **detail):
        super().__init__(code)
        self.code, self.detail = code, detail


@dataclass(frozen=True)
class QuarantineRequest:
    action_id: str
    case_id: str
    target_path: str          # Node B target_ref path of the scanned case
    verified_digest: str      # Node B SHA-256 of that case
    approver: str             # authenticated local account (D8); recorded only


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _norm(p) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


def _write_json(path: Path, obj: Dict[str, Any]) -> None:
    tmp = path.with_name(path.name + f".{os.getpid()}.{time.monotonic_ns()}.tmp")
    try:
        with tmp.open("w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)
            f.flush()
            os.fsync(f.fileno())
        deadline = time.monotonic() + 1.0
        while True:   # a reader may briefly hold the target without delete sharing (same rule as cm.write_atomic)
            try:
                os.replace(tmp, path)
                return
            except PermissionError:
                if os.name != "nt" or time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)
    finally:
        if tmp.exists():
            tmp.unlink()


def _read_json(path: Path) -> Dict[str, Any]:
    if path.stat().st_size > 1024 * 1024:
        raise LiveError("STATE_UNREADABLE")
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LiveError("STATE_UNREADABLE") from exc
    if not isinstance(obj, dict) or obj.get("version") != VERSION:
        raise LiveError("STATE_UNREADABLE")
    return obj


def _drive_type(path: Path) -> int:
    if os.name != "nt":
        return DRIVE_FIXED
    return ctypes.windll.kernel32.GetDriveTypeW(path.anchor)


def _no_links(path: Path) -> None:
    """Same rule as response/prevention/prototype.Prevention._no_links: no symlink/reparse point in the chain."""
    for part in [path, *path.parents]:
        s = part.lstat()
        if stat.S_ISLNK(s.st_mode) or getattr(s, "st_file_attributes", 0) & 0x400:
            raise LiveError("REPARSE_POINT_REJECTED")


class LiveQuarantine:
    def __init__(self, home, *, quarantine_dir=None, system_root=None, extra_forbidden=(),
                 icacls: Optional[str] = None, process_lib=None, runner: Callable = subprocess.run,
                 terminate_wait_s: float = 5.0):
        self.home = Path(home).resolve()
        self.qdir = Path(quarantine_dir or self.home / "quarantine")
        self.qdir.mkdir(parents=True, exist_ok=True)
        self.qdir = self.qdir.resolve()
        sysroot = system_root or os.environ.get("SystemRoot") or r"C:\Windows"
        self.forbidden = [Path(sysroot).resolve(), self.home, self.qdir, *[Path(p).resolve() for p in extra_forbidden]]
        real_root = os.environ.get("SystemRoot") or r"C:\Windows"
        self.icacls = icacls or str(Path(real_root) / "System32" / "icacls.exe")   # fixed system tool
        if process_lib is None:
            import psutil as process_lib
        self.ps = process_lib
        self.run = runner
        self.wait_s = terminate_wait_s

    # ------------------------------------------------------------------ checks
    def check_target(self, target_path: str) -> Path:
        if not isinstance(target_path, str) or not target_path or "\0" in target_path:
            raise LiveError("INVALID_TARGET")
        raw = Path(target_path)
        if target_path.startswith(("\\\\", "//")) or not raw.is_absolute() or not raw.drive:
            raise LiveError("TARGET_NOT_LOCAL_ABSOLUTE")
        if ":" in target_path[len(raw.drive):]:   # NTFS alternate data stream (file.exe:stream)
            raise LiveError("INVALID_TARGET")
        if _drive_type(raw) != DRIVE_FIXED:
            raise LiveError("TARGET_NOT_LOCAL_ABSOLUTE")
        try:
            _no_links(raw)
            resolved = raw.resolve(strict=True)
        except FileNotFoundError as exc:
            raise LiveError("TARGET_MISSING") from exc
        except OSError as exc:
            raise LiveError("TARGET_UNREADABLE") from exc
        for root in self.forbidden:
            if resolved == root or resolved.is_relative_to(root):
                raise LiveError("TARGET_FORBIDDEN_LOCATION")
        if _norm(resolved) == _norm(sys.executable):
            raise LiveError("TARGET_FORBIDDEN_LOCATION")
        st = resolved.stat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            raise LiveError("TARGET_NOT_REGULAR_FILE")
        if st.st_nlink > 1:   # the deny ACE lives on the file object, so it would also hit every other hard link
            raise LiveError("HARDLINKED_TARGET")
        return resolved

    def _check_request(self, req: QuarantineRequest) -> None:
        if (not isinstance(req, QuarantineRequest) or not ACTION_ID.fullmatch(str(req.action_id))
                or not SHA256.fullmatch(str(req.verified_digest)) or not isinstance(req.approver, str)
                or not req.approver.strip() or not re.fullmatch(r"CASE-[0-9a-f]{32}", str(req.case_id))):
            raise LiveError("INVALID_REQUEST")

    # --------------------------------------------------------------- processes
    def processes_for(self, target: Path) -> Dict[str, List[Dict[str, Any]]]:
        """Processes whose image is exactly `target`. Unreadable images are reported, never guessed."""
        want, hits, unreadable = _norm(target), [], 0
        for p in self.ps.process_iter(["pid", "name", "exe", "create_time"]):
            info = p.info
            exe = info.get("exe")
            if not exe:
                if info.get("pid") not in PROTECTED_PIDS:
                    unreadable += 1
                continue
            if _norm(exe) == want:
                hits.append({"pid": info["pid"], "name": info.get("name"), "create_time": info.get("create_time")})
        return {"matched": hits, "unreadable_count": unreadable}

    @staticmethod
    def _protected(proc: Dict[str, Any]) -> bool:
        return proc["pid"] in PROTECTED_PIDS or str(proc.get("name") or "").lower() in PROTECTED_NAMES

    def plan(self, req: QuarantineRequest) -> Dict[str, Any]:
        """Effect summary for the approval dialog (file + processes that would be stopped). No effect."""
        self._check_request(req)
        target = self.check_target(req.target_path)
        procs = self.processes_for(target)["matched"]
        if any(self._protected(p) for p in procs):
            raise LiveError("PROTECTED_PROCESS", processes=procs)
        return {"version": VERSION, "action": ACTION, "target_path": str(target), "processes": procs}

    def _terminate(self, procs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        done = []
        for info in procs:
            try:
                p = self.ps.Process(info["pid"])
                if p.create_time() != info["create_time"]:
                    done.append(dict(info, result="ALREADY_EXITED"))   # pid reused: never touch the new process
                    continue
                p.terminate()
                try:
                    p.wait(self.wait_s)
                    how = "TERMINATED"
                except self.ps.TimeoutExpired:
                    p.kill()
                    p.wait(self.wait_s)
                    how = "KILLED"
            except self.ps.NoSuchProcess:
                how = "ALREADY_EXITED"
            except (self.ps.AccessDenied, self.ps.TimeoutExpired, OSError) as exc:
                raise LiveError("TERMINATE_FAILED", process=info, error=type(exc).__name__,
                                stopped=done) from exc
            done.append(dict(info, result=how))
        return done

    # -------------------------------------------------------------------- acl
    def _icacls(self, path: Path, *args: str) -> None:
        r = self.run([self.icacls, str(path), *args], capture_output=True, timeout=30,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode != 0:
            raise LiveError("ACL_FAILED", returncode=r.returncode)

    # ------------------------------------------------------------------ apply
    def _paths(self, action_id: str):
        return (self.qdir / f"{action_id}.intent.json", self.qdir / f"{action_id}.quarantined",
                self.qdir / f"{action_id}.json")

    def apply(self, req: QuarantineRequest, expected_processes: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
        """expected_processes: the list shown in the approval dialog. A process that was not approved (new pid or
        create_time) makes the action refuse with PROCESSES_CHANGED; ask again with the new list."""
        self._check_request(req)
        intent_p, dest, meta_p = self._paths(req.action_id)
        target = self.check_target(req.target_path)
        if sha256_file(target) != req.verified_digest:
            raise LiveError("TARGET_CHANGED")
        scan = self.processes_for(target)
        if any(self._protected(p) for p in scan["matched"]):
            raise LiveError("PROTECTED_PROCESS", processes=scan["matched"])
        if expected_processes is not None:
            approved = {(p["pid"], p["create_time"]) for p in expected_processes}
            if any((p["pid"], p["create_time"]) not in approved for p in scan["matched"]):
                raise LiveError("PROCESSES_CHANGED", processes=scan["matched"])
        intent = {"version": VERSION, "action": ACTION, "action_id": req.action_id, "case_id": req.case_id,
                  "original_path": str(target), "sha256": req.verified_digest, "approver": req.approver,
                  "phase": "INTENT", "created_at": _now(), "planned_processes": scan["matched"]}
        try:   # one-time: exclusive creation; a second apply of the same action fails here
            with intent_p.open("x", encoding="utf-8") as f:
                json.dump(intent, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
        except FileExistsError as exc:
            raise LiveError("ALREADY_USED") from exc
        try:
            stopped = self._terminate(scan["matched"])
        except LiveError as exc:   # keep the processes already stopped: the receipt must list them
            _write_json(intent_p, dict(intent, phase="FAILED_TERMINATE", error=exc.code,
                                       stopped=exc.detail.get("stopped", []), at=_now()))
            raise                                   # no half quarantine: the file is not moved
        _write_json(intent_p, dict(intent, phase="PROCESSES_STOPPED", stopped=stopped, at=_now()))
        if self.processes_for(target)["matched"]:   # restarted meanwhile
            _write_json(intent_p, dict(intent, phase="FAILED_TERMINATE", error="PROCESS_RESTARTED", at=_now()))
            raise LiveError("TERMINATE_FAILED", reason="PROCESS_RESTARTED")
        try:
            deadline = time.monotonic() + 3.0
            while True:   # the image can stay locked for a moment after its process exited
                try:
                    os.replace(target, dest)
                    break
                except PermissionError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            moved = "RENAME"
        except OSError as exc:
            if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:   # ERROR_NOT_SAME_DEVICE
                _write_json(intent_p, dict(intent, phase="FAILED_MOVE", error=type(exc).__name__, at=_now()))
                raise LiveError("MOVE_FAILED", error=type(exc).__name__) from exc
            try:
                shutil.copyfile(target, dest)
                if sha256_file(dest) != req.verified_digest:
                    dest.unlink()
                    raise OSError("COPY_MISMATCH")
                target.unlink()
            except OSError as cexc:   # report where the bytes really are; never lose the audit
                _write_json(intent_p, dict(intent, phase="FAILED_MOVE", stopped=stopped, error=str(cexc)[:200],
                                           original_present=target.exists(), quarantine_present=dest.exists(),
                                           at=_now()))
                raise LiveError("MOVE_FAILED", error=str(cexc)[:200], original_present=target.exists(),
                                quarantine_present=dest.exists()) from cexc
            moved = "COPY_VERIFY_DELETE"
        _write_json(intent_p, dict(intent, phase="MOVED", stopped=stopped, moved=moved, at=_now()))
        self._icacls(dest, "/deny", f"{EVERYONE_SID}:(X)")
        meta = {"version": VERSION, "action": ACTION, "action_id": req.action_id, "case_id": req.case_id,
                "state": "QUARANTINED", "original_path": str(target), "quarantine_path": str(dest),
                "sha256": req.verified_digest, "quarantined_at": _now(), "approver": req.approver,
                "processes_stopped": stopped, "move": moved, "acl": f"deny {EVERYONE_SID}:(X)"}
        _write_json(meta_p, meta)
        _write_json(intent_p, dict(intent, phase="DONE", at=_now()))
        return dict(meta, verification=self.verify(req.action_id))

    # ----------------------------------------------------------------- verify
    def verify(self, action_id: str) -> Dict[str, Any]:
        if not ACTION_ID.fullmatch(str(action_id)):
            raise LiveError("INVALID_REQUEST")
        intent_p, dest, meta_p = self._paths(action_id)
        if not intent_p.exists():
            raise LiveError("UNKNOWN_ACTION")
        if not meta_p.exists():   # crashed or failed between intent and effect: never guess
            phase = _read_json(intent_p).get("phase")
            return {"status": "MANUAL_CHECK_REQUIRED", "phase": phase,
                    "original_present": Path(_read_json(intent_p)["original_path"]).exists(),
                    "quarantine_present": dest.exists()}
        meta = _read_json(meta_p)
        original = Path(meta["original_path"])
        checks = {"original_absent": not original.exists() if meta["state"] == "QUARANTINED" else None,
                  "quarantine_present": dest.exists()}
        if meta["state"] == "QUARANTINED":
            checks["quarantine_sha256_ok"] = dest.exists() and sha256_file(dest) == meta["sha256"]
            checks["no_process_from_original"] = not self.processes_for(original)["matched"] if not original.exists() \
                else False
            ok = all(checks.values())
            return {"status": "QUARANTINED_VERIFIED" if ok else "MANUAL_CHECK_REQUIRED", "checks": checks}
        if meta["state"] == "RESTORED":
            ok = original.exists() and not dest.exists() and sha256_file(original) == meta["sha256"]
            return {"status": "RESTORED_VERIFIED" if ok else "MANUAL_CHECK_REQUIRED"}
        return {"status": "MANUAL_CHECK_REQUIRED"}

    # ---------------------------------------------------------------- restore
    def restore(self, action_id: str, approver: str) -> Dict[str, Any]:
        """Needs its own approval (confirm code + authentication) in the caller, like rollback()."""
        if not ACTION_ID.fullmatch(str(action_id)) or not isinstance(approver, str) or not approver.strip():
            raise LiveError("INVALID_REQUEST")
        _, dest, meta_p = self._paths(action_id)
        if not meta_p.exists():
            raise LiveError("NOT_QUARANTINED")
        meta = _read_json(meta_p)
        if meta["state"] != "QUARANTINED" or not dest.exists() or sha256_file(dest) != meta["sha256"]:
            raise LiveError("NOT_QUARANTINED")
        original = Path(meta["original_path"])
        try:
            _no_links(original.parent)
        except FileNotFoundError as exc:
            raise LiveError("ORIGINAL_FOLDER_MISSING") from exc
        try:   # os.rename never overwrites on Windows: an occupied path fails here, before any ACL change
            os.rename(dest, original)
        except FileExistsError as exc:
            raise LiveError("ORIGINAL_PATH_OCCUPIED") from exc
        except OSError as exc:
            if exc.errno != errno.EXDEV and getattr(exc, "winerror", None) != 17:
                raise LiveError("RESTORE_FAILED", error=type(exc).__name__) from exc
            try:
                with dest.open("rb") as src, original.open("xb") as out:   # never overwrite a new file
                    shutil.copyfileobj(src, out)
            except FileExistsError as exc2:
                raise LiveError("ORIGINAL_PATH_OCCUPIED") from exc2
            dest.unlink()
        # NOTE: /remove:d removes every Everyone deny ACE on the file, including one that existed before quarantine
        try:
            self._icacls(original, "/remove:d", EVERYONE_SID)
        except LiveError:
            _write_json(meta_p, dict(meta, state="RESTORE_ACL_FAILED", at=_now()))   # back in place, still deny X
            raise
        if sha256_file(original) != meta["sha256"]:
            _write_json(meta_p, dict(meta, state="RESTORE_MISMATCH", at=_now()))
            raise LiveError("RESTORE_FAILED", error="SHA_MISMATCH")
        _write_json(meta_p, dict(meta, state="RESTORED", restored_at=_now(), restored_by=approver))
        return {"action_id": action_id, "state": "RESTORED", "verification": self.verify(action_id)}
