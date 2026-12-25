"""D6: bounded trusted-adapter execution on Windows, with Job Object ownership.

This is NOT a malware sandbox. The gated worker runs only trusted adapter argv.
It waits for admission into the job before creating any adapter descendants.
All provider output remains untrusted bytes for D7; no parsing into observations.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
from dataclasses import dataclass
import json
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

# execution-control-v1.1 (TASK 13A-1 Bậc 1a): one memory limit for the whole process group of a run (worker, adapter
# and every descendant), and native thread pools pinned to 1 in the analyzer environment. TEMPORARY value: measured on
# one DEV machine only (evaluation/task13/RAM_PROPOSAL.md); re-measure on a clean machine and in a real venv (13B).
EXECUTION_CONTROL_VERSION = 'execution-control-v1.1'
JOB_MEMORY_LIMIT_BYTES = 640 * 1024 * 1024   # 2 x 303 MiB worst-case peak (review M1), rounded up to 128 MiB
PEAK_MARGIN_BYTES = 8 * 1024 * 1024   # review L1: peak this close to the limit counts as a hit
NATIVE_THREAD_VARS = {'OPENBLAS_NUM_THREADS': '1', 'OMP_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1'}
_JOB_OBJECT_MSG_JOB_MEMORY_LIMIT = 10
# TASK 22 (isolated-scratch-v1): rea + Ghidra (JVM) tree of `static.code_view_rea`. Measured peak 2.6 GiB on notepad
# (360 KB) with the JVM default heap; the adapter pins the heap to 4 GiB (a 2.5 GiB heap made Ghidra GC-bound and too
# slow for the 240 s budget). Applied only to tools declaring writes_isolated_scratch. DEV machine (32 GB RAM) value.
SCRATCH_JOB_MEMORY_LIMIT_BYTES = 6 * 1024 * 1024 * 1024
SCRATCH_DIR_NAME = 'scratch'


def remove_generated_tree(root: Path) -> bool:
    """Delete one folder this process generated. Links and junctions inside are removed as links, never followed.
    Returns True when the folder no longer exists. Windows: extended-length paths, because Ghidra creates
    paths longer than MAX_PATH inside the scratch folder."""
    root = os.path.abspath(str(root))
    if os.name == 'nt' and not root.startswith('\\\\?\\'):
        root = '\\\\?\\' + root

    def gone(p):
        st = os.lstat(p)
        if (getattr(st, 'st_file_attributes', 0) & 0x400) or not os.path.isdir(p) or os.path.islink(p):
            if os.path.isdir(p):      # junction or directory symlink: remove the link itself
                os.rmdir(p)
            else:
                try:
                    os.chmod(p, 0o666)
                except OSError:
                    pass
                os.unlink(p)
            return
        with os.scandir(p) as entries:
            for entry in entries:
                gone(entry.path)
        os.rmdir(p)
    try:
        if os.path.lexists(root):
            gone(root)
    except OSError:
        pass
    return not os.path.lexists(root)


def adapter_interpreter() -> Path:
    """execution-control-v1.1 (TASK 13B, Owner 2026-12-05): adapters run under the interpreter running `dacn`, i.e. the
    venv's python.exe inside a venv, always with -I. The venv is found through pyvenv.cfg next to that executable, not
    through environment variables, so -I keeps adapters isolated from PYTHON* variables. Adapters are started by the
    gated worker, which is already in the Job, so a venv launcher and its child are both Job members (no breakaway).
    Not resolved: on POSIX a venv python is a symlink to the base interpreter, and resolving it would leave the venv."""
    return Path(sys.executable).absolute()


def interpreter_pins() -> list[Path]:
    """Files that decide which Python runs an adapter; D5 pins their SHA-256 (review 13B(c) M1).
    Outside a venv: the interpreter itself. Inside a venv: the venv launcher, the base interpreter it starts, and
    pyvenv.cfg (which tells the launcher which interpreter to start). python3xx.dll, the stdlib and site-packages
    (.pth files still run under -I) are NOT pinned: a known limit, as before execution-control-v1.1."""
    pins = [adapter_interpreter()]
    if sys.prefix != sys.base_prefix:
        pins += [Path(getattr(sys, '_base_executable', sys.executable)).resolve(), Path(sys.prefix) / 'pyvenv.cfg']
    return pins


@dataclass(frozen=True)
class ControlResult:
    outcome: str
    error_code: str | None
    exit_code: int | None
    output_bytes: int
    duration_ms: int
    cleanup_status: str
    remaining_owned_resources: tuple[str, ...]
    stream_sha256: tuple[tuple[str, str], ...] = ()


class WindowsJob:
    """Unnamed, non-inheritable job; no breakaway permission is granted.

    With memory_limit_bytes, JOB_OBJECT_LIMIT_JOB_MEMORY caps the committed memory of all processes in the job
    together; Windows then fails the allocation (it does not kill) and posts JOB_OBJECT_MSG_JOB_MEMORY_LIMIT on the
    job's completion port, which memory_limit_hit() reads so the caller can stop the whole tree.
    """

    def __init__(self, memory_limit_bytes: int | None = None):
        if os.name != 'nt':
            raise OSError('Windows Job Objects required; no weaker fallback')
        self.api = ctypes.WinDLL('kernel32', use_last_error=True)
        signatures = {
            'CreateJobObjectW': ([ctypes.c_void_p, w.LPCWSTR], w.HANDLE),
            'SetInformationJobObject': ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD], w.BOOL),
            'AssignProcessToJobObject': ([w.HANDLE, w.HANDLE], w.BOOL),
            'TerminateJobObject': ([w.HANDLE, w.UINT], w.BOOL),
            'QueryInformationJobObject': ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.c_void_p], w.BOOL),
            'CloseHandle': ([w.HANDLE], w.BOOL),
            'CreateIoCompletionPort': ([w.HANDLE, w.HANDLE, ctypes.c_size_t, w.DWORD], w.HANDLE),
            'GetQueuedCompletionStatus': ([w.HANDLE, ctypes.POINTER(w.DWORD), ctypes.POINTER(ctypes.c_size_t),
                                           ctypes.POINTER(ctypes.c_void_p), w.DWORD], w.BOOL),
        }
        for name, (args, result) in signatures.items():
            function = getattr(self.api, name)
            function.argtypes, function.restype = args, result

        class BasicLimits(ctypes.Structure):
            _fields_ = [('process_time', ctypes.c_longlong), ('job_time', ctypes.c_longlong),
                        ('flags', w.DWORD), ('min_ws', ctypes.c_size_t),
                        ('max_ws', ctypes.c_size_t), ('active_limit', w.DWORD),
                        ('affinity', ctypes.c_size_t), ('priority', w.DWORD), ('scheduling', w.DWORD)]

        class IO(ctypes.Structure):
            _fields_ = [(name, ctypes.c_ulonglong) for name in
                        ('read_ops', 'write_ops', 'other_ops', 'read_bytes', 'write_bytes', 'other_bytes')]

        class ExtendedLimits(ctypes.Structure):
            _fields_ = [('basic', BasicLimits), ('io', IO), ('process_memory', ctypes.c_size_t),
                        ('job_memory', ctypes.c_size_t), ('peak_process', ctypes.c_size_t),
                        ('peak_job', ctypes.c_size_t)]

        class AssociatePort(ctypes.Structure):
            _fields_ = [('key', ctypes.c_void_p), ('port', w.HANDLE)]

        self.port = None
        self.memory_limit_seen = False
        self.memory_limit_bytes = memory_limit_bytes
        self._extended = ExtendedLimits
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = ExtendedLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if memory_limit_bytes is not None:
            if type(memory_limit_bytes) is not int or memory_limit_bytes <= 0:
                self.close()
                raise ValueError('Positive integer memory limit required')
            limits.basic.flags |= 0x200  # JOB_OBJECT_LIMIT_JOB_MEMORY
            limits.job_memory = memory_limit_bytes
            # The port must exist before any process joins, so no limit message can be missed.
            self.port = self.api.CreateIoCompletionPort(w.HANDLE(-1), None, 0, 1)
            assoc = AssociatePort(None, self.port)
            if not self.port or not self.api.SetInformationJobObject(self.handle, 7, ctypes.byref(assoc),
                                                                      ctypes.sizeof(assoc)):
                error = ctypes.WinError(ctypes.get_last_error())
                self.close()
                raise error
        if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def peak_job_memory(self):
        """PeakJobMemoryUsed from JOBOBJECT_EXTENDED_LIMIT_INFORMATION (does not depend on port delivery)."""
        info = self._extended()
        if not self.api.QueryInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return info.peak_job

    def peak_near_limit(self):
        return bool(self.memory_limit_bytes) and             self.peak_job_memory() >= self.memory_limit_bytes - PEAK_MARGIN_BYTES

    def memory_limit_hit(self):
        """Drain the completion port without waiting; True once the job-wide memory limit was reached."""
        if self.port and not self.memory_limit_seen:
            msg, key, overlapped = w.DWORD(), ctypes.c_size_t(), ctypes.c_void_p()
            while self.api.GetQueuedCompletionStatus(self.port, ctypes.byref(msg), ctypes.byref(key),
                                                     ctypes.byref(overlapped), 0):
                if msg.value == _JOB_OBJECT_MSG_JOB_MEMORY_LIMIT:
                    self.memory_limit_seen = True
        return self.memory_limit_seen

    def assign(self, process):
        if not self.api.AssignProcessToJobObject(self.handle, int(process._handle)):
            raise ctypes.WinError(ctypes.get_last_error())

    def active_count(self):
        class Accounting(ctypes.Structure):
            _fields_ = [('user', ctypes.c_longlong), ('kernel', ctypes.c_longlong),
                        ('period_user', ctypes.c_longlong), ('period_kernel', ctypes.c_longlong),
                        ('faults', w.DWORD), ('total', w.DWORD), ('active', w.DWORD), ('terminated', w.DWORD)]
        info = Accounting()
        if not self.api.QueryInformationJobObject(self.handle, 1, ctypes.byref(info), ctypes.sizeof(info), None):
            raise ctypes.WinError(ctypes.get_last_error())
        return info.active

    def cleanup(self, grace_seconds=3.0):
        # Terminate even on normal parent exit: descendants may still be running.
        if self.active_count() and not self.api.TerminateJobObject(self.handle, 1):
            raise ctypes.WinError(ctypes.get_last_error())
        end = time.monotonic() + grace_seconds
        while self.active_count():
            if time.monotonic() >= end:
                return False
            time.sleep(0.01)
        return True

    def close(self):
        if self.handle:
            self.api.CloseHandle(self.handle)
            self.handle = None
        if self.port:
            self.api.CloseHandle(self.port)
            self.port = None


def clean_environment(workdir: Path):
    """Do not pass parent tokens, PYTHONPATH, PATH or signing secrets to adapters.

    v1.1: native thread pools (OpenBLAS/OpenMP/MKL) pinned to 1. Set here, the one place every adapter's environment
    is built, so it reaches the adapter before any native library loads and never changes the parent process.
    Measured: peak job memory of the detector 1147 -> 182 MiB on ordinary files (303 MiB worst case <= 8 MiB), raw score bit-identical (threads_equivalence.json).
    """
    env = {k: os.environ[k] for k in ('SystemRoot', 'WINDIR') if k in os.environ}
    env.update(TEMP=str(workdir), TMP=str(workdir), PYTHONIOENCODING='utf-8', **NATIVE_THREAD_VARS)
    return env


class ExecutionControl:
    """One controlled run. Caller supplies absolute trusted argv and private cwd.

    Captured stdout+stderr share one cap (also limited by artifact budget).
    Direct adapter filesystem writes are not sandboxed; only trusted read-only
    adapters belong here. A VM backend must implement its own isolation gate.
    """

    def run(self, argv: list[str], workdir: Path, *, timeout_ms: int,
            max_output_bytes: int, max_artifact_bytes: int,
            cancel: threading.Event | None = None, memory_limit_bytes: int | None = None) -> ControlResult:
        if any(type(n) is not int or n <= 0 for n in (timeout_ms, max_output_bytes, max_artifact_bytes)):
            raise ValueError('Positive integer limits required')
        if not argv or not Path(argv[0]).is_absolute():
            raise ValueError('Absolute trusted executable required')
        if os.name != 'nt':
            raise OSError('Windows-only execution backend')
        workdir = Path(workdir)
        cap = min(max_output_bytes, max_artifact_bytes)
        started = time.monotonic()
        cancel = cancel if cancel is not None else threading.Event()
        outcome, error, exit_code = 'FAILED', None, None
        count = 0
        lock = threading.Lock()
        overflow, reader_error = threading.Event(), threading.Event()
        process, job = None, None
        readers = []
        remaining = []
        stream_hashes = {}
        cleanup = 'NOT_REQUIRED'

        def drain(pipe, path):
            nonlocal count
            checksum = hashlib.sha256()
            try:
                with path.open('xb', buffering=0) as output:
                    while block := pipe.read(4096):
                        with lock:
                            keep = block[:max(0, cap - count)]
                            output.write(keep)
                            checksum.update(keep)
                            count += len(keep)
                            if len(keep) != len(block):
                                overflow.set()
            except OSError:
                reader_error.set()
            finally:
                with lock:
                    stream_hashes[path.name] = checksum.hexdigest()
                pipe.close()

        try:
            if cancel.is_set():
                return ControlResult('CANCELLED', 'CANCELLED', None, 0, 0, 'NOT_REQUIRED', ())
            job = WindowsJob(memory_limit_bytes or JOB_MEMORY_LIMIT_BYTES)
            # The WORKER stays the base interpreter (stdlib only): a venv launcher would start its child before the
            # worker is assigned to the Job. Adapters (adapter_interpreter) are started later, from inside the Job.
            worker_python = getattr(sys, '_base_executable', sys.executable)
            process = subprocess.Popen(
                [worker_python, '-I', str(Path(__file__).resolve()), '--gated-worker'],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=workdir, env=clean_environment(workdir), shell=False, close_fds=True,
                creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0)
            job.assign(process)
            for name, pipe in [('stdout.bin', process.stdout), ('stderr.bin', process.stderr)]:
                thread = threading.Thread(target=drain, args=(pipe, workdir / name), daemon=True)
                thread.start()
                readers.append(thread)
            payload = json.dumps(argv, ensure_ascii=True).encode('ascii')
            if len(payload) > 24000:
                raise ValueError('Adapter argv exceeds control-message limit')
            process.stdin.write(payload)
            process.stdin.close()  # Release the worker ONLY after successful job assignment.
            while True:
                if job.memory_limit_hit():
                    outcome, error = 'FAILED', 'MEMORY_LIMIT'   # cleanup below stops the whole tree
                    break
                if cancel.is_set():
                    outcome, error = 'CANCELLED', 'CANCELLED'
                    break
                if overflow.is_set():
                    outcome, error = 'FAILED', 'BUDGET_EXCEEDED'
                    break
                if reader_error.is_set():
                    outcome, error = 'FAILED', 'INTERNAL_ERROR'
                    break
                exit_code = process.poll()
                if exit_code is not None:
                    outcome = 'SUCCESS' if exit_code == 0 else 'FAILED'
                    error = None if exit_code == 0 else 'PROVIDER_FAILED'
                    break
                if (time.monotonic() - started) * 1000 >= timeout_ms:
                    outcome, error = 'TIMEOUT', 'TIMEOUT'
                    break
                time.sleep(0.01)
        except (OSError, ValueError):
            outcome, error = 'FAILED', 'PROVIDER_UNAVAILABLE'
        except BaseException:
            # Cleanup must happen for KeyboardInterrupt and other caller interruptions too.
            outcome, error = 'CANCELLED', 'CANCELLED'
            raise
        finally:
            if process is not None:
                cleanup = 'COMPLETE'
                try:   # a limit hit just before exit still counts: the output may be incomplete
                    if job is not None and job.memory_limit_hit() and outcome not in ('CANCELLED',):
                        outcome, error = 'FAILED', 'MEMORY_LIMIT'
                    # The port message is not guaranteed: an abnormal end with the peak at the limit is a hit too.
                    elif job is not None and error == 'PROVIDER_FAILED' and job.peak_near_limit():
                        outcome, error = 'FAILED', 'MEMORY_LIMIT'
                except OSError:
                    pass
                try:
                    if job is not None and not job.cleanup():
                        remaining.append('job_processes')
                except OSError:
                    remaining.append('job_cleanup_unverified')
                if job is not None:
                    job.close()
                    job = None
                try:
                    if process.poll() is None:
                        process.kill()  # Also handles assignment failure; gate was never released.
                    process.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    remaining.append('worker_process')
                for thread in readers:
                    thread.join(timeout=3)
                    if thread.is_alive():
                        remaining.append('output_reader')
                for pipe in (process.stdin, process.stdout, process.stderr):
                    if pipe and not pipe.closed and 'output_reader' not in remaining:
                        pipe.close()
                if remaining:
                    cleanup = 'INCOMPLETE'
            if job is not None:
                job.close()
        if overflow.is_set() and outcome not in ('CANCELLED', 'TIMEOUT') and error != 'MEMORY_LIMIT':
            outcome, error = 'FAILED', 'BUDGET_EXCEEDED'
        if reader_error.is_set():
            outcome, error = 'FAILED', 'INTERNAL_ERROR'
        if cleanup == 'INCOMPLETE' and outcome == 'SUCCESS':
            outcome, error = 'FAILED', 'CLEANUP_INCOMPLETE'
        return ControlResult(outcome, error, exit_code, count,
                             round((time.monotonic() - started) * 1000), cleanup, tuple(remaining),
                             tuple(sorted(stream_hashes.items())))


class VMResetGate:
    """Interface state only, NOT a VM adapter or evidence of real isolation.

    A failed reset blocks reuse until the trusted owner verifies a new reset.
    No host fallback exists; booleans are trusted-backend inputs, not proof.
    """
    def __init__(self):
        self._ready = False

    @property
    def ready(self):
        return self._ready

    def begin(self, *, isolation_verified: bool, snapshot_verified: bool):
        if not self._ready or not isolation_verified or not snapshot_verified:
            raise RuntimeError('VM unavailable or reset/isolation not verified')
        self._ready = False

    def record_reset(self, *, verified: bool):
        self._ready = verified is True


def _gated_worker():
    # Trusted bootstrap: no descendants or provider imports before parent closes stdin.
    payload = sys.stdin.buffer.read(24001)
    if not payload or len(payload) > 24000:
        return 125
    argv = json.loads(payload)
    if not isinstance(argv, list) or not argv or not all(isinstance(s, str) for s in argv):
        return 125
    try:
        return subprocess.call(argv, stdin=subprocess.DEVNULL, shell=False, close_fds=True)
    except OSError:
        return 126


if __name__ == '__main__':
    if sys.argv[1:] != ['--gated-worker']:
        raise SystemExit('Internal worker only')
    raise SystemExit(_gated_worker())
