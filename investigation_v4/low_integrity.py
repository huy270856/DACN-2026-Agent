"""TASK 22A: start a trusted helper (rea/Ghidra) as a LOW-integrity process with piped stdio.

containment-v1 = process controls only, NOT an OS sandbox:
  * SAFER NORMALUSER token lowered to Low integrity (S-1-16-4096): Windows mandatory integrity control stops the
    child from writing to Medium-labelled files, folders and registry keys (no-write-up). It can still READ most of
    the disk, and it still has network access (no firewall/AppContainer here: a documented limit).
  * The child is created inside the caller's Job Object(s), so the RAM cap, kill-on-close and timeouts of the
    caller apply to it and to every descendant (no breakaway right is granted).
  * The scratch folder the caller labels Low is where HOME/APPDATA/TEMP point. It is NOT the only place a Low process
    can write: Low-labelled locations such as %USERPROFILE%/AppData/LocalLow stay writable, and the job has no
    process-count limit, so a compromised child could start other readable programs (review M3, documented).
  * Only the three pipe ends are inherited (PROC_THREAD_ATTRIBUTE_HANDLE_LIST).
Windows only. Every failure raises; callers fail closed (NOT_AVAILABLE).
"""
from __future__ import annotations

import ctypes
import msvcrt
import os
import subprocess
from ctypes import wintypes as w
from pathlib import Path

LOW_SID = "S-1-16-4096"
_SAFER_SCOPEID_USER, _SAFER_LEVEL_OPEN, _SAFER_NORMALUSER = 2, 1, 0x20000
_TOKEN_INTEGRITY_LEVEL = 25
_SE_GROUP_INTEGRITY = 0x20
_STARTF_USESTDHANDLES = 0x100
_CREATE_UNICODE_ENVIRONMENT, _CREATE_NO_WINDOW, _CREATE_SUSPENDED = 0x400, 0x08000000, 0x4
_HANDLE_FLAG_INHERIT = 1
_EXTENDED_STARTUPINFO_PRESENT = 0x80000
_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x20002


class _SA(ctypes.Structure):
    _fields_ = [("nLength", w.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", w.BOOL)]


class _SI(ctypes.Structure):
    _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR), ("lpTitle", w.LPWSTR),
                ("dwX", w.DWORD), ("dwY", w.DWORD), ("dwXSize", w.DWORD), ("dwYSize", w.DWORD),
                ("dwXCountChars", w.DWORD), ("dwYCountChars", w.DWORD), ("dwFillAttribute", w.DWORD),
                ("dwFlags", w.DWORD), ("wShowWindow", w.WORD), ("cbReserved2", w.WORD),
                ("lpReserved2", ctypes.c_void_p), ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE),
                ("hStdError", w.HANDLE)]


class _SIEX(ctypes.Structure):
    _fields_ = [("StartupInfo", _SI), ("lpAttributeList", ctypes.c_void_p)]


class _PI(ctypes.Structure):
    _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE), ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]


class _SidAttr(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", w.DWORD)]


class _TML(ctypes.Structure):
    _fields_ = [("Label", _SidAttr)]


def _apis():
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    sig = {
        (adv, "SaferCreateLevel"): ([w.DWORD, w.DWORD, w.DWORD, ctypes.POINTER(w.HANDLE), ctypes.c_void_p], w.BOOL),
        (adv, "SaferComputeTokenFromLevel"): ([w.HANDLE, w.HANDLE, ctypes.POINTER(w.HANDLE), w.DWORD,
                                               ctypes.c_void_p], w.BOOL),
        (adv, "SaferCloseLevel"): ([w.HANDLE], w.BOOL),
        (adv, "ConvertStringSidToSidW"): ([w.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)], w.BOOL),
        (adv, "SetTokenInformation"): ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD], w.BOOL),
        (adv, "GetTokenInformation"): ([w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD, ctypes.POINTER(w.DWORD)],
                                       w.BOOL),
        (adv, "CreateProcessAsUserW"): ([w.HANDLE, w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL,
                                         w.DWORD, ctypes.c_void_p, w.LPCWSTR, ctypes.POINTER(_SIEX),
                                         ctypes.POINTER(_PI)], w.BOOL),
        (k32, "InitializeProcThreadAttributeList"): ([ctypes.c_void_p, w.DWORD, w.DWORD,
                                                      ctypes.POINTER(ctypes.c_size_t)], w.BOOL),
        (k32, "UpdateProcThreadAttribute"): ([ctypes.c_void_p, w.DWORD, ctypes.c_size_t, ctypes.c_void_p,
                                              ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p], w.BOOL),
        (k32, "DeleteProcThreadAttributeList"): ([ctypes.c_void_p], None),
        (k32, "CreatePipe"): ([ctypes.POINTER(w.HANDLE), ctypes.POINTER(w.HANDLE), ctypes.POINTER(_SA), w.DWORD],
                              w.BOOL),
        (k32, "SetHandleInformation"): ([w.HANDLE, w.DWORD, w.DWORD], w.BOOL),
        (k32, "CloseHandle"): ([w.HANDLE], w.BOOL),
        (k32, "LocalFree"): ([ctypes.c_void_p], ctypes.c_void_p),
        (k32, "ResumeThread"): ([w.HANDLE], w.DWORD),
        (k32, "WaitForSingleObject"): ([w.HANDLE, w.DWORD], w.DWORD),
        (k32, "GetExitCodeProcess"): ([w.HANDLE, ctypes.POINTER(w.DWORD)], w.BOOL),
        (k32, "TerminateProcess"): ([w.HANDLE, w.UINT], w.BOOL),
        (k32, "AssignProcessToJobObject"): ([w.HANDLE, w.HANDLE], w.BOOL),
    }
    for (dll, name), (args, res) in sig.items():
        f = getattr(dll, name)
        f.argtypes, f.restype = args, res
    return adv, k32


def _err():
    return ctypes.WinError(ctypes.get_last_error())


def low_token():
    """A SAFER NORMALUSER token (no admin groups/privileges) with integrity set to Low. Caller closes it."""
    adv, k32 = _apis()
    level, token = w.HANDLE(), w.HANDLE()
    if not adv.SaferCreateLevel(_SAFER_SCOPEID_USER, _SAFER_NORMALUSER, _SAFER_LEVEL_OPEN, ctypes.byref(level), None):
        raise _err()
    try:
        if not adv.SaferComputeTokenFromLevel(level, None, ctypes.byref(token), 0, None):
            raise _err()
    finally:
        adv.SaferCloseLevel(level)
    sid = ctypes.c_void_p()
    if not adv.ConvertStringSidToSidW(LOW_SID, ctypes.byref(sid)):
        k32.CloseHandle(token)
        raise _err()
    try:
        tml = _TML()
        tml.Label.Sid, tml.Label.Attributes = sid, _SE_GROUP_INTEGRITY
        if not adv.SetTokenInformation(token, _TOKEN_INTEGRITY_LEVEL, ctypes.byref(tml), ctypes.sizeof(tml)):
            k32.CloseHandle(token)
            raise _err()
    finally:
        k32.LocalFree(sid)
    return token


LOW_LABEL_SDDL = "S:(ML;OICI;NW;;;LW)"   # Low mandatory label, no-write-up, inherited by files and subfolders
_SDDL_REVISION_1 = 1


def create_low_dir(folder: Path):
    """Create `folder` already carrying the Low mandatory label (TASK 22D).

    The label is part of the security descriptor given to CreateDirectoryW, so no WRITE_OWNER right is needed: a
    process may label a new object up to its own integrity. label_low() relabels an existing folder with icacls,
    which needs WRITE_OWNER and fails ("Access is denied") where the user only has Modify on the parent, e.g. after
    a tool added explicit Modify ACEs to the repository root. The descriptor carries no DACL, so the folder keeps
    the DACL it inherits from its parent exactly as os.mkdir would; only the integrity label differs."""
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    conv = adv.ConvertStringSecurityDescriptorToSecurityDescriptorW
    conv.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(w.ULONG)]
    conv.restype = w.BOOL
    mkdir = k32.CreateDirectoryW
    mkdir.argtypes, mkdir.restype = [w.LPCWSTR, ctypes.POINTER(_SA)], w.BOOL
    k32.LocalFree.argtypes, k32.LocalFree.restype = [ctypes.c_void_p], ctypes.c_void_p
    sd = ctypes.c_void_p()
    if not conv(LOW_LABEL_SDDL, _SDDL_REVISION_1, ctypes.byref(sd), None):
        raise _err()
    try:
        sa = _SA(ctypes.sizeof(_SA), sd, False)
        if not mkdir(str(folder), ctypes.byref(sa)):
            raise _err()
    finally:
        k32.LocalFree(sd)


def label_low(folder: Path):
    """Give one folder (and what is created inside it) the Low mandatory label, so a Low child can write there."""
    icacls = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe"
    done = subprocess.run([str(icacls), str(folder), "/setintegritylevel", "(OI)(CI)Low"],
                          capture_output=True, shell=False, creationflags=subprocess.CREATE_NO_WINDOW, timeout=30)
    if done.returncode != 0:
        raise OSError("icacls could not label the scratch folder Low")


def _env_block(env: dict) -> ctypes.Array:
    if any("=" in k or "\0" in k or "\0" in v for k, v in env.items()):
        raise ValueError("bad environment entry")
    text = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())) + "\0"
    return ctypes.create_unicode_buffer(text)


def _cmdline(argv) -> str:
    return subprocess.list2cmdline([str(a) for a in argv])


class LowProcess:
    """A running Low-integrity child with binary stdin/stdout/stderr pipes. Not a sandbox."""

    def __init__(self, argv, *, env: dict, cwd: Path, job=None):
        if not argv or not Path(argv[0]).is_absolute():
            raise ValueError("absolute trusted executable required")
        adv, k32 = self._adv, self._k32 = _apis()
        sa = _SA(ctypes.sizeof(_SA), None, True)
        ends = {}
        try:
            for name in ("stdin", "stdout", "stderr"):
                r, wr = w.HANDLE(), w.HANDLE()
                if not k32.CreatePipe(ctypes.byref(r), ctypes.byref(wr), ctypes.byref(sa), 1 << 16):
                    raise _err()
                parent = wr if name == "stdin" else r
                if not k32.SetHandleInformation(parent, _HANDLE_FLAG_INHERIT, 0):
                    raise _err()
                ends[name] = (r, wr)
            six = _SIEX()
            si = six.StartupInfo
            si.cb, si.dwFlags = ctypes.sizeof(_SIEX), _STARTF_USESTDHANDLES
            si.hStdInput, si.hStdOutput, si.hStdError = ends["stdin"][0], ends["stdout"][1], ends["stderr"][1]
            # Review M1: inherit ONLY these three pipe ends, not every inheritable handle of this process (such as
            # the adapter's own stdout/stderr pipes back to D6).
            inherit = (w.HANDLE * 3)(ends["stdin"][0], ends["stdout"][1], ends["stderr"][1])
            size = ctypes.c_size_t()
            k32.InitializeProcThreadAttributeList(None, 1, 0, ctypes.byref(size))
            attrs = ctypes.create_string_buffer(size.value)
            if not k32.InitializeProcThreadAttributeList(attrs, 1, 0, ctypes.byref(size)):
                raise _err()
            pi = _PI()
            try:
                if not k32.UpdateProcThreadAttribute(attrs, 0, _PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit,
                                                     ctypes.sizeof(inherit), None, None):
                    raise _err()
                six.lpAttributeList = ctypes.cast(attrs, ctypes.c_void_p)
                token = low_token()
                try:
                    # Suspended until it is in the job: no instruction runs outside the caller's limits.
                    ok = adv.CreateProcessAsUserW(token, str(argv[0]), ctypes.create_unicode_buffer(_cmdline(argv)),
                                                  None, None, True,
                                                  _CREATE_UNICODE_ENVIRONMENT | _CREATE_NO_WINDOW | _CREATE_SUSPENDED
                                                  | _EXTENDED_STARTUPINFO_PRESENT,
                                                  _env_block(env), str(cwd), ctypes.byref(six), ctypes.byref(pi))
                    if not ok:
                        raise _err()
                finally:
                    k32.CloseHandle(token)
            finally:
                k32.DeleteProcThreadAttributeList(attrs)
            self._process, self.pid = pi.hProcess, pi.dwProcessId
            try:
                if job is not None and not k32.AssignProcessToJobObject(job.handle, pi.hProcess):
                    raise _err()
                if k32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
                    raise _err()
            except OSError:
                k32.TerminateProcess(pi.hProcess, 1)
                k32.CloseHandle(pi.hProcess)
                raise
            finally:
                k32.CloseHandle(pi.hThread)
        except BaseException:
            for r, wr in ends.values():
                k32.CloseHandle(r)
                k32.CloseHandle(wr)
            raise
        # Close the child's ends in the parent; wrap ours as Python files.
        k32.CloseHandle(ends["stdin"][0])
        k32.CloseHandle(ends["stdout"][1])
        k32.CloseHandle(ends["stderr"][1])
        self.stdin = os.fdopen(msvcrt.open_osfhandle(ends["stdin"][1].value, 0), "wb", buffering=0)
        self.stdout = os.fdopen(msvcrt.open_osfhandle(ends["stdout"][0].value, os.O_RDONLY), "rb", buffering=0)
        self.stderr = os.fdopen(msvcrt.open_osfhandle(ends["stderr"][0].value, os.O_RDONLY), "rb", buffering=0)

    def poll(self):
        code = w.DWORD()
        if self._k32.WaitForSingleObject(self._process, 0) != 0:
            return None
        self._k32.GetExitCodeProcess(self._process, ctypes.byref(code))
        return code.value

    def wait(self, timeout_s: float):
        self._k32.WaitForSingleObject(self._process, max(0, int(timeout_s * 1000)))
        return self.poll()

    def kill(self):
        if self.poll() is None:
            self._k32.TerminateProcess(self._process, 1)

    def close(self):
        for f in (self.stdin, self.stdout, self.stderr):
            try:
                f.close()
            except OSError:
                pass
        if self._process:
            self._k32.CloseHandle(self._process)
            self._process = None


def remove_tree(root: Path) -> bool:
    """Delete the generated scratch folder; links are removed as links, never followed (same code as D5 uses)."""
    from orchestrator.execution_control import remove_generated_tree
    return remove_generated_tree(root)
