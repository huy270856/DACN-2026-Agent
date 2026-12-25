"""Foreground application launcher; opens the loopback dashboard once ready."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import time
import urllib.request
import webbrowser
import psutil


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise urllib.error.URLError("LAUNCH_REDIRECT_DENIED")


def home_digest(home):
    return hashlib.sha256(os.path.normcase(str(Path(home).resolve())).encode("utf-8")).hexdigest()


def port_available(port):
    with socket.socket() as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def wait_ready(child, url, home, secret, *, attempts=100):
    """Verify a per-launch HMAC, requested home and actual child identity.

    Secret arrives at the child only over its inherited stdin pipe, never via
    HTTP, argv, environment or logs. An occupied-port impostor cannot echo it.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    for _ in range(attempts):
        if child.poll() is not None:
            return False
        challenge = secrets.token_hex(32)
        req = urllib.request.Request(url + "/api/v1/launch-ready", headers={"X-DACN-Launch-Challenge": challenge})
        try:
            with opener.open(req, timeout=0.3) as response:
                raw = response.read(4097)
                if response.status != 200 or len(raw) > 4096:
                    continue
                body = json.loads(raw)
            if not isinstance(body, dict):
                continue
            mac = body.pop("mac")
            if set(body) != {"contract", "home_digest", "pid", "challenge"}:
                continue
            if (body["contract"] != "launcher-readiness-v1" or body["home_digest"] != home_digest(home)
                    or body["challenge"] != challenge or type(body["pid"]) is not int):
                continue
            expected = hmac.new(secret, json.dumps(body, sort_keys=True, separators=(",", ":")).encode(), hashlib.sha256).hexdigest()
            if not isinstance(mac, str) or not hmac.compare_digest(mac, expected):
                continue
            # A Windows venv launcher may create a base-interpreter descendant.
            if body["pid"] != child.pid:
                if not any(p.pid == child.pid for p in psutil.Process(body["pid"]).parents()):
                    continue
            return child.poll() is None
        except (OSError, ValueError, KeyError, TypeError, psutil.Error):
            pass
        time.sleep(0.1)
    return False


def spawn_in_job(argv):
    """Start the dashboard inside a KILL_ON_JOB_CLOSE Job Object (TASK 18B).

    The venv python.exe is a redirector that starts the base interpreter; only a job captures that descendant.
    Created suspended and resumed after joining, so nothing escapes. If the launcher dies in any way (console X),
    Windows closes the job handle and kills the whole tree. Reuses the D6 WindowsJob helper (as TASK 12D)."""
    job = None
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    if os.name == "nt":
        from orchestrator.execution_control import WindowsJob
        job = WindowsJob()
        flags |= 0x00000004   # CREATE_SUSPENDED
    try:
        child = subprocess.Popen(argv, stdin=subprocess.PIPE, cwd=Path(__file__).resolve().parents[1],
                                 creationflags=flags)
    except Exception:
        if job: job.close()
        raise
    if job:
        try:
            job.assign(child)
            from dacn.investigation_jobs import _resume
            _resume(child)
        except Exception:
            child.kill()
            job.close()
            raise
    return child, job


def wait_child(child, step=0.5):
    """Wait in short slices: a bare wait() was observed to swallow Ctrl+C here (TASK 18B)."""
    while True:
        try:
            return child.wait(timeout=step)
        except subprocess.TimeoutExpired:
            pass


def stop_tree(child, job=None, wait_s=10.0) -> bool:
    """Stop the child and every descendant. True only when none is left alive."""
    try:
        procs = [psutil.Process(child.pid)] + psutil.Process(child.pid).children(recursive=True)
    except psutil.Error:
        procs = []
    for p in procs:
        try: p.terminate()
        except psutil.Error: pass
    _, alive = psutil.wait_procs(procs, timeout=wait_s / 2)
    for p in alive:
        try: p.kill()
        except psutil.Error: pass
    _, alive = psutil.wait_procs(alive, timeout=wait_s / 2)
    if job is not None:
        try:
            job.api.TerminateJobObject(job.handle, 1)   # anything psutil missed (re-parented descendants)
            end = time.monotonic() + wait_s
            while job.active_count() and time.monotonic() < end:
                time.sleep(0.05)
            left = job.active_count()
        finally:
            job.close()
        return not alive and left == 0
    try: child.wait(timeout=wait_s)
    except subprocess.TimeoutExpired: return False
    return not alive


def main(argv=None):
    parser = argparse.ArgumentParser(description="Mở ứng dụng DACN trên máy này")
    parser.add_argument("--home", default=None)
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("port must be 1024..65535")
    from dacn.config import AppConfig
    config = AppConfig.from_home(args.home)
    if not port_available(args.port):
        print("Cổng ứng dụng đang được dùng. Hãy đóng phiên cũ hoặc chọn cổng khác.", file=sys.stderr)
        return 7
    url = "http://127.0.0.1:" + str(args.port)
    secret = secrets.token_bytes(32)
    child, job = spawn_in_job([sys.executable, "-m", "dacn", "--home", str(config.home), "dashboard", "--port",
                               str(args.port), "--launcher-handshake"])
    print("Ứng dụng đang chạy tại " + url + ". Nhấn Ctrl+C để tắt.", flush=True)
    try:
        child.stdin.write(secret.hex().encode("ascii") + b"\n")
        child.stdin.close()
        if not wait_ready(child, url, config.home, secret):
            if child.poll() is not None:
                return child.returncode or 7
            print("Không mở được ứng dụng. Hãy kiểm tra cổng đang được dùng.", file=sys.stderr)
            return 7
        webbrowser.open(url + "/#/scan")
        return wait_child(child)
    except KeyboardInterrupt:
        return 0
    finally:
        if child.poll() is None or (job is not None and job.active_count()):
            print("Đang tắt…", flush=True)
            stopped = stop_tree(child, job)
            print("Đã tắt." if stopped else "Không tắt hết được tiến trình con.", flush=True)
        elif job is not None:
            job.close()


if __name__ == "__main__":
    raise SystemExit(main())
