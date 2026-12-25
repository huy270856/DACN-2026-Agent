"""TASK 18B: the launcher stops the dashboard and every descendant (venv redirector -> base interpreter)."""
import subprocess
import sys
import time

import psutil
import pytest

from dacn import launcher

GRANDCHILD = ("import subprocess, sys, time\n"
              "g = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
              "print(g.pid, flush=True)\n"
              "time.sleep(120)\n")


def _spawn():
    child, job = launcher.spawn_in_job([sys.executable, "-c", GRANDCHILD])
    child.stdin.close()
    return child, job


def _grandchild(child):
    for _ in range(100):
        kids = psutil.Process(child.pid).children(recursive=True)
        if kids:
            return kids
        time.sleep(0.1)
    pytest.fail("grandchild never started")


def test_stop_tree_kills_child_and_grandchild():
    child, job = _spawn()
    kids = _grandchild(child)
    assert launcher.stop_tree(child, job) is True
    assert child.poll() is not None
    for k in kids:
        assert not k.is_running() or k.status() == psutil.STATUS_ZOMBIE


@pytest.mark.skipif(sys.platform != "win32", reason="Job Object is Windows only")
def test_closing_job_handle_kills_tree():
    # Models the console X: the launcher dies, its job handle closes, the kernel kills the tree.
    child, job = _spawn()
    kids = _grandchild(child)
    job.close()
    child.wait(timeout=10)
    assert psutil.wait_procs(kids, timeout=10)[1] == []


def test_wait_child_returns_exit_code_in_slices():
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.8); raise SystemExit(3)"])
    assert launcher.wait_child(child, step=0.1) == 3
