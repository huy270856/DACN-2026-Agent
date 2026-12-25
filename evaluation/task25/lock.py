"""Writes LOCK.json once: hashes of everything that may not change before the single DEV-B run."""
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1])]
import slm_arms as slm  # noqa: E402

SOURCES = ("PROTOCOL.md", "sim.py", "score.py", "workflow.py", "b1.py", "slm_arms.py", "poc.py", "analyze.py",
           "make_dev_a.py", "dev_a.json")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def git(*a):
    return subprocess.run(["git", *a], cwd=HERE, capture_output=True, text=True, check=True).stdout.strip()


def hashes():
    """LF-normalised, so a CRLF checkout gives the same value."""
    out = {f"evaluation/task25/{n}": sha((HERE / n).read_bytes().replace(b"\r\n", b"\n")) for n in SOURCES}
    for n in ("agent/planner.py", "agent/config.py"):
        out[n] = sha((HERE.parents[1] / n).read_bytes().replace(b"\r\n", b"\n"))
    return out


def read_lock():
    """LOCK.json, or None before it exists. Refuses to go on when a locked source changed."""
    p = HERE / "LOCK.json"
    if not p.exists():
        return None
    lock = json.loads(p.read_text(encoding="utf-8"))
    bad = [k for k, v in hashes().items() if lock["sha256_lf"][k] != v]
    if bad:
        raise SystemExit(f"LOCK BROKEN: {bad}")
    return lock


RUNTIME = ("digest", "ollama", "temperature", "num_ctx", "think", "num_gpu")


def runtime_problems(lock, info, seeds, second_digest=None):
    """What differs between this model runtime and LOCK. `second_digest` names the registered 9B model."""
    want = dict(lock["model"], **({"digest": second_digest} if second_digest else {}))
    bad = [f"{k}: {info[k]!r}, LOCK has {want[k]!r}" for k in RUNTIME if info[k] != want[k]]
    if list(seeds) != lock["seeds"]:
        bad.append(f"seeds: {list(seeds)}, LOCK has {lock['seeds']}")
    return bad


if __name__ == "__main__":
    if sys.argv[1:] == ["--check"]:
        print("LOCK OK" if read_lock() else "no LOCK.json")
        sys.exit()
    if git("status", "--porcelain", "--", *SOURCES):
        sys.exit("commit the sources first")
    dev_b = re.findall(r"SHA-256 cuối cùng của DEV-B: `([0-9a-f]{64})`", (HERE / "PROTOCOL.md").read_text(encoding="utf-8"))[0]
    lock = {"schema": "task25-lock-v1", "protocol": "task25-poc-v1", "commit": git("rev-parse", "HEAD"),
            "sha256_lf": hashes(), "dev_a_sha256": sha((HERE / "dev_a.json").read_bytes()),
            "dev_b_sha256": dev_b, "model": slm.Client("qwen3.5:4b").info,
            "seeds": [42, 7, 123], "python": sys.version.split()[0],
            "prompt_sha256": {"understand": sha(slm.SYSTEM_U.encode()), "step": sha(slm.SYSTEM_STEP.encode())},
            "u_schema_sha256": sha(json.dumps(slm.U_SCHEMA, sort_keys=True).encode())}
    with open(HERE / "LOCK.json", "x", encoding="utf-8", newline="\n") as fh:
        json.dump(lock, fh, ensure_ascii=False, indent=1)
        fh.write("\n")
    print("LOCK written for", lock["commit"])
