"""TASK 11 shared helpers: hashing, write-once JSON, path redaction."""
from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
USER = os.environ.get("USERNAME") or Path.home().name


def file_sha(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:   # read-only; targets are never executed
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def write_once(path: Path, obj: Any) -> str:
    """Create `path` atomically; FileExistsError if it exists (never overwrites). Returns the SHA-256 of the bytes.
    A lone surrogate inside a JSON string becomes its \\udXXX escape, so reading the file gives the same string back.
    A killed process can leave only a `*.partial` file, never a truncated JSON file."""
    path = Path(path)
    raw = obj if isinstance(obj, bytes) else (json.dumps(obj, ensure_ascii=False, indent=1, default=str) + "\n").encode(
        "utf-8", "backslashreplace")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raise FileExistsError(str(path))
    tmp = path.with_name(f"{path.name}.{os.getpid()}.partial")
    with open(tmp, "xb") as f:
        f.write(raw)
    os.rename(tmp, path)   # Windows: fails if `path` appeared meanwhile
    return hashlib.sha256(raw).hexdigest()


def read(path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _pattern(user: str):
    # C:\Users\<u>, C:/Users/<u>, JSON-escaped C:\\Users\\<u>, /c/Users/<u>, \\?\C:\Users\<u>
    return re.compile(r"(?i)(?:\\\\\?\\|//\?/)?(?:[a-z]:|/[a-z])[\\/]+users[\\/]+" + re.escape(user) + r"(?=[\\/\"'\s,;:)\]}]|$)")


def redact(obj: Any, user: str = USER) -> Any:
    """Rewrite every path prefix containing the user name to %USERPROFILE% (recursively, keys included)."""
    if isinstance(obj, str):
        return _pattern(user).sub("%USERPROFILE%", obj)
    if isinstance(obj, dict):
        return {redact(k, user): redact(v, user) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [redact(x, user) for x in obj]
    return obj


def has_user_path(text: str, user: str = USER) -> bool:
    return bool(re.search(r"(?i)users[\\/]+" + re.escape(user) + r"(?![\w.-])", text))


def expand(path: str) -> str:
    return os.path.expandvars(path)
