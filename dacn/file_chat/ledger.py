"""What proves a piece of evidence (`evidence-proof-v1`): the receipt that D9 wrote for the run which made it.

Node C says what is known; the D9 ledger says how it became known. Evidence is used only when both agree and both are about this
file. A run that the case or the ledger does not know, another hash, or a value that was changed afterwards makes it unusable.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import case_manager as cm
from d0.validate import digest

DONE = ("COMMITTED", "RECONCILED_COMMITTED")
MAX_FAILED = 2                                               # failures of the code analyzer in a row after which it is given up for this file
FORGET = timedelta(hours=24)                                 # the machine may be less busy tomorrow; the user can also ask for another try at once


class Ledger:
    def __init__(self, config, case_id, sha):
        self.path, self.case_id, self.sha = config.ledgers_dir / case_id / "d0_audit_ledger.jsonl", case_id, sha
        self._at, self._rows = None, {}

    def _load(self):
        """run id -> its committed row. Read again only when the file changed."""
        try:
            st = self.path.stat()
        except OSError:
            return {}
        if self._at != (st.st_mtime_ns, st.st_size):
            rows = {}
            for line in self.path.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    r = json.loads(line)
                except ValueError:                           # a torn last line
                    continue
                if isinstance(r, dict) and r.get("phase") in DONE:
                    rows[r.get("run_id")] = r
            self._at, self._rows = (st.st_mtime_ns, st.st_size), rows
        return self._rows

    def proves(self, e):
        """Whether D9 committed exactly this evidence, from a successful run on this file"""
        r = self._load().get(e.get("tool_run_id"))
        try:
            receipt, seen, value = r["execution_receipt"], r["raw_tool_result"], e["value"]
            return (r["case_id"] == self.case_id == receipt["case_id"] and r["run_id"] == receipt["run_id"] and e["facet"] == r["canonical_tool_id"] == receipt["tool_id"]
                    and receipt["tool_version"] == e["source"]["version"] and digest(receipt) == r["receipt_sha256"] and receipt["outcome"] == "SUCCESS"
                    and self.sha == receipt["target_binding"]["observed_ref"]["verified_digest"]["value"] == e["target_ref"]["verified_digest"]["value"]
                    and value.get("target_sha256", self.sha) == self.sha and any(o["facet"] == e["facet"] and o["value"] == value for o in seen["observations"]))
        except (KeyError, TypeError, AttributeError):
            return False


class CodeFailures:
    """Remembers that the slow code analysis failed, by file hash and tool version, so that a new chat does not wait for it again. It only
    ever keeps a run from starting. A success, one day or the user (`clear`) ends it."""

    def __init__(self, home, sha, version):
        self.path, self.version = home / "file_chat" / "code_failed" / f"{sha}.json", version

    def read(self):
        """-> the reason why the code analysis is given up for this file, or None"""
        row = self._row()
        return row["code"] if row["gone"] else None

    def _row(self):
        try:
            row = cm.read_json(self.path)
            age = datetime.now(timezone.utc) - datetime.fromisoformat(row["at"])
            if row["version"] == self.version and isinstance(row["code"], str) and type(row["count"]) is int and type(row["gone"]) is bool and timedelta() <= age < FORGET:
                return row
        except (OSError, ValueError, KeyError, TypeError):
            pass
        return {"version": self.version, "code": "", "count": 0, "gone": False}

    def add(self, code, gone):
        row = self._row()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        cm.write_atomic(self.path, {**row, "at": datetime.now(timezone.utc).isoformat(), "code": code, "count": row["count"] + 1, "gone": gone or row["count"] + 1 >= MAX_FAILED})

    def clear(self):
        self.path.unlink(missing_ok=True)


def waiting(home, case_id):
    """A request about this file that a new entry in the case would make invalid, because D8 binds a request to the revision of the case.
    -> "" or a key of case_tools.STORED. Read only; the dashboard, or another program, writes the requests."""
    try:
        for p in sorted((Path(home) / "mvp" / "requests").glob("APR-*.json")):
            r = cm.read_json(p)
            if (r.get("quarantine") or r["block"])["case_id"] != case_id:
                continue
            if r["state"] == "PENDING" and datetime.fromisoformat(r["request"]["expires_at"]) > datetime.now(timezone.utc):
                return "BLOCK_REQUEST_PENDING"
            if r.get("kind") == "QUARANTINE" and r["state"] == "APPROVED_USED" and r["results"] and r["results"][-1]["status"] == "QUARANTINED_VERIFIED":
                return "QUARANTINED"
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "REQUESTS_UNREADABLE"
    return ""


def file_sha(path):
    """The SHA-256 of a file, or None if it cannot be read"""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()
