"""One normal-user heavy worker across new jobs and legacy investigation jobs.

PID plus process start time prevents PID-reuse takeover. Lease expiry alone
never steals from a process still alive (including an inaccessible process).
"""
from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import time
import hashlib
import re
import secrets

import psutil


def alive(pid, started):
    try:
        return abs(psutil.Process(pid).create_time() - started) < 0.001
    except psutil.NoSuchProcess:
        return False
    except psutil.AccessDenied:
        return True  # uncertainty must not start another heavy worker


class WorkStore:
    def __init__(self, home):
        self.path = Path(home) / "jobs" / "user-jobs.sqlite3"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # WAL is persistent database configuration; never switch journal modes in
        # an ordinary read/write transaction.
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            # journal_mode transitions may report BUSY immediately even with a
            # busy_timeout when another process is initializing the same store.
            deadline = time.monotonic() + 10
            while True:
                try:
                    if db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "wal":
                        db.execute("PRAGMA journal_mode=WAL")
                    break
                except sqlite3.OperationalError as exc:
                    code = getattr(exc, "sqlite_errorcode", 0) & 0xff
                    if code not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED) or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
        finally:
            db.close()
        with self.tx() as db:
            db.execute("CREATE TABLE IF NOT EXISTS heavy (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, "
                       "pid INTEGER NOT NULL, started REAL NOT NULL, lease_until REAL NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS worker_tickets (digest TEXT PRIMARY KEY, owner TEXT NOT NULL, "
                       "case_id TEXT NOT NULL, parent_pid INTEGER NOT NULL, parent_started REAL NOT NULL, "
                       "expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0)")

    @contextmanager
    def read(self):
        """Independent committed snapshot; cannot acquire a write transaction."""
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=ro", uri=True,
                             timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @contextmanager
    def tx(self):
        db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def claim_db(db, owner):
        row = db.execute("SELECT * FROM heavy WHERE id=1").fetchone()
        if row and alive(row["pid"], row["started"]):
            return False
        db.execute("DELETE FROM heavy WHERE id=1")
        db.execute("INSERT INTO heavy VALUES (1,?,?,?,?)", (owner, os.getpid(), psutil.Process().create_time(), time.time() + 30))
        return True

    def claim(self, owner):
        with self.tx() as db:
            return self.claim_db(db, owner)

    def release(self, owner):
        with self.tx() as db:
            db.execute("DELETE FROM heavy WHERE id=1 AND owner=?", (owner,))
            db.execute("DELETE FROM worker_tickets WHERE owner=?", (owner,))

    def issue_ticket(self, owner, case_id):
        token = secrets.token_hex(32)
        with self.tx() as db:
            row = db.execute("SELECT * FROM heavy WHERE owner=?", (owner,)).fetchone()
            if not row or row["pid"] != os.getpid() or not alive(row["pid"], row["started"]):
                raise ValueError("WORKER_DELEGATION_DENIED")
            db.execute("DELETE FROM worker_tickets WHERE expires<?", (time.time(),))
            db.execute("INSERT INTO worker_tickets VALUES (?,?,?,?,?,?,0)",
                       (hashlib.sha256(token.encode()).hexdigest(), owner, case_id, row["pid"], row["started"], time.time()+30))
        return token

    def redeem_ticket(self, token, case_id):
        if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{64}", token): return False
        with self.tx() as db:
            row = db.execute("SELECT t.* FROM worker_tickets t JOIN heavy h ON h.owner=t.owner WHERE t.digest=?",
                             (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
            if not row or row["used"] or row["expires"] <= time.time() or row["case_id"] != case_id:
                return False
            try:
                parent = next((p for p in psutil.Process().parents() if p.pid == row["parent_pid"]), None)
                if parent is None or abs(parent.create_time() - row["parent_started"]) >= 0.001:
                    return False
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                return False
            db.execute("UPDATE worker_tickets SET used=1 WHERE digest=?", (row["digest"],))
            return True
