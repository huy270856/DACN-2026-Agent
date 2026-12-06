"""Durable MOCK lifecycle/outbox; SQLite is not a security boundary against its owner.

BEGIN IMMEDIATE serializes independent processes. Immutable receipt/outbox bodies
are separate from mutable delivery acknowledgement. No Windows policy lives here.
"""
from contextlib import contextmanager
from pathlib import Path
import sqlite3


class ControlStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.transaction() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS operations (
                    action_id TEXT PRIMARY KEY, idempotency_key TEXT UNIQUE NOT NULL,
                    payload TEXT NOT NULL, digest TEXT NOT NULL, state TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY, action_id TEXT NOT NULL, nonce TEXT UNIQUE NOT NULL,
                    expires REAL NOT NULL, used INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS receipts (
                    receipt_id TEXT PRIMARY KEY, action_id TEXT UNIQUE NOT NULL, digest TEXT NOT NULL,
                    payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mock_blocks (
                    file_key TEXT PRIMARY KEY, receipt_id TEXT UNIQUE NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (
                    receipt_id TEXT PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS delivery (
                    receipt_id TEXT PRIMARY KEY, revision INTEGER NOT NULL);
                CREATE TRIGGER IF NOT EXISTS receipt_no_update BEFORE UPDATE ON receipts
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_RECEIPT'); END;
                CREATE TRIGGER IF NOT EXISTS receipt_no_delete BEFORE DELETE ON receipts
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_RECEIPT'); END;
                CREATE TRIGGER IF NOT EXISTS outbox_no_update BEFORE UPDATE ON outbox
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_OUTBOX'); END;
                CREATE TRIGGER IF NOT EXISTS outbox_no_delete BEFORE DELETE ON outbox
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_OUTBOX'); END;
                CREATE TRIGGER IF NOT EXISTS operation_body_no_update
                    BEFORE UPDATE OF action_id,idempotency_key,payload,digest ON operations
                    BEGIN SELECT RAISE(ABORT,'IMMUTABLE_OPERATION'); END;
            """)

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(str(self.path), timeout=10, isolation_level=None)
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

    def pending(self):
        with self.transaction() as db:
            return [dict(row) for row in db.execute("SELECT o.* FROM outbox o LEFT JOIN delivery d USING(receipt_id) "
                                                   "WHERE d.receipt_id IS NULL ORDER BY o.rowid")]
