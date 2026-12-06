"""Shared trusted application commands for CLI and UI; reuse MVP scan pipeline."""
from pathlib import Path
import uuid

from .selection import snapshot, revalidate


def scan_one(config, path, *, fast=False, lab_root=None, use_cache=False):
    from . import mvp
    if fast:
        return mvp.scan_file_fast(config, path, lab_root=lab_root)
    return mvp.scan_file(config, path, lab_root=lab_root, use_cache=use_cache)


def investigate_case(config,case_id,store,owner,cancelled):
    from .investigation_jobs import JobManager
    return JobManager(config.home).run_claimed(case_id,store,owner,cancelled)


def open_lab_control(config):
    """Explicit operator command only; D8 keys remain inside the trusted lab object."""
    from response.control.lab import from_home
    return from_home(config)


def lab_snapshot(config,case_id=None):
    from response.control.lab import read_snapshot
    return read_snapshot(config,case_id)


def record_scan_error(config, path, reason, *, fast=True):
    """Persist a failed user command as a scan record, never as clean evidence."""
    from . import mvp
    row = {"scan_id": "SCAN-" + uuid.uuid4().hex[:16], "path": str(path), "case_id": None,
           "scanned_at": mvp._now(), "source": "USER_COMMAND", "scan_mode": "FAST_T0" if fast else "FULL_V5", "policy": None,
           "overall_status": "SCAN_ERROR", "effective_action": None, "detector_verdict": None,
           "agent_proposed_action": None, "error": reason, "t0_missing": []}
    mvp._write_new(mvp._dir(config, "scans") / (row["scan_id"] + ".json"), row)
    return row


def folder_manifest(folder, limit):
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("FILE_LIMIT_OUT_OF_RANGE")
    root = snapshot(folder, "FOLDER")
    entries = []
    # Bound discovery as well as execution; refusal is explicit, not a claim
    # that an arbitrarily large directory was fully enumerated.
    for entry in Path(folder).iterdir():
        entries.append(entry)
        if len(entries) > 10000:
            raise ValueError("FOLDER_EXCEEDS_10000_ITEMS")
    eligible, skipped = [], 0
    for entry in sorted(entries):
        if entry.suffix.lower() not in (".exe", ".dll") or not entry.is_file() or entry.is_symlink():
            skipped += 1
        else:
            # Identity is rechecked before each scan, not sent to the model.
            eligible.append(str(entry))
    selected = [snapshot(p, "FILE") for p in eligible[:limit]]
    revalidate(root)
    return selected, {"discovered": len(entries), "eligible": len(eligible), "skipped_unsupported": skipped,
                      "skipped_limit": max(0, len(eligible) - limit), "planned": len(selected),
                      "processed": 0, "failed": 0, "pending": len(selected)}


def scan_folder(config, folder, *, max_files=50, fast=False, lab_root=None, use_cache=False):
    from . import mvp
    manifest, counts = folder_manifest(folder, max_files)
    rows = []
    for selected in manifest:
        try:
            row = scan_one(config, revalidate(selected), fast=fast, lab_root=lab_root, use_cache=use_cache)
        except Exception as exc:
            row = record_scan_error(config, selected["path"], type(exc).__name__, fast=fast)
        rows.append(row)
        counts["processed"] += 1
        counts["pending"] -= 1
        counts["failed"] += row.get("overall_status") not in ("COMPLETED", "NOT_ANALYZED_TOO_LARGE")
    return {"folder": str(folder), "n_files": len(manifest), "ranked": mvp.rank(rows), "counts": counts}
