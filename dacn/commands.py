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


# TASK 15C: live quarantine commands for the dashboard. The web layer never imports dacn.mvp, D8 or Node C writers;
# it calls these. Approval subject = the OS account running the dashboard (LocalOsAuthenticator inside mvp).
class QuarantineRefused(ValueError):
    pass


NATIVE_CONFIRM_TIMEOUT_MS = 60_000


def native_confirm(text: str) -> bool:
    """Native Windows Yes/No box on the interactive desktop of the account running the dashboard (review M1).
    Default button is No; no answer within 60 s = No. A program without a dialog cannot answer it.
    Limit: another process of the SAME user can still automate the dialog (no UIPI boundary between them)."""
    import ctypes
    if not hasattr(ctypes, "windll"):
        return False
    flags = 0x4 | 0x30 | 0x100 | 0x10000 | 0x40000   # YESNO | ICONWARNING | DEFBUTTON2 | SETFOREGROUND | TOPMOST
    box = ctypes.windll.user32.MessageBoxTimeoutW
    box.argtypes = (ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_ushort, ctypes.c_uint)
    box.restype = ctypes.c_int
    return box(None, text, "DACN - xác nhận thay đổi thật", flags, 0, NATIVE_CONFIRM_TIMEOUT_MS) == 6   # IDYES


def quarantine_request(config, case_id):
    from . import mvp
    try:
        return mvp.request_quarantine(config, case_id, requester="USER")
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def quarantine_confirm(config, request_id, confirm, confirmer=None):
    from . import mvp
    try:
        return mvp.approve(config, request_id, confirm=confirm, mode="live", confirmer=confirmer or native_confirm)
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def quarantine_restore(config, request_id, confirm, confirmer=None):
    from . import mvp
    try:
        return mvp.rollback(config, request_id, confirm=confirm, confirmer=confirmer or native_confirm)
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def quarantine_delete(config, request_id):
    """TASK 20 "Xóa vĩnh viễn": no native dialog (deleting the quarantined copy removes risk); the dashboard asks
    in its own modal. Restore keeps D8 + the native confirmation."""
    from . import mvp
    try:
        return mvp.purge_quarantine(config, request_id, requester="USER")
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def quarantine_retention(config):
    from . import mvp
    try:
        return mvp.get_retention(config)
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def set_quarantine_retention(config, days):
    from . import mvp
    try:
        return mvp.set_retention(config, days)
    except mvp.MvpError as exc:
        raise QuarantineRefused(str(exc)) from exc


def purge_expired_quarantine(config, now=None):
    from . import mvp
    return mvp.purge_expired(config, now=now)


def journal_retention_run(config, out):
    """Report skipped / failed auto purge items in the append-only journal (the web layer never writes files)."""
    from . import mvp
    mvp._journal(config, {"op": "retention_run", "requester": mvp.RETENTION_REQUESTER, "days": out["days"],
                          "purged": len(out["purged"]), "skipped": out["skipped"], "errors": out["errors"]})


def detector_note(pred):
    """TASK 16: trusted false-alarm note for an EMBER2024 verdict (read-only text; web reaches it only through here)."""
    from dacn.investigation import detector_note as _note
    return _note(pred)


class DeleteRefused(ValueError):
    """TASK 18A: the whole delete request was refused (bad ids or an unsafe path)."""


def delete_scans(config, scan_ids=None, *, all=False, busy_cases=()):
    from . import mvp
    try:
        return mvp.delete_scans(config, scan_ids, all=all, busy_cases=busy_cases)
    except mvp.MvpError as exc:
        raise DeleteRefused(str(exc)) from exc


def clear_finished_jobs(config):
    from . import mvp
    return mvp.clear_finished_jobs(config)


def code_view_run(config, case_id):
    """TASK 22: static code view ("Xem sâu") of one case through D1-D9; returns the final status row."""
    from investigation_v4 import code_view_tool
    return code_view_tool.run(config, case_id)


def code_view_status(config, case_id):
    from investigation_v4 import code_view_tool
    return code_view_tool.read_status(config, case_id)


def file_chat(config):
    """TASK 28: the research chat about one scanned file. Off until the user turns it on; one process per question."""
    from dacn.file_chat.jobs import FileChat
    return FileChat(config)


def file_chat_refused():
    from dacn.file_chat.jobs import ChatRefused
    return ChatRefused


def code_view_committed(state):
    from investigation_v4 import code_view_tool
    return code_view_tool.committed_view(state)
