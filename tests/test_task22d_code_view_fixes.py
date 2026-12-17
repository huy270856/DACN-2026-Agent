"""TASK 22D: code view scratch labelled at creation (no WRITE_OWNER needed) and plain text for a missing source."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from investigation_v4 import code_view_adapter as A
from orchestrator.execution_control import remove_generated_tree

ICACLS = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "icacls.exe")


def _user_sid() -> str:
    out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, check=True).stdout
    return out.strip().split(",")[-1].strip('"')


@unittest.skipUnless(os.name == "nt", "Windows integrity levels")
class ScratchWithoutWriteOwnerTests(unittest.TestCase):
    """The 2026-12-17 failure: the parent grants the user Modify only (no WRITE_OWNER). icacls relabel fails there;
    a folder created with the label in its security descriptor works, and the Low child is still contained."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="t22d-")
        self.parent = Path(self.tmp.name) / "modify_only"
        self.parent.mkdir()
        subprocess.run([ICACLS, str(self.parent), "/inheritance:r", "/grant:r", f"*{_user_sid()}:(OI)(CI)M"],
                       capture_output=True, check=True)

    def tearDown(self):
        subprocess.run([ICACLS, str(self.parent), "/reset", "/T", "/C", "/Q"], capture_output=True)
        self.tmp.cleanup()

    def test_icacls_relabel_needs_write_owner(self):
        from investigation_v4 import low_integrity as LI
        folder = self.parent / "old_way"
        folder.mkdir()
        with self.assertRaises(OSError):
            LI.label_low(folder)

    def test_created_low_and_child_contained(self):
        from investigation_v4 import low_integrity as LI
        from orchestrator.execution_control import WindowsJob
        scratch, medium = self.parent / "scratch", self.parent / "medium"
        LI.create_low_dir(scratch)
        medium.mkdir()
        acl = subprocess.run([ICACLS, str(scratch)], capture_output=True, text=True).stdout
        self.assertIn("Low Mandatory Level:(OI)(CI)(NW)", acl)
        (scratch / "home").mkdir()   # subfolders inherit the label (the adapter creates home/appdata/tmp)
        self.assertIn("Low Mandatory Level:(I)(OI)(CI)(NW)",
                      subprocess.run([ICACLS, str(scratch / "home")], capture_output=True, text=True).stdout)
        py = str(Path(getattr(sys, "_base_executable", sys.executable)).resolve())
        code = ("import sys\nfrom pathlib import Path\n"
                "try:\n    Path(sys.argv[1], 'escaped.txt').write_text('x')\n    sys.exit(5)\n"
                "except PermissionError:\n    pass\n"
                "Path(sys.argv[2], 'home', 'ok.txt').write_text('y')\n")
        job = WindowsJob()
        p = LI.LowProcess([py, "-I", "-c", code, str(medium), str(scratch)],
                          env={"SystemRoot": os.environ.get("SystemRoot", "C:\\Windows")}, cwd=scratch, job=job)
        try:
            p.stdin.close()
            self.assertEqual(p.wait(30), 0)
        finally:
            p.kill(); job.cleanup(); job.close(); p.close()
        self.assertTrue((scratch / "home" / "ok.txt").exists())
        self.assertFalse((medium / "escaped.txt").exists())
        self.assertTrue(remove_generated_tree(scratch))

    def test_existing_folder_is_refused(self):
        from investigation_v4 import low_integrity as LI
        (self.parent / "scratch").mkdir()
        with self.assertRaises(OSError):
            LI.create_low_dir(self.parent / "scratch")


class AdapterUsesLabelAtCreationTests(unittest.TestCase):
    def test_adapter_creates_scratch_with_create_low_dir(self):
        from investigation_v4 import low_integrity as LI
        with tempfile.TemporaryDirectory(prefix="t22d-") as d:
            d = Path(d)
            target = d / "target.bin"
            target.write_bytes(b"MZ" + b"\0" * 126)
            tools = d / "tools.json"
            tools.write_text(json.dumps({"rea_version": "x", "ghidra_version": "y"}), encoding="utf-8")
            seen = []

            def fake_create(folder):
                seen.append(Path(folder))
                raise A.ReaError("STOP_HERE")
            with patch.object(LI, "create_low_dir", side_effect=fake_create), \
                    patch.object(LI, "label_low", side_effect=AssertionError("icacls relabel must not be used")):
                out = A.run(tools, target, dict(A.ARGS))
            self.assertEqual(seen, [d / "scratch"])
            self.assertEqual((out["status"], out["error_code"]), ("PROVIDER_ERROR", "STOP_HERE"))


class PlainMissingSourceTextTests(unittest.TestCase):
    def test_missing_source_is_plain_and_code_kept(self):
        from dacn.web import api
        st = {"state": "FAILED", "error": "RUNNING: TARGET_IDENTITY_UNAVAILABLE", "text": "x"}
        api._code_view_plain_error(st, r"C:\definitely\missing\ping.exe")
        self.assertEqual(st["text"], api.CODE_VIEW_TARGET_GONE_VI)
        self.assertIn("đã bị xóa hoặc di chuyển", st["text"])
        self.assertIsNone(st["error"])
        self.assertEqual(st["reason_code"], "RUNNING: TARGET_IDENTITY_UNAVAILABLE")

    def test_present_but_unreadable_is_not_called_deleted(self):
        from dacn.web import api
        with tempfile.NamedTemporaryFile(delete=False) as f:
            path = f.name
        try:
            st = {"state": "FAILED", "error": "RUNNING: TARGET_IDENTITY_UNAVAILABLE"}
            api._code_view_plain_error(st, path)
            self.assertEqual(st["text"], api.CODE_VIEW_TARGET_UNREADABLE_VI)
        finally:
            os.unlink(path)

    def test_other_failures_unchanged(self):
        from dacn.web import api
        for st in ({"state": "FAILED", "error": "FAILED: provider_failed", "text": "t"},
                   {"state": "TIMEOUT", "error": "TARGET_IDENTITY_UNAVAILABLE", "text": "t"}):
            before = dict(st)
            api._code_view_plain_error(st, r"C:\missing.exe")
            self.assertEqual(st, before)


if __name__ == "__main__":
    unittest.main()
