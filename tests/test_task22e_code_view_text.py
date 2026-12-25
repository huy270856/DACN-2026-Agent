"""TASK 22E: "Xem sâu" texts for 0 candidates, files without machine code, and a failed latest run."""
import json
import os
from pathlib import Path
import struct
import unittest

from d0.validate import validate
from investigation_v4 import code_view_adapter as A
from investigation_v4 import code_view_tool as CV

ROOT = Path(__file__).resolve().parents[1]
CODE_JS = (ROOT / "webui/js/pages/code.js").read_text(encoding="utf-8")


def pe(flags):
    """A minimal PE header with one section header per entry of `flags` (characteristics)."""
    pe_off, opt = 0x80, 0xF0
    data = bytearray(pe_off + 24 + opt + 40 * len(flags))
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, pe_off)
    data[pe_off:pe_off + 4] = b"PE\0\0"
    struct.pack_into("<HH", data, pe_off + 4, 0x8664, len(flags))
    struct.pack_into("<H", data, pe_off + 20, opt)
    for i, f in enumerate(flags):
        struct.pack_into("<I", data, pe_off + 24 + opt + 40 * i + 36, f)
    return bytes(data)


class CodeSectionsTests(unittest.TestCase):
    def test_counts_code_and_execute_sections(self):
        text, rdata, rsrc, exec_only = 0x60000020, 0x40000040, 0x40000040, 0x20000000
        self.assertEqual(A.code_sections(pe([text, rdata, rsrc])), 1)
        self.assertEqual(A.code_sections(pe([exec_only, text])), 2)
        self.assertEqual(A.code_sections(pe([rdata, rsrc])), 0)          # resource-only DLL

    def test_unreadable_table_is_none(self):
        self.assertIsNone(A.code_sections(b"MZ" + b"\0" * 100))
        self.assertIsNone(A.code_sections(pe([0x60000020])[:-20]))      # section table cut short
        bad = bytearray(pe([0x60000020]))
        struct.pack_into("<H", bad, 0x80 + 6, 97)                          # implausible section count
        self.assertIsNone(A.code_sections(bytes(bad)))
        self.assertIsNone(A.code_sections(pe([])))                        # no section headers: unknown (review L1)

    def test_real_system_files(self):
        sysdir = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
        for name in ("notepad.exe", "whoami.exe"):
            f = sysdir / name
            if f.is_file():
                self.assertGreaterEqual(A.code_sections(f.read_bytes()), 1)

    def test_contract_v2(self):
        self.assertEqual((A.SCHEMA, CV.OUTPUT_SCHEMA, CV.VERSION), ("code-view-output-v2", "code-view-output-v2", "0.2.0"))
        schema = json.loads((ROOT / "d0/schemas/code-view-output-v2.schema.json").read_text(encoding="utf-8"))
        self.assertIn("code_sections", schema["required"])
        self.assertTrue((ROOT / "d0/schemas/code-view-output-v1.schema.json").is_file())   # old records stay readable


class DtoTests(unittest.TestCase):
    def test_code_sections_passed_only_when_valid(self):
        from dacn.web import api
        self.assertEqual(api._code_view_dto({"code_sections": 0})["code_sections"], 0)
        self.assertEqual(api._code_view_dto({"code_sections": 3})["code_sections"], 3)
        for bad in ({}, {"code_sections": None}, {"code_sections": True}, {"code_sections": -1}, {"code_sections": "0"}):
            self.assertIsNone(api._code_view_dto(bad)["code_sections"])


class FailedReasonTests(unittest.TestCase):
    def check(self, code, phrase):
        from dacn.web import api
        st = {"state": "FAILED", "error": code, "text": "x"}
        api._code_view_plain_error(st, r"C:\whatever.exe")
        self.assertTrue(st["text"].startswith("Lần Xem sâu trước bị lỗi ("), st["text"])
        self.assertIn(phrase, st["text"])
        self.assertIn("Xem sâu lại", st["text"])
        self.assertIsNone(st["error"])
        self.assertEqual(st["reason_code"], code or None)  # the code is kept, only the text is plain

    def test_reasons(self):
        self.check("resource_constraint", "không đủ bộ nhớ")
        self.check("FAILED: provider_failed", "REA/Ghidra")
        self.check("execution_failure", "REA/Ghidra")
        self.check("RUNNING: TARGET_CHANGED", "bị sửa sau lần quét")
        self.check("Bị gián đoạn: dashboard đã tắt khi đang xem sâu.", "dashboard đã tắt")
        self.check("", "REA/Ghidra")


class PageTextTests(unittest.TestCase):
    def test_zero_candidates_text_has_no_function_count(self):
        self.assertNotIn("đã xét ${v.candidates_total} hàm", CODE_JS)
        self.assertIn("Ghidra đã đọc xong mã của file nhưng không thấy hàm nào", CODE_JS)
        self.assertIn("Điều này không chứng minh file an toàn.", CODE_JS)

    def test_no_machine_code_text(self):
        self.assertIn("v.code_sections === 0", CODE_JS)
        self.assertIn("File này không chứa mã máy (chỉ chứa tài nguyên như ngôn ngữ, hình ảnh), nên không có hàm để đọc.",
                      CODE_JS)

    def test_failed_run_texts(self):
        self.assertIn('st.state === "FAILED" ? "Xem sâu lại"', CODE_JS)
        self.assertIn("Bên dưới là kết quả của lần Xem sâu thành công trước đó.", CODE_JS)


if __name__ == "__main__":
    unittest.main()
