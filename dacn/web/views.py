"""TASK 12 K2: pure mappings from stored records / v5 reports to plain Vietnamese views. No I/O."""
from __future__ import annotations

import json
import re
import unicodedata
from typing import Any, Dict, List, Optional

import dacn.investigation_reports as _ir
from . import explain_vi as X

INV_STATE_VI = {
    "NONE": "Chưa",
    "QUEUED": "Đang chờ",
    "RUNNING": "Đang điều tra",
    "STOPPING": "Đang dừng",
    "DONE": "Đã điều tra",
    "FLAGGED": "Cần xem lại",
    "FAILED": "Điều tra thất bại",
    "CANCELLED": "Đã hủy",
}
FAILURE_SUMMARY_VI = {
    "TIMEOUT": "Quá thời gian xử lý",
    "OLLAMA": "Lỗi kết nối hoặc phản hồi từ Ollama",
    "VALIDATION": "Lỗi định dạng hoặc cắt ngắn phản hồi AI",
    "RUNTIME": "Lỗi trong quá trình chạy",
}
NOTABLE_CODES = frozenset(c for c, v in X.TEXT.items() if v[2] == X.NOTABLE)

ATTENTION, NO_ALERT, ERROR, TOO_LARGE = "ATTENTION", "NO_ALERT", "ERROR", "TOO_LARGE"
STATUS_VI = {ATTENTION: "Cần chú ý", NO_ALERT: "Chưa thấy cảnh báo", ERROR: "Lỗi quét",
             TOO_LARGE: "Chưa phân tích: file lớn hơn 8 MiB"}
TOO_LARGE_STATUSES = ("NOT_ANALYZED_TOO_LARGE",)   # TASK 13A-1 (1c), scan record overall_status / triage_status
ACTION_VI = {"BLOCK_EXECUTION_PROPOSED": "Đề xuất chặn file này", "QUARANTINE_PROPOSED": "Đề xuất cách ly file này",
             "MANUAL_REVIEW": "Cần người xem lại", "MONITOR": "Chỉ cần theo dõi",
             "ALLOW": "Không thấy lý do phải chặn"}
REVIEW_ACTIONS = ("BLOCK_EXECUTION_PROPOSED", "QUARANTINE_PROPOSED", "MANUAL_REVIEW")
LABEL_VI = {"SUSPICIOUS": "Đáng ngờ", "COMMON_IN_BENIGN": "Hay gặp ở phần mềm bình thường",
            "BENIGN_EXPLANATION": "Nghiêng về phần mềm bình thường", "IRRELEVANT": "Không nói lên điều gì",
            "NO_CONSENSUS": "AI không thống nhất được"}
GROUP_VI = {"STRUCTURE": "Cấu trúc file", "IMPORTS": "Chức năng Windows mà file khai báo",
            "STRINGS": "Chữ nằm trong file", "SIGNATURE_PUBLISHER": "Chữ ký và nhà phát hành",
            "LOCATION_CONTEXT": "Vị trí và nguồn gốc file"}
UNRESOLVED_VI = {"NOT_STATIC_DETERMINABLE": "quét tĩnh không trả lời được", "NOT_COVERED": "chưa được xem",
                 "INSUFFICIENT_EVIDENCE": "chưa đủ bằng chứng"}
FINDING_VI = {"KEPT": "Có dẫn nguồn. Hệ thống không kiểm được câu này đúng hay sai.",
              "BAD_SOURCE": "Không dẫn nguồn, hoặc dẫn nguồn mà AI chưa từng xem.",
              "REJECTED": "Bị loại: AI nói \"không có\" mà không chỉ ra phạm vi đã xem."}


# TASK 12D: decided by Unicode category, not a hand list: control, format (bidi, zero-width, tags), private use,
# surrogates, line/paragraph separators, plus characters that render as blank although they are letters.
_HIDDEN_CATS = {"Cc", "Cf", "Co", "Cs", "Cn", "Zl", "Zp"}
_BLANK_LETTERS = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x180E, 0x2800}


def _hidden(ch: str) -> bool:
    return unicodedata.category(ch) in _HIDDEN_CATS or ord(ch) in _BLANK_LETTERS or (ch.isspace() and ch != " ")


def clean(v: Any, limit: int = 400) -> Optional[str]:
    """Untrusted text -> one visible line. Control / bidi / zero-width characters are shown as \\uXXXX."""
    if v is None:
        return None
    s = str(v)
    cut = len(s) > limit
    return "".join(f"\\u{ord(c):04x}" if _hidden(c) else c for c in s[:limit]) + ("…" if cut else "")


def as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def as_list(v: Any) -> list:
    return v if isinstance(v, list) else []


_d, _l = as_dict, as_list


def mode_of(r: Dict[str, Any]) -> str:
    return "FAST" if r.get("scan_mode") == "FAST_T0" else "FULL"   # records before TASK 12 have no scan_mode


def status_of(r: Dict[str, Any]) -> str:
    """Never NO_ALERT without a benign detector result and a completed decision."""
    if r.get("overall_status") in TOO_LARGE_STATUSES or r.get("triage_status") in TOO_LARGE_STATUSES:
        return TOO_LARGE   # TASK 13A-1: no analyzer ran; neither an error nor "no alert"
    label, action = r.get("detector_verdict"), r.get("effective_action")
    if label not in ("benign", "malicious") or action not in ACTION_VI:
        return ERROR
    if label == "malicious" or action in REVIEW_ACTIONS:
        return ATTENTION
    if mode_of(r) == "FAST" and r.get("triage_status") != "NO_ALERT":
        return ERROR
    return NO_ALERT


AI_INFRA_FAILURES = ("OLLAMA", "TIMEOUT")   # the AI could not run/answer; not a rejected AI output
AI_DOWN_TEXT = "AI chưa chạy được — bộ phát hiện: không cảnh báo"


def ai_did_not_run(r: Dict[str, Any], status: str, failure_kind: Optional[str]) -> bool:
    """TASK 15B E-04b: display-only. A benign FULL scan held at MANUAL_REVIEW only because the AI step could not
    run keeps the fail-closed ATTENTION status, but must not read like a verdict about the file."""
    return (status == ATTENTION and r.get("detector_verdict") == "benign"
            and r.get("overall_status") == "INVESTIGATION_INCOMPLETE" and r.get("effective_action") == "MANUAL_REVIEW"
            and failure_kind in AI_INFRA_FAILURES)


def ai_down_conclusion():
    return ("AI chưa chạy được nên chưa có nhận xét của AI. Bộ phát hiện không thấy file này giống mã độc.",
            "Hệ thống vẫn để mức Cần người xem lại vì thiếu bước AI. Hãy bật Ollama rồi bấm \"Nhờ AI điều tra\". "
            "Kết quả này không chứng minh file an toàn.")


def conclusion(r: Dict[str, Any], status: str, codes=()):
    if status == TOO_LARGE:
        return ("File lớn hơn 8 MiB nên hệ thống chưa phân tích nội dung.",
                "Hệ thống mới chỉ ghi nhận file và mã SHA-256 của nó. Chưa có kết luận nào về file, nên đừng coi là "
                "file không có vấn đề. Nếu không rõ file từ đâu ra, hãy hỏi người phụ trách máy trước khi mở.")
    if status == ERROR and "file_open_for_writing" in str(r.get("error") or ""):
        return ("File đang được chương trình khác ghi, nên hệ thống chưa quét.",
                "Chờ file chép hoặc tải xong rồi quét lại. Chưa có kết luận nào về file này.")
    if status == ERROR and "memory_limit" in str(r.get("error") or "").lower():
        return ("Hệ thống chưa quét xong file này vì bước kiểm tra cần nhiều bộ nhớ hơn mức cho phép.",
                "Hệ thống đã dừng bước kiểm tra đó để giữ máy an toàn. Chưa có kết luận nào về file, nên đừng coi là "
                "file không có vấn đề. Hãy hỏi người phụ trách máy trước khi mở file.")
    if status == ERROR:
        return ("Hệ thống chưa quét được file này.",
                "Chưa có kết luận nào về file, nên đừng coi là file không có vấn đề. Hãy quét lại. Nếu vẫn lỗi, "
                "xem phần chi tiết kỹ thuật.")
    if r.get("detector_verdict") == "malicious":
        return ("Bộ phát hiện thấy file này giống mã độc.",
                "Đừng mở file. Hãy nhớ lại bạn lấy file ở đâu, rồi nhờ AI điều tra hoặc hỏi người phụ trách máy.")
    if status == ATTENTION:
        extra = " và có đề xuất chặn" if r.get("effective_action") in REVIEW_ACTIONS[:2] else ""
        return (f"Bộ phát hiện không cảnh báo, nhưng bước điều tra bằng AI cần người xem lại{extra}.",
                "Hãy kiểm tra file có đúng là thứ bạn cài hoặc tải về không trước khi mở.")
    if NOTABLE_CODES & set(codes):   # status still follows the detector; only the advice changes
        return ("Bộ phát hiện không thấy file này giống mã độc, nhưng có dấu hiệu cần để ý.",
                "Hãy đọc các dấu hiệu bên dưới, chắc chắn bạn biết file từ đâu ra và cân nhắc điều tra thêm bằng AI "
                "trước khi mở. Kết quả này không chứng minh file an toàn.")
    return ("Bộ phát hiện không thấy file này giống mã độc.",
            "Bạn chưa cần làm gì. Kết quả này không chứng minh file an toàn. Nếu không rõ file từ đâu ra thì vẫn "
            "nên cẩn thận.")


def technical(r: Dict[str, Any], state: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows = [("Đường dẫn", r.get("path")), ("Mã lần quét", r["scan_id"]),
            ("Chế độ quét", r.get("scan_mode") or "FULL_V5 (bản ghi cũ)"), ("Policy", r.get("policy")),
            ("Trạng thái xử lý", r.get("overall_status")), ("Lỗi", r.get("error")),
            ("Thời gian quét (giây)", r.get("latency_s")), ("Mã hồ sơ (case)", r.get("case_id")),
            ("Nhãn của bộ phát hiện", r.get("detector_verdict"))]
    if state:
        pred = _d(X.latest(state, "static.pe_malware_prediction"))
        ver = _d(_d(X.latest(state, "static.version_info")).get("fields"))
        sig = _d(X.latest(state, "static.signature"))
        rows += [("Revision của hồ sơ", state.get("revision")),
                 ("SHA-256", _d(_d(state.get("target_ref")).get("verified_digest")).get("value")),
                 ("Bộ phát hiện", _detector_name(pred)),
                 ("Lưu ý về báo nhầm", inv_detector_note(pred)),
                 ("Điểm thô LightGBM (không phải xác suất)", pred.get("raw_score")),
                 ("Ngưỡng đã khóa", pred.get("threshold")),
                 ("Chữ ký", sig.get("status")), ("Người ký", sig.get("signer")),
                 ("Tên công ty (file tự khai)", ver.get("CompanyName")),
                 ("Tên sản phẩm (file tự khai)", ver.get("ProductName")),
                 ("Tên gốc (file tự khai)", ver.get("OriginalFilename"))]
        rows += [(f"Luật {_d(f).get('rule_id')}", json.dumps(_d(f).get("observed"), ensure_ascii=False))
                 for f in _l(_d(X.latest(state, "static.pe_structure")).get("facts"))]
    return [{"label": clean(k, 80), "value": clean(v, 1000)} for k, v in rows if v is not None]


def inv_detector_note(pred: Dict[str, Any]) -> Optional[str]:
    from dacn.commands import detector_note
    return detector_note(pred)


def _detector_name(pred: Dict[str, Any]) -> Optional[str]:
    """TASK 16: static-prediction-v2 names its detector; a v1 payload (cases before TASK 16) is the EMBER2018 model."""
    if not pred:
        return None
    if pred.get("detector") == "ember2024":
        return "EMBER2024 (model chính thức EMBER2024_PE)"
    return "EMBER2018 (model của nhóm, bản trước TASK 16)"


def _source(lit: Dict[str, Any], rule: Optional[str]) -> Dict[str, Any]:
    """Evidence a model statement points to: our own sentence for rule facts, else the literal as untrusted text."""
    if isinstance(rule, str) and rule in X.TEXT:
        return {"text": X.TEXT[rule][3], "untrusted": False}
    if lit.get("flag") == "NAME_MASQUERADE":
        return {"text": X.TEXT["LOC_MASQUERADE"][3], "untrusted": False}
    if lit.get("kind") == "imports_summary":
        return {"text": f"File khai báo {clean(lit.get('total_entries'), 12)} chức năng từ {clean(lit.get('dll_count'), 12)} "
                        "thư viện.", "untrusted": False}
    parts = [str(lit[k]) for k in _SOURCE_KEYS if lit.get(k) not in (None, "")]
    return {"text": clean(" | ".join(parts) or json.dumps(lit, ensure_ascii=False), 240), "untrusted": True}


_SOURCE_KEYS = ("literal", "value", "status", "signer", "CompanyName", "ProductName", "OriginalFilename",
                "location_bucket", "file_name", "zone")


def _findings(r, final, ver, absence) -> List[Dict[str, Any]]:
    dropped = set(map(str, _l(r.get("rendered_dropped_statements")) + _l(absence.get("free_text_absence_rejected"))))
    bad = {str(_d(f).get("where")) for f in _l(ver.get("finding_flags"))}
    src: Dict[str, list] = {}
    for s in map(_d, _l(ver.get("resolved_sources"))):
        src.setdefault(str(s.get("cited_in")), []).append(
            _source({"literal": s.get("literal") or s.get("evidence_id")}, s.get("rule_id")))
    out = []
    for i, f in enumerate(map(_d, _l(final.get("findings")))):
        where, text = f"findings[{i}]", str(f.get("statement"))
        status = "REJECTED" if text in dropped else "BAD_SOURCE" if where in bad else "KEPT"
        out.append({"text": clean(text, 800), "status": status, "status_text": FINDING_VI[status],
                    "sources": src.get(where, [])[:6]})
    return out


def _groups(r) -> List[Dict[str, Any]]:
    out = []
    for name, g in _d(_d(r.get("group_judgments")).get("groups")).items():
        g = _d(g)
        c, lits, judged = _d(g.get("consensus")), _d(g.get("literals")), g.get("status") == "JUDGED"
        text = LABEL_VI.get(c.get("label"), "Không rõ") if judged else \
            "Không có dữ liệu" if g.get("status") == "NO_DATA" else "AI không đánh giá được"
        out.append({"name": GROUP_VI.get(name, clean(name)), "label": clean(c.get("label")) if judged else None,
                    "label_text": text, "agree": c.get("agree") if judged else None,
                    "votes": c.get("k") if judged else None,
                    "sources": [_source(_d(lits.get(h)), _d(lits.get(h)).get("rule")) for h in _l(c.get("refs"))][:6]
                    if judged else []})
    return out


def _check_text(blocking, advisory) -> str:
    """Step 5, only from effective_recommendation.flag_classes (v5-flag-classes-1)."""
    if blocking:
        return f"Bài viết của AI có {len(blocking)} lỗi, nên bắt buộc phải có người xem lại."
    return "Không có lỗi nào bắt buộc phải xem lại." + (
        f" Có {len(advisory)} lưu ý nhỏ, loại không bắt buộc xem lại." if advisory else "")


def _why(action, proposed, blocking, rec) -> str:
    """Step 6 reason, only from action, agent_proposed_action, flag_classes and grounded_suspicious_groups."""
    if action in ("MONITOR", "ALLOW") or action not in ACTION_VI:
        return ""
    if blocking and proposed == action:
        return "AI cũng đề xuất như vậy, và bước kiểm lại thấy lỗi nên dù sao cũng cần người xem lại."
    if blocking:
        return "Đề xuất này đến từ lỗi ở bước kiểm lại."
    groups = [GROUP_VI.get(g, clean(g)).lower() for g in _l(rec.get("grounded_suspicious_groups")) if isinstance(g, str)]
    where = f" AI thấy đáng ngờ và có dẫn chứng ở: {', '.join(groups)}." if groups else ""
    if proposed == action:
        return "Đề xuất này đến từ AI và được quy tắc hệ thống giữ nguyên." + where
    return f"Quy tắc hệ thống đổi đề xuất của AI ({ACTION_VI.get(proposed, 'không hợp lệ').lower()})." + where


def report_view(stem: str, created_at: str, r: Dict[str, Any]) -> Dict[str, Any]:
    """v5 report -> plain view. Model text stays verbatim; the UI marks it as a draft that can be wrong."""
    final, ver, rec = _d(r.get("final")), _d(r.get("verification")), _d(r.get("effective_recommendation"))
    absence = _d(ver.get("absence_claims"))
    findings, groups = _findings(r, final, ver, absence), _groups(r)
    queries = sum(_d(t).get("stage") == "ACTION" and _d(t).get("action") in
                  ("QUERY_IMPORTS", "QUERY_STRINGS", "LIST_IMPORT_INDEX") for t in _l(r.get("turns")))
    col = _l(r.get("trusted_collection"))
    ok = sum(_d(c).get("outcome") == "SUCCESS" for c in col)
    fc = _d(rec.get("flag_classes"))
    info = _ir.report_outcome(r)
    has_final = info["has_final"]
    inv_state = info["state"]
    failure_raw = info["failure"]
    failure_clean = clean(failure_raw, 600) if failure_raw else None
    failure_kind = info["failure_kind"]
    failure_summary = FAILURE_SUMMARY_VI.get(failure_kind) if failure_kind else None
    blocking = info["blocking"]
    advisory = _l(fc.get("advisory"))
    action, proposed = rec.get("action"), rec.get("agent_proposed_action")
    clean_draft = inv_state in ("DONE", "FLAGGED")
    if clean_draft:
        step4 = f"AI viết {len(findings)} nhận xét."
        step5 = _check_text(blocking, advisory)
        step6 = (ACTION_VI.get(action, "Không rõ") + ". " + _why(action, proposed, blocking, rec)).strip()
    else:
        step4 = {
            "TIMEOUT": "AI không kịp viết kết luận do quá thời gian chờ.",
            "OLLAMA": "AI không viết được kết luận do lỗi kết nối hoặc phản hồi từ Ollama.",
            "VALIDATION": "AI không viết được kết luận hợp lệ đúng định dạng yêu cầu (hoặc bị cắt ngắn).",
        }.get(failure_kind, "AI không viết được kết luận hợp lệ do gặp lỗi khi chạy.")
        step5 = (
            "Không tạo được bài viết hợp lệ từ AI (lỗi kiểm tra định dạng hoặc phản hồi bị cắt ngắn), nên hệ thống giữ nguyên mức Cần người xem lại (fail-closed)."
            if failure_kind == "VALIDATION"
            else "Chưa kiểm tra bài viết của AI vì quá trình chạy bị gián đoạn trước khi AI tạo được kết luận hợp lệ. Hệ thống giữ mức Cần người xem lại (fail-closed)."
        )
        step6 = (ACTION_VI.get(action, "Không rõ") + ". AI chưa tạo được kết luận hợp lệ nên hệ thống giữ mức Cần người xem lại (fail-closed).").strip()
    steps = [
        ("Thu thập bằng chứng", f"{ok}/{len(col)} công cụ đọc file chạy xong. File chỉ được đọc, không bao giờ được chạy."),
        ("AI tra cứu thêm", f"AI đọc thêm bằng chứng đã lưu {queries} lần." if queries
         else "AI không tra cứu thêm, chỉ dùng phần tóm tắt."),
        ("AI đánh giá từng nhóm dấu hiệu", "Mỗi nhóm được hỏi nhiều lần rồi lấy ý kiến đa số." if groups
         else "AI chưa đánh giá được nhóm nào."),
        ("AI viết nhận xét", step4),
        ("Hệ thống kiểm lại", step5),
        ("Hệ thống ra đề xuất", step6)]
    return {"id": stem, "case_id": r["case_id"], "created_at": created_at, "contract": clean(r.get("schema_version")),
            "completed": clean_draft, "investigation_state": inv_state, "status_text": INV_STATE_VI[inv_state],
            "failure": failure_clean, "failure_kind": failure_kind, "failure_summary": failure_summary,
            "action": clean(action), "action_text": ACTION_VI.get(action, "Không rõ"),
            "needs_review": action not in ("MONITOR", "ALLOW"), "policy": clean(rec.get("policy")),
            "agent_proposed_text": ACTION_VI.get(proposed, "AI không có đề xuất hợp lệ"),
            "changed_by_policy": proposed != action,
            "steps": [{"title": t, "text": x} for t, x in steps], "groups": groups, "findings": findings,
            "absences": [clean(_d(a).get("api_or_prefix"), 160) for a in _l(absence.get("accepted"))],
            "unresolved": [{"text": clean(_d(u).get("topic")), "reason": UNRESOLVED_VI.get(_d(u).get("reason"), "chưa rõ")}
                           for u in _l(final.get("unresolved"))],
            "derivation": [clean(x, 600) for x in _l(rec.get("derivation"))],
            "duration_s": round(float(r.get("total_latency_s") or 0), 1)}
