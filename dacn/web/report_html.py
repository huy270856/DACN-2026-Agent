"""Offline HTML export of one file view (no script, no external resource). Every value is escaped."""
from __future__ import annotations

from datetime import datetime
from html import escape
from typing import Any, Dict

STYLE = ("body{font:15px/1.6 'Segoe UI Variable','Segoe UI',system-ui,sans-serif;max-width:860px;margin:0 auto;padding:0 24px 40px;"
         "color:#111827;background:#f4f6fa}body>h1:first-of-type{margin:0 -24px 24px;padding:28px 24px 20px;background:#0f172a;"
         "color:#e6ebf2;border-bottom:4px solid #6ea8fe}h1{font-size:24px;font-weight:650;overflow-wrap:anywhere}"
         "h2{font-size:18px;font-weight:600;margin-top:28px;padding-bottom:6px;border-bottom:1px solid #d5dce6}"
         ".box{border:1px solid #d5dce6;border-radius:10px;padding:14px 18px;margin:12px 0;background:#fff}"
         ".muted{color:#4a5568}.raw{font-family:'Cascadia Mono',Consolas,monospace;font-size:13px;overflow-wrap:anywhere;"
         "background:#eef2f7;padding:1px 6px;border-radius:4px}table{border-collapse:collapse;width:100%;background:#fff}"
         "td{border-top:1px solid #e2e8f0;padding:7px 8px;vertical-align:top;overflow-wrap:anywhere}"
         "td:first-child{width:38%;color:#4a5568}@media print{body{background:#fff}body>h1:first-of-type{background:#fff;"
         "color:#111827}}")


def e(v: Any) -> str:
    return escape("" if v is None else str(v), quote=True)


def _time(v: Any) -> str:
    try:
        return datetime.fromisoformat(str(v)).astimezone().strftime("%H:%M:%S %d/%m/%Y")
    except ValueError:
        return str(v)


def _raw(values) -> str:
    return " ".join(f'<span class="raw">{e(v)}</span>' for v in values)


def _source(s: Dict[str, Any]) -> str:
    return _raw([s["text"]]) if s["untrusted"] else e(s["text"])


def _investigation(r: Dict[str, Any]) -> str:
    if r.get("unreadable"):
        return "<p>Có một báo cáo điều tra không đọc được.</p>"
    state_label = f"Trạng thái: <strong>{e(r['status_text'])}</strong>. " if r.get("status_text") else ""
    out = [f"<p class=muted>{state_label}Chạy lúc {e(_time(r['created_at']))}, mất {e(r['duration_s'])} giây. "
           "<strong>Bản nháp của AI, có thể sai.</strong></p>"]
    if r.get("failure") or r.get("investigation_state") == "FAILED":
        summary = r.get("failure_summary") or "Lỗi trong quá trình chạy"
        reason = f"<p class=muted>Nguyên nhân: {_raw([r['failure']])}</p>" if r.get("failure") else ""
        out.append(f"<div class=box><p><strong>Điều tra chưa hoàn tất ({e(summary)}).</strong> "
                   "Hệ thống giữ nguyên mức Cần người xem lại (fail-closed).</p>" + reason + "</div>")
    out += [f"<p><strong>Đề xuất cuối cùng của hệ thống: {e(r['action_text'])}.</strong> AI đề xuất: "
            f"{e(r['agent_proposed_text'])}.</p><ol>"]
    out += [f"<li><strong>{e(s['title'])}.</strong> {e(s['text'])}</li>" for s in r["steps"]] + ["</ol>"]
    for f in r["findings"]:
        out.append(f"<div class=box><p>AI viết (nguyên văn): {_raw([f['text']])}</p><p class=muted>{e(f['status_text'])}</p>"
                   + "".join(f"<p class=muted>Nguồn: {_source(s)}</p>" for s in f["sources"]) + "</div>")
    return "".join(out)


def render(f: Dict[str, Any]) -> str:
    p = ["<!DOCTYPE html><html lang=vi><head><meta charset=utf-8><title>Báo cáo quét file</title>"
         f"<style>{STYLE}</style></head><body>",
         f"<h1>{e(f['name'])}</h1><p class=muted>Quét lúc {e(_time(f['scanned_at']))}</p>",
         f"<div class=box><p><strong>{e(f['status_text'])}.</strong> {e(f['headline'])}</p><p>{e(f['next_step'])}</p></div>"]
    if f.get("investigation_state_text") and f.get("investigation_state") not in (None, "NONE"):
        p.append(f"<p class=muted>Trạng thái điều tra AI: <strong>{e(f['investigation_state_text'])}</strong></p>")
    p += [f"<p>{e(n)}</p>" for n in f["notes"] + ([f["case_error"]] if f["case_error"] else [])]
    if f["signs"]["items"]:
        p.append(f"<h2>Những dấu hiệu tìm thấy</h2><p class=muted>{e(f['signs']['disclaimer'])}</p>")
        for s in f["signs"]["items"] + f["signs"]["rest"]:
            p.append(f"<div class=box><p><strong>{e(s['seen'])}</strong></p><p>{e(s['meaning'])}</p>"
                     f"<p class=muted>Phần mềm bình thường: {e(s['common'])}</p>"
                     + (f"<p class=muted>Nội dung lấy từ file: {_raw(s['values'])}</p>" if s["values"] else "") + "</div>")
    if f["reports"]:
        p.append("<h2>AI đã điều tra thế nào</h2>" + "".join(_investigation(r) for r in f["reports"]))
    job = (f.get("investigation") or {}).get("job")
    if isinstance(job, dict) and job.get("state") not in (None, "DONE"):
        detail_html = f"<p class=muted>Chi tiết: {_raw([job['detail']])}</p>" if job.get("detail") else ""
        p.append(f"<h2>Lượt điều tra hiện tại</h2><div class=box><p>{e(job.get('message'))}</p>{detail_html}</div>")
    if f["prevention"]["requests"]:
        p.append("<h2>Chặn file (mô phỏng)</h2>" + "".join(
            f"<p>{e(q['state_text'])} ({e(_time(q['created_at']))})</p>" for q in f["prevention"]["requests"]))
    p.append("<h2>Chi tiết kỹ thuật</h2><p class=muted>Nội dung lấy từ file là dữ liệu chưa được tin cậy "
             "(UNTRUSTED_CONTENT).</p><table>" +
             "".join(f"<tr><td>{e(t['label'])}</td><td>{_raw([t['value']])}</td></tr>" for t in f["technical"]) + "</table>")
    p.append("<p class=muted>Báo cáo do DACN-2026-Agent tạo từ kết quả quét tĩnh. File chỉ được đọc, không bao giờ được chạy. "
             "Kết quả không chứng minh file an toàn hay độc hại.</p></body></html>")
    return "".join(p)
