"""Offline HTML export of one file view (no script, no external resource). Every value is escaped."""
from __future__ import annotations

from datetime import datetime
from html import escape
from typing import Any, Dict

STYLE = ("body{font:16px/1.6 'Segoe UI',system-ui,sans-serif;max-width:820px;margin:32px auto;padding:0 20px;color:#1b2430;"
         "background:#fff}h1{font-size:24px;overflow-wrap:anywhere}h2{font-size:19px;margin-top:32px;border-bottom:1px solid "
         "#ccd5e0;padding-bottom:4px}.box{border:1px solid #ccd5e0;border-radius:8px;padding:12px 16px;margin:12px 0}"
         ".muted{color:#4a5869}.raw{font-family:Consolas,monospace;font-size:14px;overflow-wrap:anywhere;background:#eef2f7;"
         "padding:1px 5px;border-radius:4px}table{border-collapse:collapse;width:100%}td{border-top:1px solid #dde4ec;"
         "padding:6px;vertical-align:top;overflow-wrap:anywhere}td:first-child{width:38%;color:#4a5869}")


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
