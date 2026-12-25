import { getFile, getJob, investigate, reportUrl, cancelUserJob, quarantineRequest, quarantineApprove, quarantineRestore,
  quarantineDelete, setQuarantineRetention } from "../api.js";
import { badge, card, disclosure, failed, h, icon, loading, modal, notice, raw, sign, time } from "../ui.js";
import { chatPanel } from "./chat.js";

const REPORTS_TITLE = "AI đã điều tra thế nào";
const KEPT = "Cảnh báo của lần quét vẫn giữ nguyên. ";

// TASK 27: written by code from the committed evidence (dacn/web/explain_file.py); text from the file only through raw().
const part = (p) => (p.quote ? raw(p.quote) : p.text);

function explain(x) {
  const line = (l) => (l.items
    ? h("ul", { class: "stack" }, l.items.map((i) => h("li", null, h("strong", null, i.text), " ", h("span", { class: "muted" }, i.note))))
    : h("p", null, l.map(part)));
  return h("section", { class: "card section", id: "sec-explain" },
    h("h2", { class: "section-head" }, icon("info"), x.title),
    h("div", { class: "stack" }, h("p", { class: "muted small" }, x.caption),
      h("dl", { class: "kv" }, x.rows.flatMap((r) => [h("dt", null, r.label), h("dd", { class: "stack" }, r.body.map(line))]))));
}

// A sign the explanation card already states (the signature) is not repeated, unless it is NOTABLE: the headline counts
// those ("có dấu hiệu cần để ý"), so an invalid or missing signature keeps its warning here.
export const signsToShow = (signs, covers) => signs.filter((s) => s.tone === "NOTABLE" || !covers.includes(s.code));

function why(f) {
  const card = (title, ...body) => h("section", { class: "card section", id: "sec-signs" },
    h("h2", { class: "section-head" }, icon("eye"), "Dấu hiệu"), h("div", { class: "stack" }, body));
  if (f.case_error) return card("Những dấu hiệu tìm thấy", notice(f.case_error, "error"));
  const { disclaimer } = f.signs;
  const all = [...f.signs.items, ...f.signs.rest];
  const left = signsToShow(all, f.explain?.covers || []), items = left.slice(0, f.signs.items.length), rest = left.slice(items.length);
  if (!items.length) return card("Những dấu hiệu tìm thấy", h("p", { class: "muted" },
    all.length ? "Không có dấu hiệu nào khác ngoài phần giải thích ở trên." : "Không có dữ liệu để giải thích."));
  return card("Những dấu hiệu tìm thấy", h("p", { class: "muted small" }, disclaimer),
    h("ul", { class: "plain" }, items.map(sign)),
    rest.length > 0 && h("details", { class: "inner" }, h("summary", null, `Xem thêm ${rest.length} dấu hiệu ít quan trọng hơn`),
      h("ul", { class: "body plain" }, rest.map(sign))));
}

const source = (s) => h("li", { class: "small muted" }, s.untrusted ? raw(s.text) : s.text);

function report(r) {
  if (r.unreadable) return notice("Có một báo cáo điều tra không đọc được.", "error");
  return h("div", { class: "stack" },
    h("p", { class: "muted small" },
      r.investigation_state && [badge(`INV-${r.investigation_state}`, r.status_text || r.investigation_state), " "],
      `Chạy lúc ${time(r.created_at)}, mất ${Math.round(r.duration_s)} giây.`),
    (r.failure || r.investigation_state === "FAILED") && [
      notice(`Điều tra chưa hoàn tất${r.failure_summary ? ` (${r.failure_summary})` : ""}. Hệ thống giữ nguyên mức Cần người xem lại.`, "error"),
      r.failure && h("p", { class: "small" }, "Nguyên nhân: ", raw(r.failure)),
    ],
    h("p", null, "Đề xuất cuối cùng của hệ thống: ", h("strong", null, r.action_text), ". AI đề xuất: ", r.agent_proposed_text, ".",
      r.changed_by_policy && " Hệ thống đã đổi đề xuất của AI theo quy tắc an toàn."),
    h("h3", null, "Các bước đã làm"),
    h("ol", { class: "steps timeline" }, r.steps.map((s) => h("li", null, h("strong", null, s.title), h("p", null, s.text)))),
    r.groups.length > 0 && [h("h3", null, "AI đánh giá từng nhóm dấu hiệu"),
      h("dl", { class: "kv" }, r.groups.flatMap((g) => [h("dt", null, g.name),
        h("dd", null, g.label_text, g.votes ? h("span", { class: "muted" }, ` (${g.agree}/${g.votes} lần trả lời giống nhau)`) : null,
          g.sources.length > 0 && h("ul", null, g.sources.map(source)))]))],
    (r.findings.length > 0 || r.absences.length > 0 || r.unresolved.length > 0) && h("details", { class: "inner" },
      h("summary", null, "Xem nhận xét nguyên văn của AI (tiếng Anh)"), h("div", { class: "body stack" },
      notice("Nhận xét của AI, có thể sai. Giữ nguyên văn tiếng Anh, không sửa, không dịch.", "warn"),
    r.findings.length > 0 && [h("h3", null, "AI viết gì"),
      r.findings.map((x) => h("div", null, h("p", { class: "quote", lang: "en" }, x.text),
        h("p", { class: "small muted" }, x.status_text), x.sources.length > 0 && h("ul", null, x.sources.map(source))))],
    r.absences.length > 0 && [h("h3", null, "AI không thấy trong phạm vi đã đọc hết"), h("p", null, r.absences.flatMap((a) => [raw(a), " "]))],
    r.unresolved.length > 0 && [h("h3", null, "Điều chưa trả lời được"),
      h("ul", { class: "stack" }, r.unresolved.map((u) => h("li", { class: "quote" }, h("span", { lang: "en" }, u.text),
        h("span", { class: "muted" }, ` (${u.reason})`))))])),
    h("details", { class: "inner" }, h("summary", null, "Cách hệ thống ra đề xuất (kỹ thuật)"),
      h("ul", { class: "body stack" }, r.derivation.map((d) => h("li", null, raw(d))))));
}

function replayCard(f) {
  const v = f.replay_view;
  return card("Bản ghi phát lại", notice(v.label, "warn"),
    h("p", null, "Đề xuất trong bản ghi: ", h("strong", null, v.action_text), "."),
    h("details", { class: "inner" }, h("summary", null, "Xem nhận xét nguyên văn của AI (tiếng Anh)"),
      h("div", { class: "body stack" }, notice("Nhận xét của AI, có thể sai. Giữ nguyên văn tiếng Anh, không sửa, không dịch.", "warn"),
        v.findings.map((t) => h("p", { class: "quote", lang: "en" }, t)))),
    h("p", { class: "muted small" }, "Nguồn: ", raw(v.source)));
}

const openDisclosure = (...a) => { const d = disclosure(...a); d.open = true; return d; };

function reports(f) {
  if (!f.reports.length) return null;
  const valid=f.reports.filter(r=>!r.unreadable),bad=f.reports.length-valid.length;
  return openDisclosure(REPORTS_TITLE, notice(`Nhận xét của AI, có thể sai.${f.mode === "FAST" ? " Không thay đổi kết quả quét." : ""}`, "warn"),
    bad>0&&notice(`${bad} báo cáo không đọc được hoặc không khớp hồ sơ; không dùng làm đề xuất. File báo cáo cũ vẫn được giữ.`,"warn"),
    valid.length>0&&report(valid[0]),
    valid.length > 1 && h("details", { class: "inner" }, h("summary", null, `Xem ${valid.length - 1} lần điều tra trước`),
      h("div", { class: "body stack" }, valid.slice(1).map(report))));
}

export function detailPage(root, id) {
  let timer = null, gone = false, chat = null;
  document.title = "Chi tiết file";
  root.append(loading());

  // TASK 15C live quarantine, TASK 17 shown in a <dialog>. Same steps: the user sees the exact file and the processes
  // that will be stopped, types the confirm code, then Windows shows its own native confirmation.
  function confirmDialog(q, restore) {
    const input = h("input", { type: "text", inputmode: "latin", autocomplete: "off", maxlength: 8, size: 10, id: "confirm-code" });
    const status = h("div", { role: "status", "aria-live": "polite" });
    const go = h("button", { type: "button", class: restore ? "primary" : "danger" }, icon(restore ? "check" : "lock"), restore ? "Khôi phục file" : "Cách ly ngay");
    let busy = false;
    const dlg = modal({
      title: restore ? "Khôi phục file" : "Cách ly file",
      body: [
        notice(restore ? "File sẽ về đúng chỗ cũ và chạy lại được."
          : "Thay đổi THẬT trên Windows: dừng các tiến trình bên dưới, chuyển file vào thư mục cách ly và chặn chạy. Khôi phục được.", "warn"),
        h("p", null, "File: ", raw(q.target)),
        !restore && h("div", null, h("p", null, q.processes.length ? "Tiến trình sẽ bị dừng:" : "Hiện không có tiến trình nào chạy từ file này."),
          q.processes.length > 0 && h("ul", null, q.processes.map((p) => h("li", null, raw(`${p.name || "?"} (PID ${p.pid})`))))),
        h("label", { for: "confirm-code" }, "Gõ mã ", h("strong", null, raw(q.confirm_code)), " để tiếp tục. Sau đó Windows sẽ hỏi xác nhận lần nữa."),
        input, status],
      actions: [go],
      returnFocus: () => document.querySelector("#sec-quarantine button"),
      onclose: () => { if (!gone) load(); }, // always refresh, so the page shows the real outcome
    });
    dlg.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
    input.focus();
    go.onclick = async () => {
      if (input.value.trim().toLowerCase() !== q.confirm_code) { status.replaceChildren(notice("Mã xác nhận chưa đúng.", "error")); input.focus(); return; }
      busy = true; go.disabled = true; dlg.cancelButton.disabled = true;
      status.textContent = restore ? "Đang chờ xác nhận của Windows, rồi khôi phục…" : "Đang chờ xác nhận của Windows, rồi dừng tiến trình và cách ly…";
      try {
        await (restore ? quarantineRestore : quarantineApprove)(q.request_id, input.value.trim().toLowerCase());
        busy = false; dlg.close(); // onclose reloads the page
      } catch (e) { busy = false; go.disabled = false; dlg.cancelButton.disabled = false; status.replaceChildren(notice(e.message, "error")); }
    };
  }

  // TASK 20 "Xóa vĩnh viễn": a dashboard modal is enough (deleting the quarantined copy removes risk, nothing runs).
  function deleteDialog(q) {
    const status = h("div", { role: "status", "aria-live": "polite" });
    const go = h("button", { type: "button", class: "danger" }, icon("cross"), "Xóa vĩnh viễn");
    let busy = false;
    const dlg = modal({
      title: "Xóa vĩnh viễn file cách ly",
      body: [
        h("p", null, "File: ", raw(q.target)),
        notice("Bản cách ly của file sẽ bị xóa hẳn và không khôi phục được nữa. Hồ sơ vẫn ghi lại tên, đường dẫn cũ, mã SHA-256 và thời điểm xóa.", "warn"),
        status],
      actions: [go],
      returnFocus: () => document.querySelector("#sec-quarantine button"),
      onclose: () => { if (!gone) load(); },
    });
    dlg.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
    go.focus();
    go.onclick = async () => {
      busy = true; go.disabled = true; dlg.cancelButton.disabled = true;
      status.textContent = "Đang xóa…";
      try {
        await quarantineDelete(q.request_id);
        busy = false; dlg.close();
      } catch (e) { busy = false; go.disabled = false; dlg.cancelButton.disabled = false; status.replaceChildren(notice(e.message, "error")); }
    };
  }

  // TASK 20: one setting for every quarantined file; the server checks 1–365 again.
  function retentionForm(ret) {
    const input = h("input", { type: "number", id: "retention-days", min: 1, max: 365, step: 1, inputmode: "numeric", class: "days-input" });
    input.value = ret.days ?? 30;
    const msg = h("span", { role: "status", "aria-live": "polite", class: "small" });
    const save = h("button", { type: "button" }, "Lưu");
    const submit = async () => {
      const n = Number(input.value);
      if (!Number.isInteger(n) || n < 1 || n > 365) { msg.replaceChildren(notice("Nhập số ngày từ 1 đến 365.", "error")); input.focus(); return; }
      save.disabled = true;
      try { await setQuarantineRetention(n); msg.textContent = "Đã lưu."; if (!gone) load(); }
      catch (e) { msg.replaceChildren(notice(e.message, "error")); }
      finally { save.disabled = false; }
    };
    save.onclick = submit;
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
    return h("div", { class: "stack" },
      h("div", { class: "row" }, h("label", { for: "retention-days" }, "Giữ file cách ly:"), input, h("span", null, "ngày"), save, msg),
      ret.error && notice(ret.error, "error"),
      h("p", { class: "small muted" }, "Hết hạn thì file cách ly tự bị xóa vĩnh viễn. Việc tự xóa chỉ chạy khi dashboard đang mở (lúc mở và mỗi giờ)."));
  }

  // Opens the dialog for the pending request, creating one first only when the server already allows it (can_request).
  async function startQuarantine(f, fail) {
    const qz = f.prevention.quarantine || { requests: [], can_request: false };
    let q = qz.requests.find((r) => r.pending);
    try {
      if (!q && qz.can_request) {
        await quarantineRequest(f.case_id);
        const fresh = await getFile(id);
        if (gone) return;
        draw(fresh);
        q = (fresh.prevention.quarantine?.requests || []).find((r) => r.pending);
      }
      if (q) confirmDialog(q, false);
    } catch (e) { if (!gone) fail(e); }
  }

  function quarantineCard(f) {
    const qz = f.prevention.quarantine || { requests: [], can_request: false };
    const status = h("div", { role: "status", "aria-live": "polite" });
    const fail = (e) => { if (!gone) status.replaceChildren(notice(e.message, "error")); };
    const body = [h("p", { class: "muted" }, "Dừng chương trình đang chạy từ file, chuyển file vào thư mục cách ly (đã mã hóa) và chặn chạy. Khôi phục được cho tới khi bị xóa vĩnh viễn.")];
    const rows = qz.requests.map((q) => h("li", { class: "q-row" },
      h("div", null, h("strong", null, q.state_text), q.pending ? `, hết hạn lúc ${time(q.expires_at)}` : "",
        h("div", { class: "small muted" }, `Tạo lúc ${time(q.created_at)}`),
        q.deletable && q.auto_delete_text && h("div", { class: "small" }, raw(q.auto_delete_text)),
        q.state === "PURGED" && q.deleted_at && h("div", { class: "small muted" }, `Xóa lúc ${time(q.deleted_at)}`),
        q.result_reason && q.state !== "APPROVED_USED" && q.state !== "PURGED" && h("p", { class: "small" }, "Lý do: ", raw(q.result_reason)),
        q.audit_pending && notice("Kết quả chưa ghi được vào hồ sơ. Xem Nhật ký trước khi làm tiếp.", "warn")),
      h("div", { class: "row" },
        q.pending && h("button", { type: "button", class: "danger", onclick: () => confirmDialog(q, false) }, icon("lock"), "Duyệt cách ly…"),
        q.restorable && h("button", { type: "button", onclick: () => confirmDialog(q, true) }, "Khôi phục…"),
        q.deletable && h("button", { type: "button", class: "danger", onclick: () => deleteDialog(q) }, icon("cross"), "Xóa vĩnh viễn…"))));
    if (rows.length) body.push(h("ul", { class: "plain list" }, rows));
    if (qz.can_request && !qz.requests.some((r) => r.pending)) {
      const b = h("button", { type: "button" }, icon("lock"), "Cách ly file này…");
      b.onclick = async () => { b.disabled = true; await startQuarantine(f, fail); b.disabled = false; };
      body.push(h("div", null, b));
    }
    if (qz.retention) body.push(retentionForm(qz.retention));
    body.push(status);
    return section("quarantine", "lock", "Cách ly", body);
  }

  function askAi(f) {
    const inv = f.investigation;
    const box = h("div", { class: "stack", "aria-live": "polite" });
    const button = h("button", { type: "button", class: "primary", disabled: !inv.allowed }, "Nhờ AI điều tra");
    const idle = (...extra) => {
      button.disabled = !inv.allowed;
      button.hidden = false;
      box.replaceChildren(...extra.filter(Boolean));
    };

    function running(job) {
      button.hidden = true;
      const clock = h("span", { class: "muted", "aria-live": "off" });
      const started = performance.now() - job.elapsed_s * 1000;
      const tick = () => { clock.textContent = `Đã chạy ${Math.round((performance.now() - started) / 1000)} giây.`; };
      tick();
      box.replaceChildren(
        h("div", { class: "row" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("strong", null, job.state === "QUEUED" ? "AI đang chờ lượt" : job.state === "STOPPING" ? job.message : "AI đang điều tra"), clock),
        h("p", { class: "small muted" }, "Có thể rời trang rồi quay lại."),
        job.job_id.startsWith("UJOB-")&&h("button",{type:"button",disabled:job.state==="STOPPING",onclick:async()=>{try{await cancelUserJob(job.job_id);await load(true);}catch(e){idle(notice(e.message,"error"));}}},"Dừng điều tra"));
      let beat = 0;
      const poll = async () => {
        if (gone) return;
        tick();
        if (++beat % 2 === 0) {
          try {
            const now = (await getJob(job.job_id)).job;
            if (gone) return;
            if (!["QUEUED","RUNNING","STOPPING"].includes(now.state)) return load(true);
          } catch (e) {
            if (gone) return;
            if (e.status === 404) return load(true);
          }
        }
        timer = setTimeout(poll, 1000);
      };
      timer = setTimeout(poll, 1000);
    }

    button.addEventListener("click", async () => {
      button.disabled = true; // a second click cannot start a second job; the server also refuses it
      try {
        running((await investigate(f.case_id)).job);
      } catch (e) {
        if (gone) return;
        if (e.code === "JOB_RUNNING" && e.extra.job.case_id === f.case_id) running(e.extra.job);
        else idle(notice(e.message, "error"));
      }
    });

    const job = inv.job;
    if (job && ["QUEUED","RUNNING","STOPPING"].includes(job.state)) running(job);
    else if (job) {
      idle(notice(job.message, job.state === "DONE" ? "" : (job.state === "INCOMPLETE" || job.state === "STOPPED") ? "warn" : "error"),
        job.state !== "DONE" && job.detail && h("p", { class: "small" }, raw(job.detail)));
    }
    button.id = "ask-ai";
    button.prepend(icon("spark"));
    return h("div", { class: "stack" }, h("p", { class: "muted" }, "AI chạy trên máy này, đọc lại các dấu hiệu và viết nhận xét. File chỉ được đọc."),
      !inv.allowed && notice(inv.reason, "warn"), h("div", null, button), box);
  }

  const section = (key, iconName, title, body) => h("section", { class: "card section", id: `sec-${key}` },
    h("h2", { class: "section-head" }, icon(iconName), title), h("div", { class: "stack" }, body));

  function hero(f, latest) {
    const qz = f.prevention?.quarantine || { requests: [], can_request: false };
    const inv = f.investigation || {};
    const st = f.investigation_state || "NONE";
    const flagged = f.status === "ATTENTION" || st === "FLAGGED" || latest?.needs_review;
    const fail = (e) => { if (!gone) heroStatus.replaceChildren(notice(e.message, "error")); };
    const heroStatus = h("div", { role: "status", "aria-live": "polite" });
    const canQuarantine = !f.replay && (qz.can_request || qz.requests.some((r) => r.pending));
    const actions = [];
    if (canQuarantine && flagged) {
      const b = h("button", { type: "button", class: "danger" }, icon("lock"), "Cách ly");
      b.onclick = async () => { b.disabled = true; await startQuarantine(f, fail); b.disabled = false; };
      actions.push(b);
    }
    if (!f.replay && inv.allowed && !["QUEUED", "RUNNING", "STOPPING"].includes(inv.job?.state)) {
      actions.push(h("button", { type: "button", class: flagged && canQuarantine ? "" : "primary",
        onclick: () => document.getElementById("ask-ai")?.click() }, icon("spark"), "Nhờ AI điều tra"));
    }
    // TASK 22B: static code view of this file (REA/Ghidra; the file is never run). Only files with a case.
    if (!f.replay && f.case_id) actions.push(h("a", { class: "button", href: `#/code/${encodeURIComponent(f.id)}` }, icon("eye"), "Xem sâu"));
    if (!f.replay) actions.push(h("a", { class: "button", href: reportUrl(f.id), download: true }, icon("download"), "Tải báo cáo"));
    const tone = f.status === "ATTENTION" ? "attention" : f.status === "ERROR" ? "error" : f.status === "NO_ALERT" ? "neutral" : "muted";
    return h("section", { class: `hero tone-${tone}` },
      h("div", { class: "hero-main" },
        h("span", { class: "hero-icon" }, icon(f.status === "ATTENTION" ? "alert" : f.status === "ERROR" ? "cross" : "file")),
        h("div", { class: "hero-text" },
          h("h1", null, f.name),
          h("div", { class: "row" }, badge(f.status, f.status_text),
            st !== "NONE" && badge(`INV-${st}`, `AI: ${f.investigation_state_text || st}`),
            latest && h("span", { class: "small" }, "Đề xuất: ", h("strong", null, latest.action_text))),
          h("p", { class: "headline" }, f.headline),
          h("p", { class: "small muted" }, f.replay ? "Ca minh họa phát lại từ bản ghi đã lưu."
            : [`Quét lúc ${time(f.scanned_at)} · `, f.mode === "FAST" ? "quét nhanh" : "quét có AI"]))),
      actions.length > 0 && h("div", { class: "hero-actions" }, actions), heroStatus);
  }

  function draw(f) {
    document.title = `${f.name} - Chi tiết file`;
    const latest = f.reports.find((r) => !r.unreadable);
    if (!f.replay && f.case_id) chat ??= chatPanel(id);      // one panel for the life of the page, so a draft survives a redraw
    const focused = chat?.el.contains(document.activeElement) ? document.activeElement : null;
    root.replaceChildren(
      h("p", { class: "back" }, h("a", { href: "#/files" }, "← Kết quả")),
      hero(f, latest),
      h("div", { class: "stack notes" }, h("p", { class: "small muted" }, f.next_step), f.notes.map((n) => notice(n, "warn")),
        f.mode === "FAST" && latest && (
          latest.investigation_state === "FAILED"
            ? notice(`Lần AI điều tra gần nhất không hoàn tất${latest.failure_summary ? ` (${latest.failure_summary})` : ""}. ${f.status === "ATTENTION" ? KEPT : ""}`, "error")
            : latest.investigation_state === "FLAGGED"
              ? notice(`AI đã điều tra thêm và thấy điểm cần xem lại. Đề xuất: ${latest.action_text}. ${f.status === "ATTENTION" ? KEPT : ""}`, "warn")
              : notice(`AI đã điều tra thêm. Đề xuất: ${latest.action_text}. ${f.status === "ATTENTION" ? KEPT : ""}`,
                  latest.needs_review || f.status === "ATTENTION" ? "warn" : "")
        )),
      ...(f.explain ? [explain(f.explain)] : []),
      why(f),
      ...(chat ? [chat.el] : []),
      ...(f.replay ? [replayCard(f)] : [
        section("ai", "spark", "AI điều tra", [askAi(f), reports(f)]),
        quarantineCard(f)]),
      disclosure("Chi tiết kỹ thuật", h("p", { class: "muted small" }, "Nội dung lấy từ file là dữ liệu chưa được tin cậy (UNTRUSTED_CONTENT)."),
        h("dl", { class: "kv" }, f.technical.flatMap((t) => [h("dt", null, t.label), h("dd", null, raw(t.value))]))));
    focused?.focus({ preventScroll: true });
    chat?.refresh();
  }

  async function load(openReport = false) {
    clearTimeout(timer);
    try {
      const f = await getFile(id);
      if (gone) return;
      draw(f);
      if (openReport === true) {
        const summary = [...root.querySelectorAll("details > summary")].find((s) => s.textContent === REPORTS_TITLE);
        if (summary) summary.parentElement.open = true;
      }
    } catch (e) {
      if (!gone) root.replaceChildren(h("p", { class: "back" }, h("a", { href: "#/files" }, "← Kết quả")), failed(e, load));
    }
  }
  load();
  return () => { gone = true; clearTimeout(timer); chat?.stop(); };
}
