import { getFile, getJob, investigate, reportUrl, cancelUserJob, labRequest, labPerform, labRecovery, labDeliver, quarantineRequest, quarantineApprove, quarantineRestore } from "../api.js";
import { badge, card, command, disclosure, failed, h, icon, loading, notice, raw, sign, time } from "../ui.js";

const REPORTS_TITLE = "AI đã điều tra thế nào";
const KEPT = "Cảnh báo của lần quét vẫn giữ nguyên. ";

function why(f) {
  if (f.case_error) return card("Những dấu hiệu tìm thấy", notice(f.case_error, "error"));
  const { items, rest, disclaimer } = f.signs;
  if (!items.length) return card("Những dấu hiệu tìm thấy", h("p", { class: "muted" }, "Không có dữ liệu để giải thích."));
  return card("Những dấu hiệu tìm thấy", h("p", { class: "muted small" }, disclaimer),
    h("ul", { class: "plain" }, items.map(sign)),
    rest.length > 0 && h("details", { class: "inner" }, h("summary", null, `Xem thêm ${rest.length} dấu hiệu ít quan trọng hơn`),
      h("ul", { class: "body plain" }, rest.map(sign))));
}

function prevention(f) {
  const p = f.prevention;
  const body = [notice("Chức năng chặn hiện chỉ là mô phỏng. Hệ thống ghi lại quyết định nhưng không thay đổi gì trên Windows.")];
  for (const q of p.requests) {
    body.push(h("div", { class: "stack" },
      h("p", null, h("strong", null, q.state_text), q.pending ? `, hết hạn lúc ${time(q.expires_at)}` : "",
        h("span", { class: "muted" }, ` (tạo lúc ${time(q.created_at)})`)),
      q.commands.map(command)));
  }
  if (p.request_command) {
    body.push(h("p", null, "Muốn chặn file, hãy chép lệnh này và chạy trong PowerShell tại thư mục dự án. Sau đó cần một bước duyệt riêng."),
      command(p.request_command));
  } else if (p.no_command_reason) {
    body.push(h("p", { class: "muted" }, p.no_command_reason));
  } else if (p.outside_lab) {
    body.push(h("p", { class: "muted" }, "File nằm ngoài thư mục thử nghiệm, nên không tạo được yêu cầu chặn cho file này."));
  }
  if (p.unreadable) body.push(notice(`Có ${p.unreadable} yêu cầu chặn không đọc được.`, "warn"));
  return card("Chặn mô phỏng (MOCK)", body);
}

const source = (s) => h("li", { class: "small muted" }, s.untrusted ? raw(s.text) : s.text);

function report(r) {
  if (r.unreadable) return notice("Có một báo cáo điều tra không đọc được.", "error");
  return h("div", { class: "stack" },
    h("p", { class: "muted small" },
      r.investigation_state && [badge(`INV-${r.investigation_state}`, r.status_text || r.investigation_state), " "],
      `Chạy lúc ${time(r.created_at)}, mất ${Math.round(r.duration_s)} giây.`),
    (r.failure || r.investigation_state === "FAILED") && [
      notice(`Điều tra chưa hoàn tất${r.failure_summary ? ` (${r.failure_summary})` : ""}. Hệ thống giữ nguyên mức Cần người xem lại (fail-closed).`, "error"),
      r.failure && h("p", { class: "small" }, "Nguyên nhân: ", raw(r.failure)),
    ],
    h("p", null, "Đề xuất cuối cùng của hệ thống: ", h("strong", null, r.action_text), ". AI đề xuất: ", r.agent_proposed_text, ".",
      r.changed_by_policy && " Hệ thống đã đổi đề xuất của AI theo quy tắc an toàn."),
    h("h3", null, "Các bước đã làm"),
    h("ol", { class: "steps" }, r.steps.map((s) => h("li", null, h("strong", null, s.title), h("p", null, s.text)))),
    r.groups.length > 0 && [h("h3", null, "AI đánh giá từng nhóm dấu hiệu"),
      h("dl", { class: "kv" }, r.groups.flatMap((g) => [h("dt", null, g.name),
        h("dd", null, g.label_text, g.votes ? h("span", { class: "muted" }, ` (${g.agree}/${g.votes} lần trả lời giống nhau)`) : null,
          g.sources.length > 0 && h("ul", null, g.sources.map(source)))]))],
    (r.findings.length > 0 || r.absences.length > 0 || r.unresolved.length > 0) && h("details", { class: "inner" },
      h("summary", null, "Xem nhận xét nguyên văn của AI (tiếng Anh)"), h("div", { class: "body stack" },
      notice("Bản nháp của AI, có thể sai. Giữ nguyên văn tiếng Anh, hệ thống không sửa và không dịch.", "warn"),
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
      h("div", { class: "body stack" }, notice("Bản nháp của AI, có thể sai. Giữ nguyên văn tiếng Anh, hệ thống không sửa và không dịch.", "warn"),
        v.findings.map((t) => h("p", { class: "quote", lang: "en" }, t)))),
    h("p", { class: "muted small" }, "Nguồn: ", raw(v.source)));
}

function reports(f) {
  if (!f.reports.length) return null;
  const valid=f.reports.filter(r=>!r.unreadable),bad=f.reports.length-valid.length;
  return disclosure(REPORTS_TITLE, notice(`Bản nháp của AI, có thể sai.${f.mode === "FAST" ? " Kết quả này không thay đổi kết quả quét ở trên." : ""}`, "warn"),
    bad>0&&notice(`${bad} báo cáo không đọc được hoặc không khớp hồ sơ; không dùng làm đề xuất. File báo cáo cũ vẫn được giữ.`,"warn"),
    valid.length>0&&report(valid[0]),
    valid.length > 1 && h("details", { class: "inner" }, h("summary", null, `Xem ${valid.length - 1} lần điều tra trước`),
      h("div", { class: "body stack" }, valid.slice(1).map(report))));
}

export function detailPage(root, id) {
  let timer = null, gone = false;
  document.title = "Chi tiết file";
  root.append(loading());

  function labControl(f) {
    const control=f.lab_control||{},status=h('div',{role:'status','aria-live':'polite'});
    const actions=h('div',{class:'stack'});
    const execute=async button=>{
      button.disabled=true;status.textContent='Đang chờ cửa sổ xác nhận native trên máy. Kiểm tra path, SHA-256, SID và hành động; bấm Không để hủy.';
      try{const result=await button.action();if(!gone){if(result?.recovery){status.replaceChildren(raw(JSON.stringify(result.recovery)));button.disabled=false;}else await load();}}
      catch(error){if(!gone){status.replaceChildren(notice(error.message,'error'));button.disabled=false;}}
    };
    const button=(label,action)=>{const b=h('button',{type:'button'},label);b.action=action;b.onclick=()=>execute(b);return b;};
    if(control.configured)actions.append(button('Tạo yêu cầu chặn LAB_REAL',async()=>{await labRequest(f.case_id,'BLOCK_FILE_EXECUTION');await load();}));
    for(const item of control.actions||[]) {
      const row=[h('p',null,h('strong',null,item.action),' — ',raw(item.state)),raw(item.action_id)];
      if(item.state==='LAB_PENDING')row.push(button('Mở xác nhận native và áp dụng',()=>labPerform(item.action_id)));
      if(item.receipt_id&&!item.audit_delivered)row.push(button('Gửi lại receipt vào hồ sơ (không chặn lại)',()=>labDeliver(item.receipt_id)));
      if(item.receipt_id&&item.restore_available)row.push(button('Tạo yêu cầu khôi phục riêng',()=>labRequest(f.case_id,'ROLLBACK_BLOCK_EXECUTION',item.receipt_id)));
      if(['LAB_RECOVERY_REQUIRED','LAB_INTENT_DURABLE'].includes(item.state))row.push(button('Kiểm tra recovery chỉ đọc',()=>labRecovery(item.action_id)));
      actions.append(h('div',{class:'stack'},row));
    }
    return card('Chặn / khôi phục trong lab',
      notice(control.configured?'LAB_REAL — thử nghiệm cùng tài khoản, chỉ VM lành tính đã đăng ký. Chưa có bằng chứng VM live cho bản này.':'UNAVAILABLE — chưa đăng ký lab hợp lệ.'),
      h('p',null,'Xác nhận ở cửa sổ native, không nhập mật khẩu trên web. Đây không phải đăng nhập lại, MFA hay bảo vệ khóa ở tài khoản khác. Chủ file có thể tự sửa quyền; không phải phần mềm phòng vệ production.'),
      !control.configured&&h('p',{class:'muted'},control.reason||'Cần chuẩn bị VM và manifest file lành tính trước khi dùng.'),actions,status);
  }

  // TASK 15C: live quarantine. The user sees the exact file and processes, then types the confirm code.
  function quarantineCard(f) {
    const qz = f.prevention.quarantine || { requests: [], can_request: false };
    const status = h("div", { role: "status", "aria-live": "polite" });
    const fail = (e) => { if (!gone) status.replaceChildren(notice(e.message, "error")); };
    function confirmBox(q, restore) {
      const input = h("input", { type: "text", inputmode: "latin", autocomplete: "off", maxlength: 8, size: 10,
        "aria-label": "Mã xác nhận" });
      const go = h("button", { type: "button", class: "primary" }, restore ? "Khôi phục file" : "Cách ly ngay");
      const cancel = h("button", { type: "button" }, "Hủy");
      const box = h("div", { class: "stack" },
        notice(restore ? "Khôi phục sẽ đưa file về đúng chỗ cũ và cho phép chạy lại."
          : "Đây là thay đổi THẬT trên Windows: các tiến trình bên dưới sẽ bị dừng, file bị chuyển vào thư mục cách ly và bị chặn chạy.", "warn"),
        h("p", null, "File: ", raw(q.target)),
        !restore && h("div", null, h("p", null, q.processes.length ? "Tiến trình sẽ bị dừng:" : "Hiện không có tiến trình nào chạy từ file này."),
          q.processes.length > 0 && h("ul", null, q.processes.map((p) => h("li", null, raw(`${p.name || "?"} (PID ${p.pid})`))))),
        h("p", null, "Gõ mã xác nhận ", h("strong", null, raw(q.confirm_code)), " để tiếp tục:"),
        h("div", { class: "row" }, input, go, cancel));
      go.onclick = async () => {
        if (input.value.trim().toLowerCase() !== q.confirm_code) { status.replaceChildren(notice("Mã xác nhận chưa đúng.", "error")); return; }
        go.disabled = cancel.disabled = true;
        status.textContent = restore ? "Đang khôi phục…" : "Đang dừng tiến trình và cách ly…";
        try {
          const r = (await (restore ? quarantineRestore : quarantineApprove)(q.request_id, input.value.trim().toLowerCase())).quarantine;
          if (!gone) { await load(); }
          return r;
        } catch (e) { go.disabled = cancel.disabled = false; fail(e); }
      };
      cancel.onclick = () => box.replaceWith(h("span"));
      return box;
    }
    const body = [h("p", null, "Cách ly dừng các chương trình đang chạy từ file này, chuyển file vào thư mục cách ly của DACN và chặn chạy. "
      + "Không xóa file, khôi phục được. AI chỉ có thể đề xuất; chỉ bạn mới duyệt được.")];
    for (const q of qz.requests) {
      const row = h("div", { class: "stack" },
        h("p", null, h("strong", null, q.state_text), q.pending ? `, hết hạn lúc ${time(q.expires_at)}` : "",
          h("span", { class: "muted" }, ` (tạo lúc ${time(q.created_at)})`)),
        q.result_reason && q.state !== "APPROVED_USED" && h("p", { class: "small" }, "Lý do: ", raw(q.result_reason)),
        q.audit_pending && notice("Kết quả chưa ghi được vào hồ sơ (Node C). Xem nhật ký trước khi làm tiếp.", "warn"));
      const holder = h("div");
      if (q.pending) row.append(h("button", { type: "button", onclick: () => holder.replaceChildren(confirmBox(q, false)) }, "Duyệt cách ly…"), holder);
      if (q.restorable) row.append(h("button", { type: "button", onclick: () => holder.replaceChildren(confirmBox(q, true)) }, "Khôi phục…"), holder);
      body.push(row);
    }
    if (qz.can_request) {
      const b = h("button", { type: "button" }, "Yêu cầu cách ly file này");
      b.onclick = async () => {
        b.disabled = true;
        try { await quarantineRequest(f.case_id); if (!gone) await load(); } catch (e) { b.disabled = false; fail(e); }
      };
      body.push(b);
    }
    body.push(status);
    return card("Cách ly file (thật)", body);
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
        h("p", { class: "muted" }, "Tác vụ được lưu trên máy. Hệ thống không đoán phần trăm hay thời gian còn lại. Bạn có thể rời trang rồi quay lại."),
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
    } else if (f.investigation_state && f.investigation_state !== "NONE") {
      idle(h("p", null, "Trạng thái hiện tại: ", badge(`INV-${f.investigation_state}`, f.investigation_state_text || f.investigation_state)));
    }
    return card("Nhờ AI điều tra", h("p", null, "AI chạy trên máy này, đọc lại các dấu hiệu và viết nhận xét. File chỉ được đọc, không bao giờ được chạy."),
      !inv.allowed && notice(inv.reason, "warn"), h("div", null, button), box);
  }

  function draw(f) {
    document.title = `${f.name} - Chi tiết file`;
    const latest = f.reports.find((r) => !r.unreadable);
    root.replaceChildren(
      h("p", null, h("a", { href: "#/files" }, "Về danh sách")),
      h("div", { class: "row between" }, h("h1", null, f.name), !f.replay && h("a", { class: "button", href: reportUrl(f.id), download: true }, "Tải báo cáo")),
      h("p", { class: "muted" }, f.replay ? "Ca minh họa phát lại từ bản ghi đã lưu." : [`Quét lúc ${time(f.scanned_at)}. `, f.mode === "FAST" ? "Quét nhanh, chưa dùng AI." : "Quét đầy đủ, có AI."]),
      h("section", { class: `verdict stack is-${f.status}` }, badge(f.status, f.status_text),
        h("p", { class: "headline" }, f.headline), h("p", { class: "next" }, f.next_step)),
      h("div", { class: "stack" }, h("span"), f.notes.map((n) => notice(n, "warn")),
        f.mode === "FAST" && latest && (
          latest.investigation_state === "FAILED"
            ? notice(`Lần điều tra bằng AI gần nhất không hoàn tất${latest.failure_summary ? ` (${latest.failure_summary})` : ""}. ${f.status === "ATTENTION" ? KEPT : ""}Xem phần "${REPORTS_TITLE}".`, "error")
            : latest.investigation_state === "FLAGGED"
              ? notice(`AI đã điều tra thêm sau lần quét, nhưng có điểm cần xem lại. Đề xuất: ${latest.action_text}. ${f.status === "ATTENTION" ? KEPT : ""}Xem phần "${REPORTS_TITLE}".`, "warn")
              : notice(`AI đã điều tra thêm sau lần quét. Đề xuất: ${latest.action_text}. ${f.status === "ATTENTION" ? KEPT : ""}Xem phần "${REPORTS_TITLE}".`,
                  latest.needs_review || f.status === "ATTENTION" ? "warn" : "")
        )),
      why(f), ...(f.replay ? [replayCard(f)] : [quarantineCard(f), labControl(f), prevention(f), askAi(f), reports(f) || ""]),
      disclosure("Chi tiết kỹ thuật", h("p", { class: "muted small" }, "Nội dung lấy từ file là dữ liệu chưa được tin cậy (UNTRUSTED_CONTENT)."),
        h("dl", { class: "kv" }, f.technical.flatMap((t) => [h("dt", null, t.label), h("dd", null, raw(t.value))]))));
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
      if (!gone) root.replaceChildren(h("p", null, h("a", { href: "#/files" }, "Về danh sách")), failed(e, load));
    }
  }
  load();
  return () => { gone = true; clearTimeout(timer); };
}
