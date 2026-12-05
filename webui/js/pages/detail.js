import { getFile, getJob, investigate, reportUrl } from "../api.js";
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
  return card("Chặn file", body);
}

const source = (s) => h("li", { class: "small muted" }, s.untrusted ? raw(s.text) : s.text);

function report(r) {
  if (r.unreadable) return notice("Có một báo cáo điều tra không đọc được.", "error");
  return h("div", { class: "stack" },
    h("p", { class: "muted small" }, `Chạy lúc ${time(r.created_at)}, mất ${Math.round(r.duration_s)} giây.`),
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
  return disclosure(REPORTS_TITLE, notice(`Bản nháp của AI, có thể sai.${f.mode === "FAST" ? " Kết quả này không thay đổi kết quả quét ở trên." : ""}`, "warn"),
    report(f.reports[0]),
    f.reports.length > 1 && h("details", { class: "inner" }, h("summary", null, `Xem ${f.reports.length - 1} lần điều tra trước`),
      h("div", { class: "body stack" }, f.reports.slice(1).map(report))));
}

export function detailPage(root, id) {
  let timer = null, gone = false;
  document.title = "Chi tiết file";
  root.append(loading());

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
        h("div", { class: "row" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("strong", null, job.state === "STOPPING" ? job.message : "AI đang điều tra"), clock),
        h("p", { class: "muted" }, "Thường mất khoảng một phút. Hệ thống không đo được còn bao lâu. Bạn có thể rời trang này, việc điều tra vẫn tiếp tục."));
      let beat = 0;
      const poll = async () => {
        if (gone) return;
        tick();
        if (++beat % 2 === 0) {
          try {
            const now = (await getJob(job.job_id)).job;
            if (gone) return;
            if (now.state !== "RUNNING" && now.state !== "STOPPING") return load(true);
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
    if (job && (job.state === "RUNNING" || job.state === "STOPPING")) running(job);
    else if (job) {
      idle(notice(job.message, job.state === "DONE" ? "" : job.state === "INCOMPLETE" ? "warn" : "error"),
        job.state !== "DONE" && job.detail && h("p", { class: "small" }, raw(job.detail)));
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
        f.mode === "FAST" && latest && notice(`AI đã điều tra thêm sau lần quét. Đề xuất: ${latest.action_text}. ${f.status === "ATTENTION" ? KEPT : ""}Xem phần "${REPORTS_TITLE}".`,
          latest.needs_review || f.status === "ATTENTION" ? "warn" : "")),
      why(f), ...(f.replay ? [replayCard(f)] : [prevention(f), askAi(f), reports(f) || ""]),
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
