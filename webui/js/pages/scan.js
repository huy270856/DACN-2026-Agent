import { pickTarget, submitScan, getUserJobs, cancelUserJob, getWatches, startWatch, stopWatch, clearFinishedJobs } from "../api.js";
import { emptyState, h, icon, notice, pageHeader, pill, progress, raw, toast } from "../ui.js";

const FINISHED = new Set(["COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "INTERRUPTED"]);

const STATES = { QUEUED: "Đang chờ", RUNNING: "Đang quét", STOPPING: "Đang chờ dừng",
  COMPLETED: "Đã xong", PARTIAL: "Xong, có file lỗi", FAILED: "Không quét được",
  CANCELLED: "Đã dừng", INTERRUPTED: "Bị gián đoạn, cần quét lại" };
const STATE_TONE = { QUEUED: "primary", RUNNING: "primary", STOPPING: "primary", COMPLETED: "muted",
  PARTIAL: "attention", FAILED: "error", CANCELLED: "muted", INTERRUPTED: "attention" };
const WATCH_STATES = { STARTING: "Đang mở theo dõi", RUNNING: "Đang theo dõi", STOPPING: "Đang dừng nhận file",
  STOPPED: "Đã dừng theo dõi", INTERRUPTED: "Bị gián đoạn, cần bật lại", FAILED: "Theo dõi gặp lỗi" };
const MODES = [["FAST", "Nhanh", "Chưa gọi AI"], ["FULL", "Có AI", "AI điều tra thêm, lâu hơn"]];
const ACTIVE = ["QUEUED", "RUNNING", "STOPPING"];
let selected = null;
let mode = "FAST";

function resultNote(status) {
  if (["COMPLETED", "DONE"].includes(status)) return null;
  return status === "INCOMPLETE" ? "cần xem lại kết quả" : status === "STOPPED" ? "đã hủy"
    : status === "TIMEOUT" ? "quá thời gian" : status === "FAILED" ? "thất bại" : "cần xem kết quả";
}

export function scanPage(root) {
  document.title = "Quét";
  let gone = false, timer = null, seen = "", seenWatches = "", submission = null;
  const feedback = h("div", { id: "scan-feedback", role: "status", "aria-live": "polite" });
  const target = h("div", { class: "target" });
  const limit = h("input", { id: "scan-limit", type: "number", min: "1", max: "500", value: "50",
    "aria-describedby": "folder-scope scan-feedback" });
  const limitRow = h("div", { class: "field" }, h("label", { for: "scan-limit" }, "Tối đa số file trong thư mục"), limit,
    h("p", { id: "folder-scope", class: "small muted" }, "Chỉ quét .exe/.dll ngay trong thư mục, không vào thư mục con."));
  const start = h("button", { type: "button", class: "primary" }, icon("play"), "Bắt đầu quét");
  const watch = h("button", { type: "button" }, icon("eye"), "Theo dõi thư mục này");
  const watchesBox = h("div", { class: "stack" });
  const jobsBox = h("div", { class: "stack" });

  const segment = h("div", { class: "segmented", role: "radiogroup", "aria-label": "Chế độ quét" },
    MODES.map(([value, label, hint]) => {
      const input = h("input", { type: "radio", name: "scan-mode", id: `mode-${value}`, value });
      input.checked = mode === value;
      input.addEventListener("change", () => { mode = value; });
      return h("label", { for: `mode-${value}`, class: "segment" }, input,
        h("span", { class: "segment-label" }, label), h("span", { class: "segment-hint" }, hint));
    }));

  function showTarget() {
    target.replaceChildren(selected
      ? h("div", { class: "target-chosen" }, icon(selected.kind === "FOLDER" ? "folder" : "file"),
        h("div", null, h("div", { class: "small muted" }, selected.kind === "FOLDER" ? "Thư mục đã chọn" : "File đã chọn"),
          raw(selected.display_path)))
      : h("p", { class: "muted" }, "Chưa chọn file hoặc thư mục."));
    start.disabled = !selected;
    limitRow.hidden = selected?.kind !== "FOLDER";
    watch.hidden = selected?.kind !== "FOLDER";
  }
  function error(e) {
    feedback.replaceChildren(notice("Chưa thực hiện được. Hãy chọn lại hoặc thử lại.", "error"),
      h("details", { class: "inner" }, h("summary", null, "Chi tiết lỗi"), h("div", { class: "body" }, raw(e.message))));
  }
  let pickButtons = [];
  async function pick(kind) {
    pickButtons.forEach((b) => { b.disabled = true; });
    start.disabled = true;
    feedback.textContent = "Đang mở cửa sổ chọn trên máy…";
    try {
      const result = await pickTarget(kind);
      if (gone) return;
      if (!result.cancelled) { selected = result.selection; submission = null; }
      feedback.textContent = result.cancelled ? "Đã hủy chọn." : "";
    } catch (e) { if (!gone) error(e); }
    finally {
      if (!gone) { pickButtons.forEach((b) => { b.disabled = false; }); showTarget(); }
    }
  }
  const choice = (kind, iconName, title, text) => h("button", { type: "button", class: "choice", onclick: () => pick(kind) },
    h("span", { class: "choice-icon" }, icon(iconName)), h("span", { class: "choice-title" }, title),
    h("span", { class: "choice-text" }, text));
  pickButtons = [choice("FILE", "file", "Chọn file", "Một file .exe hoặc .dll"),
    choice("FOLDER", "folder", "Chọn thư mục", "Các file .exe/.dll trong thư mục")];

  start.addEventListener("click", async () => {
    if (!selected) return;
    const n = selected.kind === "FOLDER" ? Number(limit.value) : 1;
    if (!Number.isInteger(n) || n < 1 || n > 500) {
      limit.setAttribute("aria-invalid", "true");
      feedback.textContent = "Giới hạn cần là số nguyên từ 1 đến 500.";
      limit.focus(); return;
    }
    limit.removeAttribute("aria-invalid");
    const signature = `${selected.selection_id}/${mode}/${n}`;
    if (submission?.signature !== signature) submission = { signature, key: crypto.randomUUID() };
    start.disabled = true;
    try {
      await submitScan(selected.selection_id, mode, n, submission.key);
      if (gone) return;
      selected = null;
      feedback.textContent = "Đã bắt đầu quét. Tiến độ nằm bên dưới.";
      showTarget(); await loadJobs();
    } catch (e) { if (!gone) { error(e); showTarget(); } }
  });
  watch.addEventListener("click", async () => {
    if (selected?.kind !== "FOLDER") return;
    watch.disabled = true;
    try {
      await startWatch(selected.selection_id, mode, crypto.randomUUID());
      feedback.textContent = "Đang theo dõi file .exe/.dll mới hoặc thay đổi trong thư mục này.";
      selected = null; showTarget(); await loadJobs();
    } catch (e) { if (!gone) { error(e); showTarget(); } }
    finally { watch.disabled = false; }
  });

  async function stop(j) {
    try { await cancelUserJob(j.job_id); if (!gone) await loadJobs(); }
    catch (e) { if (!gone) error(e); }
  }

  function watchCard(w) {
    const m = w.metrics, o = m.observation || {};
    const live = ["STARTING", "RUNNING", "STOPPING"].includes(w.state);
    return h("section", { class: "card job" },
      h("div", { class: "job-head" },
        h("div", { class: "row" }, icon("folder"), h("strong", { class: "raw-name" }, w.name)),
        pill(WATCH_STATES[w.state] || w.state, live ? "primary" : w.state === "FAILED" ? "error" : "muted", live ? "eye" : "info")),
      raw(w.display_path),
      h("p", { class: "small muted" }, `${w.mode === "FAST" ? "Quét nhanh" : "Quét có AI"} · đã nhận ${m.jobs_submitted || 0} tác vụ · đang chờ/chạy ${w.pending_jobs}`),
      w.state === "STOPPED" && w.pending_jobs > 0 && h("p", { class: "small" }, "Đã dừng nhận file mới; các tác vụ đã nhận vẫn chạy tiếp."),
      w.error && notice(w.error, "error"),
      h("details", { class: "inner" }, h("summary", null, "Chi tiết"), h("div", { class: "body" }, h("dl", { class: "kv small" },
        h("dt", null, "Sự kiện / đã gộp"), h("dd", null, `${o.events_emitted || 0} / ${o.events_coalesced || 0}`),
        h("dt", null, "Hàng đợi đầy / chưa nhận khi dừng"), h("dd", null, `${m.dropped_queue_full || 0} / ${m.dropped_after_stop || 0}`),
        h("dt", null, "Lỗi nhận file"), h("dd", null, String(m.enqueue_failures || 0)),
        h("dt", null, "Chưa giao từ hàng quan sát"), h("dd", null, String(o.dropped_queue_full || 0)),
        h("dt", null, "Tràn bộ đệm theo dõi"), h("dd", null, String(o.watcher_overflows || 0)),
        h("dt", null, "Lỗi theo dõi"), h("dd", null, String((m.watcher_errors || 0) + (o.errors || 0))),
        h("dt", null, "Còn trong hàng lúc dừng"), h("dd", null, String(o.pending_at_stop || 0))),
        h("p", { class: "small muted" }, "Tối đa 2 tác vụ theo dõi chờ/chạy. Khi quá tải có thể bỏ lỡ sự kiện; khởi động lại ứng dụng không tự bật lại theo dõi."))),
      live && h("div", { class: "row" }, h("button", { type: "button", disabled: w.state === "STOPPING",
        onclick: async () => { try { await stopWatch(w.watch_id); await loadJobs(); } catch (e) { error(e); } } }, "Dừng theo dõi")));
  }

  function jobCard(j) {
    const c = j.counts, running = ACTIVE.includes(j.state);
    return h("section", { class: "card job" },
      h("div", { class: "job-head" },
        h("div", { class: "row" }, icon(j.kind === "FOLDER" ? "folder" : "file"), h("strong", { class: "raw-name" }, j.name)),
        h("div", { class: "row" }, h("span", { class: "small muted" }, j.mode === "FAST" ? "Quét nhanh" : j.mode === "AI" ? "Điều tra AI" : "Có AI"),
          pill(STATES[j.state] || j.state, STATE_TONE[j.state] || "muted", running ? "clock" : j.state === "FAILED" ? "cross" : j.state === "COMPLETED" ? "check" : "info"))),
      progress(c.processed, c.planned, `Tiến độ ${j.name}`),
      h("p", { class: "small muted" }, `Đã xử lý ${c.processed}/${c.planned} file` + (c.failed ? ` · lỗi ${c.failed}` : "") + (c.pending ? ` · còn ${c.pending}` : "")),
      j.kind === "FOLDER" && (c.skipped_unsupported || c.skipped_limit) > 0 && h("p", { class: "small muted" },
        `Bỏ qua ${c.skipped_unsupported} mục không hỗ trợ và ${c.skipped_limit} file vượt giới hạn.`),
      j.error && h("details", { class: "inner" }, h("summary", null, "Chi tiết lỗi"), h("div", { class: "body" }, raw(j.error))),
      j.results.length > 0 && h("ul", { class: "plain results" }, j.results.map((r) => {
        const note = resultNote(r.status);
        return h("li", null, r.scan_id ? h("a", { href: `#/file/${encodeURIComponent(r.scan_id)}` }, r.name) : raw(r.name),
          note && h("span", { class: "small muted" }, ` — ${note}`));
      })),
      running && h("div", { class: "row" }, h("button", { type: "button", disabled: j.cancel_requested, onclick: () => stop(j) },
        j.cancel_requested ? "Đã yêu cầu dừng" : "Dừng sau file hiện tại")));
  }

  async function loadJobs() {
    clearTimeout(timer);
    try {
      const [data, watched] = await Promise.all([getUserJobs(), getWatches()]);
      if (gone) return;
      const ws = JSON.stringify(watched.watches);
      if (ws !== seenWatches) { // redraw only on change, so open <details> and focus survive polling
        seenWatches = ws;
        watchesBox.replaceChildren(...(watched.watches.length ? watched.watches.map(watchCard)
          : [h("p", { class: "muted small" }, "Chưa theo dõi thư mục nào.")]));
      }
      const signature = JSON.stringify(data.jobs);
      if (signature !== seen) {
        seen = signature;
        clearBtn.disabled = !data.jobs.some((j) => FINISHED.has(j.state));
        jobsBox.replaceChildren(...(data.jobs.length ? data.jobs.map(jobCard)
          : [emptyState("clock", "Chưa có lượt quét nào", "Chọn file hoặc thư mục ở trên để bắt đầu.")]));
      }
    } catch (e) { if (!gone) error(e); }
    if (!gone) timer = setTimeout(loadJobs, 2000);
  }

  // TASK 18A: only finished jobs are removed; running/queued ones stay. Scan results stay on the Results page.
  const clearBtn = h("button", { type: "button", disabled: true, onclick: async () => {
    clearBtn.disabled = true;
    try {
      const r = await clearFinishedJobs();
      toast(`Đã dọn ${r.jobs_removed} tác vụ đã xong. Kết quả quét vẫn còn ở trang Kết quả.`);
    } catch (e) { toast(e.message, "error"); }
    seen = ""; loadJobs();
  } }, icon("cross"), "Xóa tác vụ đã xong");

  root.append(pageHeader("Quét", "File chỉ được đọc, không được chạy và không gửi ra ngoài máy."),
    h("section", { class: "card stack" },
      h("div", { class: "choices" }, pickButtons), target,
      h("div", { class: "field" }, h("span", { class: "field-label" }, "Chế độ"), segment),
      limitRow,
      h("div", { class: "row" }, start, watch), feedback),
    h("h2", { class: "section-title" }, "Thư mục đang theo dõi"), watchesBox,
    h("div", { class: "row section-row" }, h("h2", { class: "section-title" }, "Lượt quét gần đây"), clearBtn), jobsBox);
  showTarget(); loadJobs();
  return () => { gone = true; clearTimeout(timer); };
}
