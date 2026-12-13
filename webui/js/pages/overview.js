// TASK 17A: overview built only from existing read endpoints (files, user jobs, health).
import { getFiles, getHealth, getUserJobs } from "../api.js";
import { badge, emptyState, failed, h, icon, loading, pageHeader, progress, statTile, time } from "../ui.js";

const JOB_STATES = { QUEUED: "Đang chờ", RUNNING: "Đang quét", STOPPING: "Đang dừng" };
const ACTIVE = ["QUEUED", "RUNNING", "STOPPING"];

function recentAttention(files) {
  const rows = files.filter((f) => f.status === "ATTENTION").slice(0, 5);
  if (!rows.length) {
    return emptyState("eye", "Chưa có file nào cần chú ý", "Các file cần chú ý gần nhất sẽ hiện ở đây.");
  }
  return h("ul", { class: "plain list" }, rows.map((f) => h("li", null,
    h("a", { class: "list-row", href: `#/file/${f.id}` },
      h("span", { class: "list-icon tone-attention" }, icon("file")),
      h("span", { class: "list-main" }, h("span", { class: "list-title" }, f.name),
        h("span", { class: "small muted" }, time(f.scanned_at))),
      badge(f.status, f.status_text)))));
}

function activeWork(jobs, health) {
  const items = [];
  if (health?.running_job) {
    items.push(h("li", { class: "task" }, h("div", { class: "task-head" },
      h("span", { class: "row" }, icon("spark"), h("strong", null, "AI đang điều tra một file")),
      h("span", { class: "spinner", "aria-hidden": "true" }))));
  }
  for (const j of jobs.filter((x) => ACTIVE.includes(x.state))) {
    const c = j.counts;
    items.push(h("li", { class: "task" },
      h("div", { class: "task-head" },
        h("span", { class: "row" }, icon(j.kind === "FOLDER" ? "folder" : "file"), h("strong", { class: "raw-name" }, j.name)),
        h("span", { class: "small muted" }, JOB_STATES[j.state])),
      progress(c.processed, c.planned, `Tiến độ quét ${j.name}`),
      h("p", { class: "small muted" }, `Đã xử lý ${c.processed}/${c.planned} file`)));
  }
  if (!items.length) return emptyState("clock", "Không có tác vụ đang chạy", null);
  return h("ul", { class: "plain stack" }, items);
}

export function overviewPage(root) {
  document.title = "Tổng quan";
  let gone = false, timer = null, seen = "";
  const tiles = h("div", { class: "stats" }, loading());
  const recent = h("div", null);
  const work = h("div", null);
  const scanButton = h("a", { class: "button primary", href: "#/scan" }, icon("search"), "Quét file");

  async function load() {
    clearTimeout(timer);
    try {
      const [files, jobs, health] = await Promise.all([getFiles(), getUserJobs(), getHealth().catch(() => null)]);
      if (gone) return;
      const key = JSON.stringify([files.files, files.counts, jobs.jobs, health?.running_job]);
      if (key !== seen) { // redraw only on change, so keyboard focus survives polling
        seen = key;
        const n = files.counts;
        tiles.replaceChildren(
          statTile({ label: "File đã quét", value: files.files.length, tone: "primary", iconName: "file", href: "#/files" }),
          statTile({ label: "Cần chú ý", value: n.ATTENTION, tone: "attention", iconName: "alert", href: "#/files" }),
          statTile({ label: "Chưa thấy cảnh báo", value: n.NO_ALERT, tone: "neutral", iconName: "eye", href: "#/files" }),
          statTile({ label: "Lỗi, chưa phân tích", value: n.ERROR + n.TOO_LARGE, tone: "error", iconName: "cross", href: "#/files" }));
        recent.replaceChildren(recentAttention(files.files));
        work.replaceChildren(activeWork(jobs.jobs, health));
      }
    } catch (e) {
      if (gone) return;
      seen = "";
      tiles.replaceChildren(failed(e, load));
    }
    if (!gone) timer = setTimeout(load, 3000);
  }

  root.append(
    pageHeader("Tổng quan", "Tình trạng các file đã quét trên máy này.", scanButton),
    tiles,
    h("div", { class: "grid-2" },
      h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, "Cần chú ý gần đây"),
        h("a", { href: "#/files" }, "Xem tất cả")), recent),
      h("section", { class: "card" }, h("div", { class: "card-head" }, h("h2", null, "Tác vụ đang chạy"),
        h("a", { href: "#/scan" }, "Mở trang Quét")), work)),
    h("p", { class: "small muted footnote" }, "Không thấy cảnh báo không chứng minh file an toàn."));
  load();
  return () => { gone = true; clearTimeout(timer); };
}
