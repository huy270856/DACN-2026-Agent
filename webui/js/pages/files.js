import { getFiles } from "../api.js";
import { badge, command, empty, failed, h, loading, notice, pageHeader, time } from "../ui.js";

const FILTERS = [["ALL", "Tất cả"], ["ATTENTION", "Cần chú ý"], ["NO_ALERT", "Chưa thấy cảnh báo"], ["ERROR", "Lỗi quét"],
  ["TOO_LARGE", "Chưa phân tích (file > 8 MiB)"]];
const INV_LABELS = {
  NONE: "Chưa", QUEUED: "Đang chờ", RUNNING: "Đang điều tra", STOPPING: "Đang dừng",
  DONE: "Đã điều tra", FLAGGED: "Cần xem lại", FAILED: "Điều tra thất bại", CANCELLED: "Đã hủy",
};
const view = { filter: "ALL", query: "" }; // kept when the user comes back from a file

function investigationCell(f) {
  const st = f.investigation_state || (f.investigated ? "DONE" : "NONE");
  const label = f.investigation_state_text || INV_LABELS[st] || st;
  return st === "NONE" ? h("span", { class: "muted" }, label) : badge(`INV-${st}`, label);
}

// Whole row opens the file: click anywhere, or Enter/Space on the focused row. The name stays a real link.
function row(f) {
  const open = () => { location.hash = `#/file/${f.id}`; };
  return h("tr", { class: "clickable", tabindex: "0",
    onclick: (e) => { if (!e.target.closest("a")) open(); },
    onkeydown: (e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(); } } },
    h("td", { class: "name" }, h("a", { href: `#/file/${f.id}` }, f.name),
      f.partial && h("div", { class: "small muted" }, "Quét thiếu một phần")),
    h("td", null, badge(f.status, f.status_text)),
    h("td", null, investigationCell(f)),
    h("td", { class: "time muted" }, time(f.scanned_at)));
}

export function filesPage(root) {
  document.title = "Kết quả";
  let data = null, seen = "", timer = null, gone = false;
  const summary = h("span", { role: "status" });
  const list = h("div", null, loading());
  const search = h("input", { type: "search", id: "q", autocomplete: "off", spellcheck: "false" });
  search.value = view.query;
  search.addEventListener("input", () => { view.query = search.value; draw(); });
  const chips = FILTERS.map(([key, label]) => h("button", {
    type: "button", "data-key": key, onclick: () => { view.filter = key; draw(); },
  }, label));

  function draw() {
    if (!data) return;
    const q = view.query.trim().toLocaleLowerCase("vi");
    const rows = data.files.filter((f) => (view.filter === "ALL" || f.status === view.filter) &&
      f.name.toLocaleLowerCase("vi").includes(q));
    chips.forEach((c, i) => {
      const key = c.dataset.key;
      c.setAttribute("aria-pressed", String(key === view.filter));
      c.textContent = `${FILTERS[i][1]} (${key === "ALL" ? data.files.length : data.counts[key]})`;
    });
    summary.textContent = data.files.length ? `${rows.length} / ${data.files.length} lượt quét, mới nhất ở trên.` : "";
    const body = [];
    if (data.unreadable) body.push(notice(`Có ${data.unreadable} bản ghi không đọc được nên không hiện ở đây.`, "warn"));
    if (!data.files.length) {
      body.push(empty("Chưa có file nào được quét", "Chạy lệnh quét trong PowerShell, kết quả sẽ tự hiện ở đây.",
        command(data.scan_command)));
    } else if (!rows.length) {
      body.push(empty("Không có file phù hợp", "Thử đổi từ khóa hoặc chọn \"Tất cả\"."));
    } else {
      body.push(h("div", { class: "table-wrap tall" }, h("table", null,
        h("thead", null, h("tr", null, ["Tên file", "Kết quả", "AI điều tra", "Thời gian"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, rows.map(row)))));
    }
    list.replaceChildren(...body);
  }

  const again = () => { if (document.hidden) timer = setTimeout(again, 5000); else load(); };

  async function load() {
    clearTimeout(timer);
    try {
      const next = await getFiles();
      if (gone) return;
      const key = JSON.stringify(next);
      if (key !== seen) { // redraw only on change, so keyboard focus is not lost while polling
        seen = key;
        data = next;
        draw();
      }
    } catch (e) {
      if (gone) return;
      seen = "";
      list.replaceChildren(failed(e, load));
    }
    timer = setTimeout(again, 5000);
  }

  root.append(pageHeader("Kết quả", summary),
    h("div", { class: "filters" },
      h("div", { class: "search" }, h("label", { for: "q" }, "Tìm theo tên file"), search),
      h("div", { class: "chips", role: "group", "aria-label": "Lọc theo kết quả" }, chips)),
    list);
  load();
  return () => { gone = true; clearTimeout(timer); };
}
