import { getFiles } from "../api.js";
import { badge, command, empty, failed, h, loading, notice, time } from "../ui.js";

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

function row(f) {
  return h("tr", null,
    h("td", { class: "name" }, h("a", { href: `#/file/${f.id}` }, f.name),
      f.partial && h("div", { class: "small muted" }, "Quét thiếu một phần")),
    h("td", null, badge(f.status, f.status_text)),
    h("td", null, investigationCell(f)),
    h("td", { class: "time muted" }, time(f.scanned_at)));
}

export function filesPage(root) {
  document.title = "Danh sách file";
  let data = null, seen = "", timer = null, gone = false;
  const summary = h("p", { class: "muted", role: "status" });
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
    summary.textContent = data.files.length ? `Đang hiện ${rows.length} trong ${data.files.length} lần quét, mới nhất ở trên.` : "";
    const body = [];
    if (data.unreadable) body.push(notice(`Có ${data.unreadable} bản ghi không đọc được nên không hiện ở đây.`, "warn"));
    if (!data.files.length) {
      body.push(empty("Chưa có file nào được quét", "Chạy lệnh quét trong PowerShell, kết quả sẽ tự hiện ở đây.",
        command(data.scan_command)));
    } else if (!rows.length) {
      body.push(empty("Không có file phù hợp", "Thử đổi từ khóa hoặc chọn \"Tất cả\"."));
    } else {
      body.push(h("div", { class: "table-wrap" }, h("table", null,
        h("thead", null, h("tr", null, ["Tên file", "Kết quả", "AI điều tra", "Thời gian quét"].map((t) => h("th", { scope: "col" }, t)))),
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

  root.append(h("h1", null, "Danh sách file đã quét"), summary,
    h("div", { class: "filters" },
      h("div", { class: "search" }, h("label", { for: "q" }, "Tìm theo tên file"), search),
      h("div", { class: "chips", role: "group", "aria-label": "Lọc theo kết quả" }, chips)),
    list);
  load();
  return () => { gone = true; clearTimeout(timer); };
}
