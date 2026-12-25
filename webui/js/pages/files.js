import { deleteAllScans, deleteScans, getFiles } from "../api.js";
import { badge, command, empty, failed, h, icon, loading, modal, notice, pageHeader, time, toast } from "../ui.js";

const FILTERS = [["ALL", "Tất cả"], ["ATTENTION", "Cần chú ý"], ["NO_ALERT", "Chưa thấy cảnh báo"], ["ERROR", "Lỗi quét"],
  ["TOO_LARGE", "Chưa phân tích (file > 16 MiB)"]];
const INV_LABELS = {
  NONE: "Chưa", QUEUED: "Đang chờ", RUNNING: "Đang điều tra", STOPPING: "Đang dừng",
  DONE: "Đã điều tra", FLAGGED: "Cần xem lại", FAILED: "Điều tra thất bại", CANCELLED: "Đã hủy",
};
const view = { filter: "ALL", query: "" }; // kept when the user comes back from a file
const PER_REQUEST = 100; // server limit of ids per delete request
const selected = new Set(); // scan ids ticked on this page

function investigationCell(f) {
  const st = f.investigation_state || (f.investigated ? "DONE" : "NONE");
  const label = f.investigation_state_text || INV_LABELS[st] || st;
  return st === "NONE" ? h("span", { class: "muted" }, label) : badge(`INV-${st}`, label);
}

// Whole row opens the file: click anywhere, or Enter/Space on the focused row. The name stays a real link.
function row(f, onPick) {
  const open = () => { location.hash = `#/file/${f.id}`; };
  const box = h("input", { type: "checkbox", "aria-label": `Chọn ${f.name}` });
  box.checked = selected.has(f.id);
  box.addEventListener("change", () => { box.checked ? selected.add(f.id) : selected.delete(f.id); onPick(); });
  return h("tr", { class: "clickable", tabindex: "0",
    onclick: (e) => { if (!e.target.closest("a, input, .pick")) open(); },
    onkeydown: (e) => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); open(); } } },
    h("td", { class: "pick" }, box),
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
  const delSelected = h("button", { type: "button", class: "danger", onclick: () => confirmDelete(false) });
  const delAll = h("button", { type: "button", onclick: () => confirmDelete(true) }, icon("cross"), "Xóa tất cả");
  const actions = h("div", { class: "row" }, delSelected, delAll);
  function syncButtons() {
    if (data) for (const k of [...selected]) if (!data.files.some((f) => f.id === k)) selected.delete(k);
    delSelected.replaceChildren(icon("cross"), `Xóa đã chọn (${selected.size})`);
    delSelected.disabled = selected.size === 0;
    delAll.disabled = !data || !data.files.length;
  }

  function confirmDelete(all) {
    const ids = [...selected];
    const n = all ? data.files.length : ids.length;
    if (!n) return;
    const status = h("div", { role: "status", "aria-live": "polite" });
    const go = h("button", { type: "button", class: "danger" }, icon("cross"), all ? "Xóa tất cả" : `Xóa ${n} kết quả`);
    let busy = false;
    const dlg = modal({
      title: all ? "Xóa tất cả kết quả quét" : `Xóa ${n} kết quả quét`,
      body: [
        h("p", null, all ? `Xóa hẳn ${n} kết quả quét và dữ liệu đi kèm.` : `Xóa hẳn ${n} kết quả đã chọn và dữ liệu đi kèm.`),
        notice("Bản sao file đã quét, hồ sơ và báo cáo cũng bị xóa. Không hoàn tác được. File gốc trên máy không bị đụng tới.", "warn"),
        h("p", { class: "small muted" }, "Kết quả có yêu cầu cách ly đang chờ, file đang trong kho cách ly (chưa khôi phục hoặc xóa vĩnh viễn), hoặc đang có tác vụ chạy sẽ được giữ lại."),
        status],
      actions: [go],
      returnFocus: () => delAll,
    });
    dlg.addEventListener("cancel", (e) => { if (busy) e.preventDefault(); });
    go.focus();
    go.onclick = async () => {
      busy = true; go.disabled = true; dlg.cancelButton.disabled = true;
      status.textContent = "Đang xóa…";
      const sum = { deleted: [], skipped: [], errors: [] };
      try {
        if (all) Object.assign(sum, await deleteAllScans());
        else for (let i = 0; i < ids.length; i += PER_REQUEST) {
          const r = await deleteScans(ids.slice(i, i + PER_REQUEST));
          sum.deleted.push(...r.deleted); sum.skipped.push(...r.skipped); sum.errors.push(...r.errors);
        }
      } catch (e) {
        busy = false; go.disabled = false; dlg.cancelButton.disabled = false;
        status.replaceChildren(notice(e.message, "error"));
        if (!sum.deleted.length) return;
        sum.failure = e.message; // a later batch failed: earlier ones were deleted, report both (review M3)
      }
      sum.deleted.forEach((k) => selected.delete(k));
      busy = false; dlg.close();
      report(sum);
      seen = ""; load();
    };
  }

  function report({ deleted, skipped, errors, failure }) {
    const reasons = [...new Set(skipped.map((s) => s.reason_text))];
    const lines = [h("strong", null, `Đã xóa ${deleted.length} kết quả.`)];
    if (skipped.length) lines.push(h("div", null, `Bỏ qua ${skipped.length}: `, reasons.join(" ")));
    if (errors.length) lines.push(h("div", null, `Lỗi khi xóa ${errors.length} mục, dữ liệu có thể còn sót. Hãy thử lại.`));
    if (failure) lines.push(h("div", null, `Phần còn lại chưa xóa được: ${failure}`));
    toast(lines, errors.length || failure ? "error" : skipped.length ? "warn" : "");
  }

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
      const all = h("input", { type: "checkbox", "aria-label": "Chọn tất cả đang hiển thị" });
      const syncAll = () => {
        const n = rows.filter((f) => selected.has(f.id)).length;
        all.checked = n > 0 && n === rows.length; all.indeterminate = n > 0 && n < rows.length;
        syncButtons();
      };
      const trs = rows.map((f) => row(f, syncAll));
      all.addEventListener("change", () => {
        rows.forEach((f) => (all.checked ? selected.add(f.id) : selected.delete(f.id)));
        trs.forEach((tr) => { tr.querySelector("input").checked = all.checked; });
        syncAll();
      });
      syncAll();
      body.push(h("div", { class: "table-wrap tall" }, h("table", null,
        h("thead", null, h("tr", null, h("th", { scope: "col", class: "pick" }, all),
          ["Tên file", "Kết quả", "AI điều tra", "Thời gian"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, trs))));
    }
    list.replaceChildren(...body);
    syncButtons();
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

  syncButtons();
  root.append(pageHeader("Kết quả", summary, actions),
    h("div", { class: "filters" },
      h("div", { class: "search" }, h("label", { for: "q" }, "Tìm theo tên file"), search),
      h("div", { class: "chips", role: "group", "aria-label": "Lọc theo kết quả" }, chips)),
    list);
  load();
  return () => { gone = true; clearTimeout(timer); };
}
