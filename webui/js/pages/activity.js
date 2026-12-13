import { getActivity } from "../api.js";
import { badge, empty, failed, h, loading, notice, time } from "../ui.js";

const KIND = { SCAN: "Quét", INVESTIGATION: "Điều tra", PREVENTION: "Chặn" };
const INV_LABELS = { DONE: "Đã điều tra", FLAGGED: "Cần xem lại", FAILED: "Thất bại", CANCELLED: "Đã hủy" };

export function activityPage(root) {
  document.title = "Nhật ký";
  let gone = false;
  const list = h("div", { class: "stack" }, loading());
  const refresh = h("button", { type: "button", onclick: () => load() }, "Tải lại");

  async function load() {
    try {
      const data = await getActivity();
      if (gone) return;
      const body = [];
      if (data.unreadable) body.push(notice(`Có ${data.unreadable} bản ghi không đọc được nên không hiện ở đây.`, "warn"));
      if (data.total > data.events.length) body.push(notice(`Chỉ hiện ${data.events.length} việc mới nhất trong tổng số ${data.total}.`));
      body.push(data.events.length ? h("div", { class: "table-wrap" }, h("table", null,
        h("thead", null, h("tr", null, ["Thời gian", "Loại", "Việc đã xảy ra", "File"].map((t) => h("th", { scope: "col" }, t)))),
        h("tbody", null, data.events.map((e) => h("tr", null,
          h("td", { class: "time muted" }, time(e.at)),
          h("td", null, KIND[e.kind] || e.kind),
          h("td", null, e.kind === "SCAN"
            ? badge(e.status, e.text.replace("Quét file: ", ""))
            : (e.kind === "INVESTIGATION" && e.status
              ? h("div", { class: "row" }, badge(`INV-${e.status}`, INV_LABELS[e.status] || e.status), h("span", null, e.text))
              : e.text)),
          h("td", { class: "name" }, e.file_id ? h("a", { href: `#/file/${e.file_id}` }, e.file_name) : h("span", { class: "muted" }, "Không rõ")))))))
        : empty("Chưa có việc nào", "Các lần quét, điều tra, yêu cầu chặn và hoàn tác sẽ hiện ở đây."));
      list.replaceChildren(...body);
    } catch (e) {
      if (!gone) list.replaceChildren(failed(e, load));
    }
  }

  root.append(h("div", { class: "row between" }, h("h1", null, "Nhật ký"), refresh),
    h("p", { class: "muted" }, "Các lần quét, điều tra, yêu cầu chặn và hoàn tác. Chặn và hoàn tác đều là mô phỏng."),
    h("div", { class: "filters" }), list);
  load();
  return () => { gone = true; };
}
