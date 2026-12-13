import { getActivity } from "../api.js";
import { badge, emptyState, failed, h, icon, loading, notice, pageHeader, time } from "../ui.js";

const KIND = { SCAN: ["Quét", "search"], INVESTIGATION: ["AI điều tra", "spark"], PREVENTION: ["Cách ly", "lock"] };
const INV_LABELS = { DONE: "Đã điều tra", FLAGGED: "Cần xem lại", FAILED: "Thất bại", CANCELLED: "Đã hủy" };

function event(e) {
  const [kind, iconName] = KIND[e.kind] || [e.kind, "info"];
  const what = e.kind === "SCAN"
    ? badge(e.status, e.text.replace("Quét file: ", ""))
    : e.kind === "INVESTIGATION" && e.status
      ? h("span", { class: "row" }, badge(`INV-${e.status}`, INV_LABELS[e.status] || e.status), h("span", null, e.text))
      : h("span", null, e.text);
  return h("li", { class: "event" },
    h("span", { class: "event-dot" }, icon(iconName)),
    h("div", { class: "event-body" },
      h("div", { class: "event-head" }, h("strong", null, kind), h("span", { class: "small muted time" }, time(e.at))),
      h("div", { class: "row" }, what,
        e.file_id ? h("a", { href: `#/file/${e.file_id}`, class: "raw-name" }, e.file_name) : h("span", { class: "muted small" }, "Không rõ file"))));
}

export function activityPage(root) {
  document.title = "Nhật ký";
  let gone = false;
  const list = h("div", { class: "stack" }, loading());
  const refresh = h("button", { type: "button", onclick: () => load() }, icon("clock"), "Tải lại");

  async function load() {
    try {
      const data = await getActivity();
      if (gone) return;
      const body = [];
      if (data.unreadable) body.push(notice(`Có ${data.unreadable} bản ghi không đọc được nên không hiện ở đây.`, "warn"));
      if (data.total > data.events.length) body.push(notice(`Chỉ hiện ${data.events.length} việc mới nhất trong tổng số ${data.total}.`));
      body.push(data.events.length
        ? h("section", { class: "card" }, h("ol", { class: "plain feed" }, data.events.map(event)))
        : emptyState("clock", "Chưa có việc nào", "Các lần quét, điều tra và cách ly sẽ hiện ở đây."));
      list.replaceChildren(...body);
    } catch (e) {
      if (!gone) list.replaceChildren(failed(e, load));
    }
  }

  root.append(pageHeader("Nhật ký", "Các lần quét, AI điều tra và cách ly, mới nhất ở trên.", refresh), list);
  load();
  return () => { gone = true; };
}
