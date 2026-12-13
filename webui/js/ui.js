// DOM helpers and components. Text is only ever set through text nodes, so file names and SLM output cannot become markup.
const SVG = "http://www.w3.org/2000/svg";
const PATHS = {
  shield: ["M12 3 5 6v5c0 4.5 3 8.2 7 10 4-1.8 7-5.5 7-10V6z"],
  alert: ["M12 4 2.5 20h19z", "M12 10v4", "M12 17.2v.1"],
  eye: ["M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z", "M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z"],
  cross: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "m9 9 6 6", "m15 9-6 6"],
  info: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 11v5", "M12 7.8v.1"],
  check: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "m8 12.2 2.8 2.8L16 9.6"],
  file: ["M6 3h8l4 4v14H6z", "M14 3v4h4"],
};
const STATUS_ICON = {
  ATTENTION: "alert", NO_ALERT: "eye", ERROR: "cross", TOO_LARGE: "info",
  "INV-NONE": "info", "INV-QUEUED": "info", "INV-RUNNING": "info", "INV-STOPPING": "info",
  "INV-DONE": "check", "INV-FLAGGED": "alert", "INV-FAILED": "cross", "INV-CANCELLED": "info",
};
const TONE_ICON = { NOTABLE: "alert", WEAK: "info", REASSURING: "check" };
const TONE_TEXT = { NOTABLE: "Đáng để ý", WEAK: "Ít ý nghĩa", REASSURING: "Dấu hiệu tốt, chưa đủ để kết luận" };

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

export function icon(name) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon");
  svg.setAttribute("aria-hidden", "true");
  for (const d of PATHS[name]) {
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", d);
    svg.append(p);
  }
  return svg;
}

export function time(iso) {
  const d = new Date(iso);
  if (!iso || isNaN(d)) return "Không rõ";
  return d.toLocaleString("vi-VN", { hour: "2-digit", minute: "2-digit", day: "2-digit", month: "2-digit", year: "numeric" });
}

export const badge = (status, text) => h("span", { class: `badge is-${status}` }, icon(STATUS_ICON[status] || "info"), text);
export const raw = (text) => h("span", { class: "raw" }, text);
export const notice = (text, kind = "") =>
  h("div", { class: `notice ${kind}` }, icon(kind ? "alert" : "info"), h("div", null, text));
export const card = (title, ...body) => h("section", { class: "card stack" }, h("h2", null, title), body);
export const disclosure = (title, ...body) =>
  h("details", null, h("summary", null, title), h("div", { class: "body stack" }, body));

export const loading = () => h("div", { class: "state", role: "status" }, "Đang tải…");
export const empty = (title, text, extra) =>
  h("div", { class: "state stack" }, icon("file"), h("h2", null, title), h("p", { class: "muted" }, text), extra);
export const failed = (error, retry) =>
  h("div", { class: "state stack", role: "alert" }, icon("cross"), h("h2", null, "Không tải được dữ liệu"),
    h("p", null, error.message), h("button", { type: "button", onclick: retry }, "Thử lại"));

export function command({ label, command: text }) {
  const button = h("button", { type: "button", "aria-label": `Chép lệnh: ${label}` }, "Chép lệnh");
  const code = h("code", null, text);
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Đã chép";
    } catch {
      getSelection().selectAllChildren(code);
      button.textContent = "Nhấn Ctrl+C";
    }
    setTimeout(() => { button.textContent = "Chép lệnh"; }, 2500);
  });
  return h("div", { class: "command" }, h("div", { class: "label" }, label), h("div", { class: "line" }, code, button));
}

export function sign(s) {
  return h("li", { class: `sign ${s.tone}` }, icon(TONE_ICON[s.tone] || "info"), h("div", null,
    h("h3", null, s.seen, h("span", { class: "sr-only" }, ` (${TONE_TEXT[s.tone]})`)),
    h("p", null, s.meaning),
    h("p", { class: "muted" }, "Phần mềm bình thường: ", s.common),
    s.values.length > 0 && h("p", { class: "small muted" }, "Nội dung lấy từ file: ", s.values.flatMap((v) => [raw(v), " "]))));
}
