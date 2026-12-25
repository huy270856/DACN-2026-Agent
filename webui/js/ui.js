// DOM helpers and components. Text is only ever set through text nodes, so file names and SLM output cannot become markup.
const SVG = "http://www.w3.org/2000/svg";
// One stroke family: 24x24 grid, 2px round strokes, no fills.
const PATHS = {
  shield: ["M12 3 5 6v5c0 4.5 3 8.2 7 10 4-1.8 7-5.5 7-10V6z"],
  alert: ["M12 4 2.5 20h19z", "M12 10v4", "M12 17.2v.1"],
  eye: ["M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12z", "M12 9.5a2.5 2.5 0 1 0 0 5 2.5 2.5 0 0 0 0-5z"],
  cross: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "m9 9 6 6", "m15 9-6 6"],
  info: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 11v5", "M12 7.8v.1"],
  check: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "m8 12.2 2.8 2.8L16 9.6"],
  file: ["M6 3h8l4 4v14H6z", "M14 3v4h4"],
  grid: ["M4 4h7v7H4z", "M13 4h7v7h-7z", "M4 13h7v7H4z", "M13 13h7v7h-7z"],
  search: ["M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13z", "m15.5 15.5 5 5"],
  list: ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6v.1", "M4 12v.1", "M4 18v.1"],
  clock: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z", "M12 7v5l3 2"],
  folder: ["M3 6h6l2 2h10v11H3z"],
  spark: ["M12 3v4", "M12 17v4", "M3 12h4", "M17 12h4", "m6 6 2.5 2.5", "m15.5 15.5 2.5 2.5", "m18 6-2.5 2.5", "m8.5 15.5-2.5 2.5"],
  lock: ["M6 11h12v10H6z", "M8.5 11V8a3.5 3.5 0 0 1 7 0v3"],
  download: ["M12 4v11", "m7 10 5 5 5-5", "M5 20h14"],
  sun: ["M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z", "M12 2v2", "M12 20v2", "M2 12h2", "M20 12h2", "m5 5 1.4 1.4", "m17.6 17.6 1.4 1.4", "m19 5-1.4 1.4", "M6.4 17.6 5 19"],
  moon: ["M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"],
  arrow: ["M5 12h14", "m13 6 6 6-6 6"],
  play: ["M7 4v16l13-8z"],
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

// ---- TASK 17 components ------------------------------------------------------------------------------------------
export const pageHeader = (title, sub, ...actions) =>
  h("div", { class: "page-header" }, h("div", null, h("h1", null, title), sub && h("p", { class: "muted" }, sub)),
    actions.length > 0 && h("div", { class: "row" }, actions));

// tone: attention | neutral | error | primary | muted
export const statTile = ({ label, value, tone = "muted", iconName = "file", href }) =>
  h(href ? "a" : "div", { class: `stat tone-${tone}`, href },
    h("span", { class: "stat-icon" }, icon(iconName)),
    h("span", { class: "stat-value" }, String(value)),
    h("span", { class: "stat-label" }, label));

export const pill = (text, tone = "muted", iconName = null) =>
  h("span", { class: `pill tone-${tone}` }, iconName ? icon(iconName) : h("span", { class: "dot", "aria-hidden": "true" }), text);

// Real counts only: value/max. Width is set through the CSSOM (CSP forbids style attributes).
export function progress(value, max, label) {
  const pct = max > 0 ? Math.min(100, Math.round((value / max) * 100)) : 0;
  const bar = h("span", { class: "progress-bar" });
  bar.style.setProperty("--w", `${pct}%`);
  return h("div", { class: "progress", role: "progressbar", "aria-label": label,
    "aria-valuemin": "0", "aria-valuemax": String(max), "aria-valuenow": String(value) }, bar);
}

export const emptyState = (iconName, title, text, ...actions) =>
  h("div", { class: "empty" }, h("span", { class: "empty-icon" }, icon(iconName)), h("h2", null, title),
    text && h("p", { class: "muted" }, text), actions.length > 0 && h("div", { class: "row center" }, actions));

// Short result message; polite live region, does not take focus. Stays until replaced or dismissed.
export function toast(text, kind = "") {
  document.querySelector(".toast")?.remove();
  const close = h("button", { type: "button", class: "icon-button", "aria-label": "Đóng thông báo" }, icon("cross"));
  const box = h("div", { class: `toast ${kind}`, role: "status", "aria-live": "polite" }, h("div", { class: "toast-text" }, text), close);
  close.addEventListener("click", () => box.remove());
  document.body.append(box);
  return box;
}

// Native <dialog>: Esc and the Hủy button both close it; focus returns to the opener.
export function modal({ title, body, actions = [], cancelText = "Hủy", onclose, returnFocus }) {
  const opener = document.activeElement;
  const cancel = h("button", { type: "button" }, cancelText);
  const dlg = h("dialog", { class: "modal", "aria-labelledby": "modal-title" },
    h("h2", { id: "modal-title" }, title), h("div", { class: "modal-body stack" }, body),
    h("div", { class: "modal-actions" }, cancel, actions));
  cancel.addEventListener("click", () => dlg.close());
  dlg.addEventListener("close", () => {
    dlg.remove(); onclose?.();
    // The opener may have been redrawn while the dialog was open: fall back to a stable target, then <main>.
    const back = opener?.isConnected ? opener : returnFocus?.() || document.getElementById("main");
    back?.focus?.();
  });
  dlg.cancelButton = cancel; // callers disable it while a request is in flight
  document.body.append(dlg);
  dlg.showModal();
  return dlg;
}
