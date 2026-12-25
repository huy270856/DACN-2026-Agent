import { getHealth } from "./api.js";
import { icon, pill } from "./ui.js";
import { overviewPage } from "./pages/overview.js";
import { filesPage } from "./pages/files.js";
import { detailPage } from "./pages/detail.js";
import { activityPage } from "./pages/activity.js";
import { scanPage } from "./pages/scan.js";
import { codePage } from "./pages/code.js";

const main = document.getElementById("main");
const crumb = document.getElementById("crumb");
const NAV = { overview: ["Tổng quan", "grid"], scan: ["Quét", "search"], files: ["Kết quả", "list"], activity: ["Nhật ký", "clock"] };
let leave = null; // clean-up of the current page (timers)
let first = true;

function route() {
  const [, page = "overview", arg] = location.hash.split("/");
  leave?.();
  const root = document.createElement("div");
  root.className = "page";
  main.replaceChildren(root);
  const current = page === "file" || page === "code" ? "files" : NAV[page] ? page : "overview";
  for (const a of document.querySelectorAll(".sidebar nav a")) {
    if (a.dataset.page === current) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  crumb.replaceChildren(NAV[current][0], page === "file" ? " / Chi tiết file" : page === "code" ? " / Xem sâu" : "");
  if (page === "scan") leave = scanPage(root);
  else if (page === "file" && arg) leave = detailPage(root, arg);
  else if (page === "code" && arg) leave = codePage(root, arg);
  else if (page === "activity") leave = activityPage(root);
  else if (page === "files") leave = filesPage(root);
  else leave = overviewPage(root);
  if (!first) {
    scrollTo(0, 0);
    main.focus({ preventScroll: true });
  }
  first = false;
}

// AI status pill. Tone + icon + text, never colour alone (badge classes is-ATTENTION / is-ERROR kept for warnings).
async function aiState() {
  const el = document.getElementById("ai-state");
  let text, tone = "muted", name = "spark", warn = "";
  try {
    const s = await getHealth();
    const o = s.ollama || {};
    if (s.running_job) {
      text = "AI đang điều tra"; tone = "primary";
    } else if (o.config_error) {
      text = "Cấu hình AI lỗi"; tone = "error"; name = "cross"; warn = "is-ERROR";
    } else if (!o.reachable) {
      text = "AI chưa chạy"; name = "info";
    } else if (o.model_ready === false) {
      text = `Thiếu model ${o.model || "AI"}`; tone = "attention"; name = "alert"; warn = "is-ATTENTION";
    } else {
      text = "AI sẵn sàng"; tone = "primary";
    }
  } catch {
    text = "Mất kết nối"; tone = "error"; name = "cross"; warn = "is-ERROR";
  }
  if (el.dataset.text === text) return;
  el.dataset.text = text;
  const p = pill(text, tone, name);
  if (warn) p.classList.add(warn);
  el.replaceChildren(p);
}

const themeButton = document.getElementById("theme");
function showTheme() {
  const dark = document.documentElement.dataset.theme === "dark";
  const label = dark ? "Chuyển sang giao diện sáng" : "Chuyển sang giao diện tối";
  themeButton.replaceChildren(icon(dark ? "sun" : "moon"), document.createTextNode(dark ? "Sáng" : "Tối"));
  themeButton.setAttribute("aria-label", label);
  themeButton.title = label;
}
themeButton.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("dacn-theme", next); } catch { /* storage can be disabled */ }
  showTheme();
});
document.getElementById("skip").addEventListener("click", (e) => { e.preventDefault(); main.focus(); });
document.getElementById("brand").prepend(icon("shield"));
for (const a of document.querySelectorAll(".sidebar nav a")) a.prepend(icon(NAV[a.dataset.page][1]));

showTheme();
addEventListener("hashchange", route);
route();
aiState();
setInterval(() => { if (!document.hidden) aiState(); }, 10000);
