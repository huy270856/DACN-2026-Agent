import { getHealth } from "./api.js";
import { icon } from "./ui.js";
import { filesPage } from "./pages/files.js";
import { detailPage } from "./pages/detail.js";
import { activityPage } from "./pages/activity.js";
import { scanPage } from "./pages/scan.js";

const main = document.getElementById("main");
let leave = null; // clean-up of the current page (timers)
let first = true;

function route() {
  const [, page = "scan", arg] = location.hash.split("/");
  leave?.();
  const root = document.createElement("div");
  main.replaceChildren(root);
  const current = page === "scan" ? "scan" : page === "activity" ? "activity" : "files";
  for (const a of document.querySelectorAll("nav a")) {
    if (a.dataset.page === current) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  if (page === "scan") leave = scanPage(root);
  else if (page === "file" && arg) leave = detailPage(root, arg);
  else if (page === "activity") leave = activityPage(root);
  else leave = filesPage(root);
  if (!first) {
    scrollTo(0, 0);
    main.focus({ preventScroll: true });
  }
  first = false;
}

async function aiState() {
  const el = document.getElementById("ai-state");
  let text;
  try {
    const s = await getHealth();
    text = s.running_job ? "AI đang điều tra một file" : s.ollama.reachable ? "AI sẵn sàng" : "AI chưa chạy";
  } catch {
    text = "Mất kết nối với dashboard";
  }
  if (el.textContent !== text) el.textContent = text;
}

const themeButton = document.getElementById("theme");
function showTheme() {
  const dark = document.documentElement.dataset.theme === "dark";
  themeButton.textContent = dark ? "Giao diện sáng" : "Giao diện tối";
}
themeButton.addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem("dacn-theme", next); } catch { /* storage can be disabled */ }
  showTheme();
});
document.getElementById("skip").addEventListener("click", (e) => { e.preventDefault(); main.focus(); });
document.getElementById("brand").prepend(icon("shield"));

showTheme();
addEventListener("hashchange", route);
route();
aiState();
setInterval(() => { if (!document.hidden) aiState(); }, 10000);
