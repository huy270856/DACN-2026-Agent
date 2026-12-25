// TASK 28 "Trợ lý AI (nghiên cứu)": questions about one scanned file, inside the detail page. Off until the user accepts the warning.
// The panel is one element that lives as long as the page: detail.js puts it back after each redraw, so a draft and open folds stay.
// Text from the file and from the AI goes in only as text nodes (h()/raw()). Sentences of the AI always carry the mark "AI viết".
import { askChat, cancelChat, deeperChat, getChat, getChatSetting, rateChat, retryChatCode, setChatSetting } from "../api.js";
import { disclosure, h, icon, notice, pill, raw } from "../ui.js";

const POLL_MS = 1000, HIDDEN_POLL_MS = 4000, OFFLINE_POLL_MS = 5000, OPEN_TURNS = 3, SHOWN_QUESTIONS = 3, LONG_CHARS = 200;
const QUESTIONS = ["File này dùng để làm gì?", "Ai làm ra file này?", "Nó có kết nối mạng hay gửi gì đi không?", "Nó có thể đọc hay sửa file nào trên máy tôi?",
  "Nó có tự chạy khi bật máy không?", "Nó có theo dõi bàn phím hay màn hình không?", "File này có an toàn không?"];
const RATINGS = [["CORRECT", "Đúng"], ["WRONG", "Sai"], ["UNCLEAR", "Khó hiểu"]];
const RUNNING = ["RUNNING", "STOPPING"];

// ---- pure helpers
const same = (q) => q.toLowerCase().normalize("NFC").replace(/[^\p{L}\p{N}]+/gu, " ").trim();

/** General questions that were not asked yet; on an alerted file the one about safety comes first. */
export function nextQuestions(asked, alerted) {
  const old = new Set(asked.map(same));
  const all = alerted ? [QUESTIONS.at(-1), ...QUESTIONS.slice(0, -1)] : QUESTIONS;
  return all.filter((q) => !old.has(same(q))).slice(0, SHOWN_QUESTIONS);
}

/** Text of code with «words of the file» inside -> [text, {quote}, ...] */
export const parts = (text) => String(text).split(/(«[^»]*»)/).filter(Boolean).map((p) => (p[0] === "«" && p.at(-1) === "»" ? { quote: p.slice(1, -1) } : p));

export const elapsed = (ms) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s} giây` : `${Math.floor(s / 60)} phút ${s % 60} giây`;
};

/** What happens now, in one line, for a question that runs */
export function progressLine(job) {
  if (job.state === "STOPPING") return "Đang dừng câu hỏi";
  const last = job.steps.at(-1);
  if (!last) return "AI đang đọc câu hỏi và chọn việc cần xem";
  if (last.state === "DONE") return "AI đang đọc kết quả và chọn việc tiếp theo";
  return last.tool ? "Đang xem file" : "AI đang viết câu trả lời";
}

// ---- pieces of one answer
const mixed = (text) => parts(text).map((p) => (p.quote === undefined ? p : raw(p.quote)));
const byAi = () => pill("AI viết", "primary", "spark");
const byApp = () => pill("Ứng dụng viết", "muted", "info");

function long(text) {
  const p = h("p", { class: "chat-long" }, mixed(text));
  if (text.length <= LONG_CHARS) return p;
  p.classList.add("clamped");
  const more = h("button", { type: "button", class: "chat-more", "aria-expanded": "false" }, "Xem hết");
  more.addEventListener("click", () => {
    const open = !p.classList.toggle("clamped");
    more.textContent = open ? "Thu gọn" : "Xem hết";
    more.setAttribute("aria-expanded", String(open));
  });
  return [p, more];
}

function stepLine(s) {
  const got = s.message || (s.added > 0 ? `Đọc được ${s.added} điều mới.` : "Không có thêm điều gì mới.");
  return h("li", null, h("strong", null, s.label), s.looked_for && [": ", mixed(s.looked_for)], ". ", got, " ",
    h("span", { class: "small muted" }, s.by_code ? "(ứng dụng chọn bước này)" : "(AI chọn bước này)"));
}

/** One stored question with its answer. `actions` holds what the page adds below it. */
export function turnView(t, alerted = false, actions = []) {
  const cards = [...t.evidence, ...t.not_seen];
  const number = new Map(cards.map((c, i) => [c.id, i + 1]));
  const row = new Map(cards.map((c) => [c.id, h("li", { tabindex: "-1", value: String(number.get(c.id)) }, long(c.text), c.note && h("p", { class: "small muted" }, `Lưu ý: ${c.note}.`))]));
  const list = (cs) => h("ol", { class: "chat-cards" }, cs.map((c) => row.get(c.id)));
  const basis = cards.length > 0 && disclosure(`Căn cứ (${cards.length})`, t.evidence.length > 0 && list(t.evidence),
    t.means.length > 0 && [h("h4", null, "Hiểu thế nào cho đúng"), h("ul", null, t.means.map((m) => h("li", null, mixed(m))))],
    t.not_seen.length > 0 && [h("h4", null, "Đã tìm nhưng không thấy"), list(t.not_seen)]);
  const cite = (id) => {
    if (!number.has(id)) return null;
    return h("button", { type: "button", class: "cite", "aria-label": `Xem căn cứ số ${number.get(id)}`, onclick: () => { basis.open = true; row.get(id).focus(); } }, String(number.get(id)));
  };
  const said = t.answer.length > 0;
  const steps = t.steps.filter((s) => s.tool);
  const missing = (u) => (t.gap && u.endsWith(t.gap) ? [mixed(u), " ", byAi()] : mixed(u));
  return h("article", { class: "chat-turn", "aria-label": `Câu hỏi: ${t.question}` },
    h("p", { class: "chat-question" }, h("span", { class: "small muted" }, t.deeper ? "Xem kỹ hơn câu: " : "Bạn hỏi: "), t.question),
    t.stored_only && h("p", { class: "small muted" }, t.stored_only.text),
    t.lead.map((l) => notice(l, alerted ? "warn" : "")), t.advice && h("p", null, h("strong", null, "Nên làm gì: "), t.advice), t.ai_note && h("p", { class: "small muted" }, t.ai_note),
    h("div", { class: said ? "chat-answer" : "chat-answer by-app" }, said ? byAi() : byApp(),
      said ? t.answer.map((s) => h("p", null, mixed(s.text), " ", h("span", { class: "cites" }, [...new Set(s.evidence)].map(cite)))) : h("p", null, t.message)),
    !t.lead.includes(t.detector) && h("p", { class: "small muted" }, t.detector),
    t.notice && h("p", { class: "small muted" }, t.notice),
    said && !steps.length && h("p", { class: "small muted" }, "AI trả lời từ những gì đã xem ở các câu trước, không xem thêm file."),
    h("div", { class: "chat-folds" }, basis,
      t.unknown.length > 0 && disclosure(`Điều chưa biết (${t.unknown.length})`, h("ul", null, t.unknown.map((u) => h("li", null, missing(u))))),
      steps.length > 0 && disclosure(`Đã xem những gì (${steps.length})`, h("ol", { class: "stack" }, steps.map(stepLine)), h("p", { class: "small muted" }, t.stop.text)),
      disclosure("Chi tiết kỹ thuật", h("p", { class: "small muted" }, `Model ${t.model.name} (${t.model.digest}) · ${t.seconds} giây. Nội dung lấy từ file là dữ liệu chưa được tin cậy.`),
        steps.length > 0 && h("ul", null, steps.map((s) => h("li", null, raw([s.tool, s.value].filter(Boolean).join(" ")), s.scope && ` ${s.scope}`))),
        t.technical.length > 0 && h("ul", null, t.technical.map((x) => h("li", null, raw(x.raw), " ", h("span", { class: "small muted" }, x.evidence_id)))))),
    actions);
}

// ---- the panel
export function chatPanel(scanId) {
  let gone = false, asking = false, timer = null, view = null, drawn = "", lastSaid = "", lost = false, clock = null;
  const live = h("div", { class: "sr-only", role: "status", "aria-live": "polite" });
  const body = h("div", { class: "stack" }, h("p", { class: "muted" }, "Đang tải…"));
  const el = h("section", { class: "card section", id: "sec-chat" }, h("h2", { class: "section-head" }, icon("spark"), "Trợ lý AI (nghiên cứu)"), body, live);
  const say = (text) => { if (text !== lastSaid) { lastSaid = text; live.textContent = text; } };

  const bar = h("div"), turns = h("div", { class: "stack" }), work = h("div"), state = h("div", { class: "stack" }), problem = h("div", { role: "alert" });
  const chips = h("div", { class: "row chat-chips" });
  const input = h("textarea", { id: "chat-question", rows: "2", maxlength: "1000", placeholder: "Ví dụ: File này dùng để làm gì?" });
  const send = h("button", { type: "submit", class: "primary" }, "Hỏi");
  const hint = h("p", { class: "small muted", id: "chat-hint" });
  input.setAttribute("aria-describedby", "chat-hint");
  const form = h("form", { class: "stack chat-form" }, h("label", { for: "chat-question" }, "Hỏi về file này"), h("div", { class: "chat-line" }, input, send), hint);

  form.addEventListener("submit", (e) => { e.preventDefault(); ask(input.value, true); });
  input.addEventListener("keydown", (e) => {                 // Enter also ends a word of a Vietnamese keyboard, and must not send then
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); form.requestSubmit(); }
  });

  const fail = (e) => { if (!gone) problem.replaceChildren(notice(e.message, "error")); };
  async function act(call, button) {
    if (button) button.disabled = true;
    problem.replaceChildren();
    try { await call(); return true; } catch (e) { fail(e); return false; } finally { if (button) button.disabled = false; await refresh(); }
  }

  const ready = () => view && view.can_ask.allowed && view.model.ready;
  async function ask(question, typed) {
    if (!ready() || !question.trim()) { input.focus(); return; }
    if (asking) return;                                      // Enter pressed again before the server answered
    asking = true;
    try { if (await act(() => askChat(scanId, question), send) && typed) input.value = ""; } finally { asking = false; }
    if (!gone) work.querySelector("button")?.focus({ preventScroll: true });
  }

  // ---- off
  function off(setting) {
    const button = h("button", { type: "button", class: "primary" }, icon("check"), "Tôi hiểu, bật trợ lý");
    button.addEventListener("click", async () => { if (await act(() => setChatSetting(true, setting.warning.version), button) && !gone) input.focus({ preventScroll: true }); });
    body.replaceChildren(h("p", null, "Hỏi về file này bằng lời thường. AI chạy trên máy này, tự chọn cách xem file rồi trả lời kèm căn cứ. File chỉ được đọc, không được chạy."),
      notice(setting.warning.text, "warn"), h("div", null, button), h("p", { class: "small muted" }, "Đang tắt. Bật rồi vẫn tắt lại được bất cứ lúc nào."), problem);
    view = null; drawn = "";
  }

  // ---- on
  function drawBar() {
    if (bar.firstChild) return;
    const button = h("button", { type: "button" }, "Tắt trợ lý");
    button.addEventListener("click", () => act(() => setChatSetting(false, null), button));
    bar.append(h("div", { class: "chat-warning" }, h("p", { class: "small" }, icon("alert"), "Đang thử nghiệm: AI có thể trả lời sai hoặc thiếu. Câu trả lời không phải kết quả quét."), button));
  }

  function rate(t) {
    const note = h("div", { class: "row", hidden: true }), done = h("span", { class: "small", role: "status" });
    let chosen = t.rating;
    const buttons = RATINGS.map(([value, text]) => {
      const b = h("button", { type: "button", "aria-pressed": String(value === chosen) }, text);
      b.addEventListener("click", () => save(value, ""));
      return [value, b];
    });
    const text = h("input", { type: "text", maxlength: "1000", id: `note-${t.turn_id}`, placeholder: "Sai hoặc khó hiểu ở đâu?" });
    const more = h("button", { type: "button" }, "Gửi ghi chú");
    more.addEventListener("click", () => text.value.trim() && save(chosen, text.value));
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); more.click(); } });
    note.append(h("label", { for: `note-${t.turn_id}`, class: "small" }, "Ghi chú (không bắt buộc):"), text, more);
    async function save(value, comment) {
      try {
        await rateChat(scanId, t.turn_id, value, comment);
        chosen = value;
        for (const [v, b] of buttons) b.setAttribute("aria-pressed", String(v === value));
        done.textContent = comment ? "Đã lưu ghi chú." : "Đã lưu đánh giá.";
        note.hidden = Boolean(comment);
        if (comment) buttons.find(([v]) => v === value)[1].focus();
      } catch (e) { done.textContent = e.message; }
    }
    return h("div", { class: "stack chat-rate" }, h("div", { class: "row chips", role: "group", "aria-label": "Đánh giá câu trả lời" }, h("span", { class: "small muted" }, "Câu trả lời này:"), buttons.map(([, b]) => b), done), note);
  }

  function drawTurns() {
    const key = JSON.stringify([view.turns.map((t) => [t.turn_id, t.answer.length]), view.left_out]);
    if (key === drawn) return;                               // the folds that the user opened stay open
    drawn = key;
    const nodes = view.turns.map((t) => turnView(t, view.detector.alerted, [rate(t)]));
    const old = nodes.slice(0, -OPEN_TURNS);
    turns.replaceChildren(...[view.left_out > 0 && notice(`Có ${view.left_out} phần của cuộc trò chuyện cũ không hiện lại được, vì không còn khớp với hồ sơ của file.`),
      old.length > 0 && disclosure(`Xem ${old.length} câu hỏi trước`, old), ...nodes.slice(-OPEN_TURNS)].filter(Boolean));
  }

  function drawWork() {
    const job = view.job;
    if (job && RUNNING.includes(job.state)) {
      if (work.dataset.job !== job.job_id) {
        const stop = h("button", { type: "button" }, "Dừng câu hỏi");
        stop.addEventListener("click", () => { input.focus({ preventScroll: true }); act(() => cancelChat(scanId)); });
        clock = h("span", { class: "small muted" });
        work.replaceChildren(h("div", { class: "chat-turn" }, h("p", { class: "chat-question" }, h("span", { class: "small muted" }, job.deeper ? "Xem kỹ hơn câu: " : "Bạn hỏi: "), job.question),
          h("div", { class: "row" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("strong", { class: "now" }), clock),
          h("ol", { class: "chat-steps" }), h("div", { class: "row" }, stop, h("span", { class: "small muted" }, "Thường mất từ nửa phút đến vài phút. Có thể rời trang rồi quay lại."))));
        work.dataset.job = job.job_id;
      }
      const now = progressLine(job), steps = job.steps.filter((s) => s.tool);
      work.querySelector(".now").textContent = now;
      work.querySelector(".row button").disabled = job.state === "STOPPING";
      clock.textContent = elapsed(Date.now() - Date.parse(job.started_at));
      work.querySelector(".chat-steps").replaceChildren(...steps.map((s) => (s.state === "DONE" ? stepLine(s)
        : h("li", null, h("strong", null, s.label), s.looked_for && [": ", mixed(s.looked_for)], "…", s.tool === "deep_code" && " Bước này có thể mất vài phút."))));
      const step = steps.at(-1);
      return say(step && step.state !== "DONE" ? `Đang xem: ${step.label}` : now);
    }
    if (work.contains(document.activeElement)) input.focus({ preventScroll: true });      // the button that had the focus goes away
    if (work.dataset.job && work.dataset.job !== "ended") say(job?.turn_id ? "Đã có câu trả lời." : job?.message || "Câu hỏi đã kết thúc.");
    work.dataset.job = "ended";
    if (!job || job.turn_id && view.turns.some((t) => t.turn_id === job.turn_id)) return work.replaceChildren();
    const again = h("button", { type: "button", disabled: !ready() }, "Hỏi lại câu này");
    again.addEventListener("click", () => ask(job.question, false));
    work.replaceChildren(h("div", { class: "chat-turn" }, h("p", { class: "chat-question" }, h("span", { class: "small muted" }, "Bạn hỏi: "), job.question),
      view.detector.alerted && notice(view.detector.text, "warn"), notice(job.message, job.state === "FAILED" || job.state === "TIMEOUT" ? "error" : ""),
      !view.detector.alerted && h("p", { class: "small muted" }, view.detector.text), h("div", null, again)));
  }

  function drawState() {
    const { can_ask: can, model, code, job } = view, running = job && RUNNING.includes(job.state), out = [];
    const button = (text, call) => { const b = h("button", { type: "button" }, text); b.addEventListener("click", () => act(call, b)); return h("div", null, b); };
    if (!running) {
      if (!can.allowed) out.push(notice([can.text, view.busy_with && [" ", h("a", { href: `#/file/${encodeURIComponent(view.busy_with.scan_id)}` }, "Mở file đó"), ": ", raw(view.busy_with.name)]], "warn"), button("Kiểm tra lại", async () => {}));
      else if (!model.ready) out.push(notice(model.text, "warn"), button("Kiểm tra lại", async () => {}));
      else if (can.text) out.push(notice(can.text, "warn"));
      else if (code.text) out.push(h("p", { class: "small muted" }, code.text), code.can_retry && button("Cho AI thử đọc mã lại", () => retryChatCode(scanId)));
    }
    const deep = !running && ready() && view.can_deepen && !can.text && view.turns.length > 0;
    const more = deep && h("button", { type: "button" }, icon("search"), "Phân tích sâu hơn");
    if (more) more.addEventListener("click", () => act(() => deeperChat(scanId), more));
    const asked = view.turns.map((t) => t.question);
    chips.replaceChildren(...(ready() && !running ? [more, ...nextQuestions(asked, view.detector.alerted).map((q) => h("button", { type: "button", class: "chat-chip", onclick: () => ask(q, false) }, q))].filter(Boolean) : []));
    state.replaceChildren(...out.filter(Boolean));
    send.disabled = !ready();
    hint.textContent = running ? "Chờ câu đang trả lời xong, hoặc dừng nó, rồi hỏi câu mới." : !ready() ? "Lúc này chưa hỏi được, lý do ở ngay phía trên." : more ? "«Phân tích sâu hơn» cho AI xem thêm về câu vừa hỏi. Câu hỏi tiếp dùng lại những gì đã xem." : "Bấm Enter để hỏi, Shift + Enter để xuống dòng.";
  }

  async function refresh() {
    clearTimeout(timer);
    let wait = 0;
    try {
      const setting = (await getChatSetting()).research_chat;
      if (gone) return;
      if (!setting.enabled) return off(setting);
      const next = await getChat(scanId);
      if (gone) return;
      view = next;
      if (!form.isConnected || form.parentElement !== body) body.replaceChildren(bar, turns, work, state, problem, chips, form);
      drawBar(); drawTurns(); drawWork(); drawState();
      if (lost) { lost = false; problem.replaceChildren(); }
      if (view.job && RUNNING.includes(view.job.state)) wait = document.hidden ? HIDDEN_POLL_MS : POLL_MS;
      else if (!view.can_ask.allowed) wait = OFFLINE_POLL_MS;                    // something else works on a file now, and ends by itself
    } catch (e) {
      if (gone) return;
      const again = h("button", { type: "button" }, "Thử lại");
      again.addEventListener("click", refresh);
      if (view) { fail(e); lost = true; wait = OFFLINE_POLL_MS; } else body.replaceChildren(notice(e.message, "error"), h("div", null, again));
    }
    if (wait) timer = setTimeout(refresh, wait);
  }
  return { el, refresh, stop: () => { gone = true; clearTimeout(timer); } };
}
