// TASK 22B "Xem sâu": static code view of one scanned file, for a human reader. The file is never run.
// Everything that comes from the file (function names, strings, pseudocode) is put in the page with textContent
// only (h()/raw()), never as HTML markup. Chains are fixed code findings (code-chain-rules-v1), not an AI verdict.
import { ApiError, getCodeView, startCodeView } from "../api.js";
import { h, icon, raw, notice, loading, failed, pill, disclosure } from "../ui.js";

const RUNNING_POLL_MS = 3000;

export function codePage(root, id) {
  let timer = null, gone = false;
  document.title = "Xem sâu";
  root.append(loading());

  const back = () => h("p", { class: "back" }, h("a", { href: `#/file/${encodeURIComponent(id)}` }, "← Chi tiết file"));

  function codeBlock(f) {
    const label = f.code_kind === "PSEUDO_C" ? "Mã giả do Ghidra dựng lại (không phải mã nguồn gốc)"
      : "Các lời gọi trong phương thức .NET (không có mã giả cho .NET)";
    const pre = h("pre", { class: "code-view", tabindex: "0", "aria-label": `Mã của hàm ${f.name}` });
    pre.textContent = f.code || "(trống)";
    return h("div", { class: "stack" }, h("p", { class: "small muted" }, label, f.truncated ? " · đã cắt bớt" : ""), pre);
  }

  function fnCard(f, chains) {
    const mine = chains.filter((c) => c.function_id === f.id);
    return h("section", { class: "card stack", id: `fn-${f.id}` },
      h("h2", { class: "section-head" }, icon("file"), raw(`${f.id} · ${f.name}`)),
      h("p", { class: "small muted" }, "Địa chỉ ", raw(f.address), f.size_bytes != null ? ` · ${f.size_bytes} byte` : "",
        ` · ${f.signals} dấu hiệu`),
      mine.length > 0 && h("ul", { class: "stack" }, mine.map((c) => h("li", null, pill("Chuỗi hành vi", "attention", "alert"), " ", c.text))),
      f.apis.length > 0 && h("div", null, h("h3", null, "Hàm Windows/.NET đáng chú ý mà nó gọi"),
        h("ul", null, f.apis.map((a) => h("li", null, raw(a.name), h("span", { class: "small muted" }, ` (${a.group})`))))),
      f.strings.length > 0 && h("div", null, h("h3", null, "Chuỗi trong hàm"),
        h("ul", null, f.strings.map((s) => h("li", null, raw(s.value),
          s.groups.length > 0 && h("span", { class: "small muted" }, ` (${s.groups.join(", ")})`))))),
      f.callers.length > 0 && disclosure(`Được gọi từ (${f.callers.length})`, h("ul", null, f.callers.map((c) => h("li", null, raw(c))))),
      f.other_calls.length > 0 && disclosure(`Các lời gọi khác (${f.other_calls.length})`, h("ul", null, f.other_calls.map((c) => h("li", null, raw(c))))),
      codeBlock(f));
  }

  function draw(d) {
    document.title = `${d.name} - Xem sâu`;
    const st = d.status;
    const v = d.view;
    const runBtn = h("button", { type: "button", class: "primary", id: "code-view-run" }, icon("search"),
      st.state === "FAILED" ? "Xem sâu lại" : v ? "Đọc lại mã" : "Bắt đầu xem sâu");
    const msg = h("div", { role: "status", "aria-live": "polite" });
    runBtn.onclick = async () => {
      runBtn.disabled = true;
      msg.textContent = "Đang bắt đầu…";
      try { await startCodeView(id); if (!gone) load(); }
      catch (e) { runBtn.disabled = false; msg.replaceChildren(notice(e.message, "error")); }
    };
    const running = st.state === "RUNNING";
    const tone = { DONE: "", RUNNING: "", NONE: "" }[st.state] ?? (st.state === "NOT_AVAILABLE" || st.state === "TOO_LARGE" ? "warn" : "error");
    const head = h("section", { class: "card stack" },
      h("h1", null, "Xem sâu: ", raw(d.name)),
      h("p", { class: "muted" }, "Đọc mã của file bằng REA/Ghidra mà không chạy file. Chọn tối đa 8 hàm có nhiều dấu hiệu nhất để bạn tự đọc. ",
        "Đây không phải kết luận file có độc hay không."),
      notice(st.text + (st.error && st.state !== "DONE" ? ` (${st.error})` : "") +
        (st.duration_s != null && !running ? ` · ${st.duration_s} giây` : ""), tone),
      !running && h("div", null, runBtn), msg);
    const parts = [back(), head];
    if (v && !running) {
      if (v.status === "OK" && v.partial) parts.push(notice("Hết thời gian cho phép nên việc tìm hàm dừng sớm: danh sách dưới đây có thể chưa đủ.", "warn"));
      // TASK 22E: the status line above already explains a failed run; an older successful result is labelled.
      if (v.status === "OK" && st.state !== "DONE") parts.push(notice("Bên dưới là kết quả của lần Xem sâu thành công trước đó.", "warn"));
      if (v.status !== "OK") {
        if (st.state === "DONE") parts.push(notice("Lần đọc mã gần nhất không hoàn tất nên không có hàm nào để hiện.", "warn"));
      } else if (!v.functions.length && v.code_sections === 0) {
        parts.push(notice("File này không chứa mã máy (chỉ chứa tài nguyên như ngôn ngữ, hình ảnh), nên không có hàm để đọc."));
      } else if (!v.functions.length) {
        parts.push(notice("Ghidra đã đọc xong mã của file nhưng không thấy hàm nào gọi hàm Windows đáng chú ý hoặc chứa địa chỉ web, IP, khóa Run hay thư mục hệ thống. Điều này không chứng minh file an toàn."));
      } else {
        parts.push(h("section", { class: "card stack" },
          h("h2", { class: "section-head" }, icon("alert"), "Chuỗi hành vi tìm thấy"),
          v.chains.length ? h("ul", { class: "stack" }, v.chains.map((c) => h("li", null,
            h("a", { href: `#/code/${encodeURIComponent(id)}`, onclick: (e) => { e.preventDefault(); document.getElementById(`fn-${c.function_id}`)?.scrollIntoView(); document.getElementById(`fn-${c.function_id}`)?.querySelector("pre")?.focus(); } }, c.function_id),
            ": ", c.text, h("span", { class: "small muted" }, ` · ${c.scope}`))))
            : h("p", { class: "muted" }, "Không hàm nào khớp các chuỗi hành vi đã định sẵn."),
          h("p", { class: "small muted" }, "Chuỗi hành vi là quy tắc cố định chạy trên mã, không phải nhận định của AI. Chỉ là điểm để bạn đọc kỹ hơn."),
          h("p", { class: "small muted" }, `${v.target_kind === "NET" ? "File .NET" : "File Windows thường"} · ${v.functions.length} trên ${v.candidates_total} hàm có dấu hiệu · REA ${v.rea_version}, Ghidra ${v.ghidra_version}`)));
        for (const f of v.functions) parts.push(fnCard(f, v.chains));
      }
      parts.push(h("p", { class: "small muted" }, "Tên hàm, chuỗi và mã lấy từ file: dữ liệu chưa được tin cậy (UNTRUSTED_CONTENT), chỉ hiện dưới dạng chữ."));
    }
    root.replaceChildren(...parts);
    if (running) timer = setTimeout(() => { if (!gone && !document.hidden) load(); else if (!gone) timer = setTimeout(load, RUNNING_POLL_MS); }, RUNNING_POLL_MS);
  }

  async function load() {
    clearTimeout(timer);
    try {
      const d = await getCodeView(id);
      if (!gone) draw(d);
    } catch (e) {
      if (gone) return;
      root.replaceChildren(back(), failed(e instanceof ApiError ? e : new ApiError("ERR", String(e)), load));
    }
  }
  load();
  return () => { gone = true; clearTimeout(timer); };
}
