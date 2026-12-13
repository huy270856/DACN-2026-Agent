import { pickTarget, submitScan, getUserJobs, cancelUserJob, getWatches, startWatch, stopWatch } from "../api.js";
import { card, h, notice, raw } from "../ui.js";

const STATES = { QUEUED: "Đang chờ", RUNNING: "Đang quét", STOPPING: "Đang chờ dừng",
  COMPLETED: "Đã xử lý xong", PARTIAL: "Đã xử lý, có file lỗi", FAILED: "Không quét được",
  CANCELLED: "Đã dừng", INTERRUPTED: "Bị gián đoạn; cần bắt đầu lượt mới" };
let selected = null;

export function scanPage(root) {
  document.title = "Quét file hoặc thư mục";
  let gone = false, timer = null, seen = "", submission = null;
  const feedback = h("div", { id: "scan-feedback", role: "status", "aria-live": "polite" });
  const target = h("div", { class: "stack" });
  const mode = h("select", { id: "scan-mode" }, h("option", { value: "FAST" }, "Quét nhanh — chưa gọi AI"),
    h("option", { value: "FULL" }, "Quét đầy đủ — có AI, lâu hơn"));
  const limit = h("input", { id: "scan-limit", type: "number", min: "1", max: "500", value: "50",
    "aria-describedby": "folder-scope scan-feedback" });
  const start = h("button", { type: "button", class: "primary" }, "Bắt đầu quét");
  const watch = h("button", {type:"button"},"Theo dõi thư mục này");
  const watchesBox=h("div",{class:"stack"});
  const jobsBox = h("div", { class: "stack" });
  const jobsStatus = h("p", { class: "muted", role: "status" });
  let pickButtons = [];

  function showTarget() {
    target.replaceChildren(selected ? h("p", null, "Đã chọn: ", raw(selected.display_path)) : h("p", { class: "muted" }, "Chưa chọn file hoặc thư mục."));
    start.disabled = !selected;
    limit.disabled = selected?.kind !== "FOLDER";
    watch.disabled=selected?.kind!=="FOLDER";
  }
  function error(e) {
    feedback.replaceChildren(notice("Chưa thực hiện được thao tác. Hãy kiểm tra cửa sổ chọn file, chọn lại hoặc thử lại.", "error"),
      h("details", null, h("summary", null, "Chi tiết lỗi"), raw(e.message)));
  }
  async function pick(kind) {
    pickButtons.forEach((b) => { b.disabled = true; });
    start.disabled = true;
    feedback.textContent = "Đang mở cửa sổ chọn trên máy. Bạn có thể bấm Hủy trong cửa sổ đó.";
    try {
      const result = await pickTarget(kind);
      if (gone) return;
      if (!result.cancelled) { selected = result.selection; submission = null; }
      feedback.textContent = result.cancelled ? "Đã hủy chọn. Chưa bắt đầu quét." : "Đã chọn. Kiểm tra chế độ rồi bắt đầu quét.";
    } catch (e) { if (!gone) error(e); }
    finally {
      if (!gone) { pickButtons.forEach((b) => { b.disabled = false; }); showTarget(); }
    }
  }
  pickButtons = [h("button", { type: "button", onclick: () => pick("FILE") }, "Chọn file"),
    h("button", { type: "button", onclick: () => pick("FOLDER") }, "Chọn thư mục")];
  start.addEventListener("click", async () => {
    if (!selected) return;
    const n = selected.kind === "FOLDER" ? Number(limit.value) : 1;
    if (!Number.isInteger(n) || n < 1 || n > 500) {
      limit.setAttribute("aria-invalid", "true");
      feedback.textContent = "Giới hạn cần là số nguyên từ 1 đến 500.";
      limit.focus(); return;
    }
    limit.removeAttribute("aria-invalid");
    const signature = `${selected.selection_id}/${mode.value}/${n}`;
    if (submission?.signature !== signature) submission = { signature, key: crypto.randomUUID() };
    start.disabled = true;
    try {
      await submitScan(selected.selection_id, mode.value, n, submission.key);
      if (gone) return;
      selected = null;
      feedback.textContent = "Đã nhận tác vụ. Tiến độ và kết quả nằm bên dưới; có thể chuyển trang rồi quay lại.";
      showTarget(); await loadJobs();
    } catch (e) { if (!gone) { error(e); showTarget(); } }
  });
  watch.addEventListener("click",async()=>{
    if(selected?.kind!=="FOLDER")return;
    watch.disabled=true;
    try{
      await startWatch(selected.selection_id,mode.value,crypto.randomUUID());
      feedback.textContent="Đang theo dõi file mới hoặc thay đổi, chỉ trong thư mục đã chọn. Các lượt quét thủ công vẫn dùng được.";
      selected=null;showTarget();await loadJobs();
    }catch(e){if(!gone){error(e);showTarget();}}
  });

  async function stop(j) {
    try { await cancelUserJob(j.job_id); if (!gone) await loadJobs(); }
    catch (e) { if (!gone) error(e); }
  }
  async function loadJobs() {
    clearTimeout(timer);
    try {
      const data = await getUserJobs();
      const watched=await getWatches();
      if (gone) return;
      const WATCH_STATES={STARTING:"Đang mở theo dõi",RUNNING:"Đang theo dõi",STOPPING:"Đang dừng nhận file",STOPPED:"Đã dừng theo dõi",INTERRUPTED:"Bị gián đoạn; cần bắt đầu lại",FAILED:"Theo dõi gặp lỗi"};
      watchesBox.replaceChildren(...watched.watches.map(w=>{
        const m=w.metrics,o=m.observation||{};
        return card(w.name,h("p",null,h("strong",null,WATCH_STATES[w.state]||w.state)," · ",w.mode==="FAST"?"Quét nhanh":"Quét có AI"),
          raw(w.display_path),h("p",null,`${o.events_emitted||0} sự kiện; gộp ${o.events_coalesced||0}; đã nhận ${m.jobs_submitted||0} tác vụ; đang chờ/chạy ${w.pending_jobs}.`),
          h("p",{class:"muted small"},`Hàng đợi đầy: ${m.dropped_queue_full||0}; chưa nhận khi dừng: ${m.dropped_after_stop||0}; lỗi nhận file: ${m.enqueue_failures||0}. Tối đa 2 tác vụ theo dõi chờ/chạy; quét thủ công được ưu tiên lượt kế tiếp.`),
          h("p",{class:"muted small"},`Chưa giao từ hàng quan sát: ${o.dropped_queue_full||0}; thông báo tràn bộ đệm: ${o.watcher_overflows||0}; lỗi theo dõi: ${(m.watcher_errors||0)+(o.errors||0)}; còn trong hàng quan sát lúc dừng: ${o.pending_at_stop||0}. Theo dõi có thể bỏ lỡ sự kiện khi quá tải.`),
          ["STARTING","RUNNING","STOPPING"].includes(w.state)&&h("button",{type:"button",disabled:w.state==="STOPPING",onclick:async()=>{try{await stopWatch(w.watch_id);await loadJobs();}catch(e){error(e);}}},"Dừng theo dõi"),
          w.state==="STOPPED"&&w.pending_jobs>0&&h("p",null,"Đã dừng nhận file mới. Các tác vụ đã nhận vẫn tiếp tục; có thể dừng từng tác vụ bên dưới."),
          w.error&&notice(w.error,"error"));
      }));
      const signature = JSON.stringify(data.jobs);
      if (signature !== seen) {
        seen = signature;
        jobsStatus.textContent = data.jobs.length ? `${data.jobs.length} tác vụ gần đây. Trạng thái được lưu trên máy.` : "Chưa có tác vụ nào từ giao diện này.";
        jobsBox.replaceChildren(...data.jobs.map((j) => {
          const c = j.counts, running = ["QUEUED", "RUNNING", "STOPPING"].includes(j.state);
          return card(j.name, h("p", null, h("strong", null, STATES[j.state] || j.state), " · ", j.mode === "FAST" ? "Quét nhanh" : j.mode === "AI" ? "Điều tra AI" : "Có AI"),
            h("p", null, `Đã xử lý ${c.processed}/${c.planned} file; lỗi ${c.failed}; chưa xử lý ${c.pending}.`),
            j.kind === "FOLDER" && h("p", { class: "muted small" },
              `Phát hiện ${c.discovered} mục, phù hợp ${c.eligible}; bỏ qua ${c.skipped_unsupported} mục không hỗ trợ và ${c.skipped_limit} file vượt giới hạn.`),
            running && h("p", { class: "muted" }, "Không đoán phần trăm tiến độ AI. Nếu dừng, hệ thống chờ file hiện tại xử lý xong."),
            running && h("button", { type: "button", disabled: j.cancel_requested, onclick: () => stop(j) },
              j.cancel_requested ? "Đã yêu cầu dừng" : "Dừng sau file hiện tại"),
            j.error && h("details", null, h("summary", null, "Chi tiết lỗi tác vụ"), raw(j.error)),
            j.results.length > 0 && h("ul", null, j.results.map((r) => h("li", null,
              r.scan_id ? h("a", { href: `#/file/${encodeURIComponent(r.scan_id)}` }, r.name) : r.name,
              !["COMPLETED", "DONE"].includes(r.status) && h("span", { class: "muted" },
                r.status === "INCOMPLETE" ? " — cần xem lại kết quả"
                  : r.status === "STOPPED" ? " — đã hủy"
                  : r.status === "TIMEOUT" ? " — quá thời gian"
                  : r.status === "FAILED" ? " — thất bại"
                  : " — cần xem kết quả")))));
        }));
      }
    } catch (e) { if (!gone) jobsStatus.textContent = e.message; }
    if (!gone) timer = setTimeout(loadJobs, 2000);
  }
  root.append(h("h1", null, "Quét file hoặc thư mục"),
    card("Chọn đối tượng", h("p", null, "File chỉ được đọc. Bạn chủ động chọn bằng cửa sổ trên máy này; không tải file ra dịch vụ ngoài."),
      h("div", { class: "row" }, pickButtons), target,
      h("label", { for: "scan-mode" }, "Chế độ"), mode,
      h("label", { for: "scan-limit" }, "Tối đa bao nhiêu file trong thư mục"), limit,
      h("p", { id: "folder-scope", class: "muted small" }, "Chỉ quét .exe/.dll ngay trong thư mục, không đi vào thư mục con. Giới hạn 1–500 file; thư mục quá 10.000 mục sẽ bị từ chối rõ ràng."),
      h("div", {class:"row"}, start, watch),
      h("p",{class:"muted small"},"Theo dõi chỉ nhận file .exe/.dll mới hoặc thay đổi ngay trong thư mục, không quét lại các file sẵn có và không vào thư mục con. Khởi động lại ứng dụng không tự bật theo dõi."),feedback),
    notice("Trang quét không chặn file. Chặn / khôi phục LAB_REAL chỉ dành cho VM lành tính đã đăng ký; xem trong chi tiết hồ sơ. MOCK vẫn là mô phỏng."),
    h("h2",null,"Thư mục đang theo dõi"),watchesBox,
    h("h2", null, "Tác vụ và kết quả"), jobsStatus, jobsBox);
  showTarget(); loadJobs();
  return () => { gone = true; clearTimeout(timer); };
}
