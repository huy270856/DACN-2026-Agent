// The only module that talks to the backend (docs/DASHBOARD_API_V1.md).
const BASE = "/api/v1";
let token = null;

export class ApiError extends Error {
  constructor(code, message, status, extra) {
    super(message);
    Object.assign(this, { code, status, extra });
  }
}

async function call(path, options = {}, base = BASE) {
  let res, body;
  try {
    res = await fetch(base + path, { cache: "no-store", ...options });
    body = await res.json();
  } catch {
    throw new ApiError("OFFLINE", "Không kết nối được với dashboard. Hãy kiểm tra cửa sổ dòng lệnh đang chạy dashboard.", 0);
  }
  if (!res.ok) {
    const e = body.error || {};
    throw new ApiError(e.code || "HTTP_ERROR", e.message || "Yêu cầu không thành công.", res.status, e);
  }
  return body;
}

const id = encodeURIComponent;
export const getFiles = () => call("/files");
export const getFile = (file) => call(`/files/${id(file)}`);
export const getActivity = () => call("/activity");
export const getHealth = () => call("/health");
export const getJob = (job) => call(`/jobs/${id(job)}`);
export const reportUrl = (file) => `${BASE}/files/${id(file)}/report`;
export const getUserJobs = () => call("/jobs", {}, "/api/v2");
export const getWatches = () => call("/watches", {}, "/api/v2");

async function userCommand(path, body) {
  for (let attempt = 0; ; attempt++) {
    token ??= (await call("/session")).token;
    try {
      return await call(path, { method: "POST", body: JSON.stringify(body),
        headers: { "Content-Type": "application/json", "X-DACN-Token": token } }, "/api/v2");
    } catch (e) {
      if (e.code !== "BAD_TOKEN" || attempt) throw e;
      token = null;
    }
  }
}
export const pickTarget = (kind) => userCommand("/selections/pick", { kind });
export const submitScan = (selection_id, mode, limit, idempotency_key) =>
  userCommand("/scans", { selection_id, mode, limit, idempotency_key });
export const cancelUserJob = (job_id) => userCommand("/jobs/cancel", { job_id });
export const startWatch = (selection_id,mode,idempotency_key) => userCommand("/watches/start",{selection_id,mode,idempotency_key});
export const stopWatch = (watch_id) => userCommand("/watches/stop",{watch_id});
export const deleteScans = (scan_ids) => userCommand("/scans/delete", { scan_ids });
export const deleteAllScans = () => userCommand("/scans/delete", { all: true });
export const clearFinishedJobs = () => userCommand("/jobs/clear", {});
export const quarantineRequest = (case_id) => userCommand("/quarantine/request", { case_id });
export const quarantineApprove = (request_id, confirm) => userCommand("/quarantine/approve", { request_id, confirm });
export const quarantineRestore = (request_id, confirm) => userCommand("/quarantine/restore", { request_id, confirm });
export const quarantineDelete = (request_id) => userCommand("/quarantine/delete", { request_id });
export const setQuarantineRetention = (days) => userCommand("/quarantine/retention", { days });
export const labRequest = (case_id,action,restores_receipt_id=null) => userCommand("/lab/request",{case_id,action,restores_receipt_id,idempotency_key:crypto.randomUUID()});
export const labPerform = (action_id) => userCommand("/lab/perform",{action_id});
export const labRecovery = (action_id) => userCommand("/lab/recovery",{action_id});
export const labDeliver = (receipt_id) => userCommand("/lab/deliver",{receipt_id});

export async function investigate(caseId) {
  return userCommand("/investigations",{case_id:caseId,idempotency_key:crypto.randomUUID()});
}
// TASK 22 "Xem sâu" (static code view; the file is never run)
export const getCodeView = (file) => call(`/files/${id(file)}/code-view`, {}, "/api/v2");
export const startCodeView = (scan_id) => userCommand("/code-view", { scan_id });
// TASK 28 research chat about one scanned file
export const getChatSetting = () => call("/file-chat/setting", {}, "/api/v2");
export const setChatSetting = (enabled, accepted_warning) => userCommand("/file-chat/setting", { enabled, accepted_warning });
export const getChat = (file) => call(`/files/${id(file)}/file-chat`, {}, "/api/v2");
export const askChat = (scan_id, question) => userCommand("/file-chat/ask", { scan_id, question });
export const deeperChat = (scan_id) => userCommand("/file-chat/deeper", { scan_id });
export const cancelChat = (scan_id) => userCommand("/file-chat/cancel", { scan_id });
export const rateChat = (scan_id, turn_id, rating, comment) => userCommand("/file-chat/feedback", { scan_id, turn_id, rating, comment });
export const retryChatCode = (scan_id) => userCommand("/file-chat/retry-code", { scan_id });
