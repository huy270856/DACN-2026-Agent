// The only module that talks to the backend (docs/DASHBOARD_API_V1.md).
const BASE = "/api/v1";
let token = null;

export class ApiError extends Error {
  constructor(code, message, status, extra) {
    super(message);
    Object.assign(this, { code, status, extra });
  }
}

async function call(path, options = {}) {
  let res, body;
  try {
    res = await fetch(BASE + path, { cache: "no-store", ...options });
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

export async function investigate(caseId) {
  for (let attempt = 0; ; attempt++) {
    token ??= (await call("/session")).token;
    try {
      return await call(`/cases/${id(caseId)}/investigate`, {
        method: "POST", body: "{}", headers: { "Content-Type": "application/json", "X-DACN-Token": token },
      });
    } catch (e) {
      if (e.code !== "BAD_TOKEN" || attempt) throw e;
      token = null; // the dashboard was restarted: fetch the new session token once
    }
  }
}
