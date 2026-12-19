const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

export class ApiError extends Error {
  constructor(message, status, details = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.details = details;
  }
}

const STATUS_MESSAGES = {
  400: "Invalid request parameters or unsupported file.",
  401: "Authentication required.",
  403: "Action forbidden: valid admin authorization is required.",
  404: "Requested resource was not found.",
  413: "File exceeds the 10 MB upload limit.",
  422: "No valid log records were found in the uploaded file.",
  429: "Another ingestion is currently in progress. Please retry shortly.",
  500: "Internal server error while processing the request.",
  503: "Backend service or database is unavailable.",
};

async function requestJson(path, options = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, options);
  } catch (err) {
    if (err && err.name === "AbortError") throw err;
    throw new ApiError(
      "Cannot reach the backend API. Ensure the Flask server is running on port 5000.",
      0
    );
  }

  const data = await response.json().catch(() => null);

  if (!response.ok) {
    const serverMsg = data && typeof data.error === "string" ? data.error : null;
    const fallback = STATUS_MESSAGES[response.status] || `Request failed (HTTP ${response.status}).`;
    throw new ApiError(serverMsg || fallback, response.status, data);
  }

  return data;
}

export function getHealth() {
  return requestJson("/api/health");
}

export function ingestLogFile(file) {
  const formData = new FormData();
  formData.append("file", file);
  return requestJson("/api/ingest/file", {
    method: "POST",
    body: formData,
  });
}

export function getIncidents({ page = 1, limit = 25, severity = "", category = "", q = "", signal } = {}) {
  const params = new URLSearchParams({ page: String(page), limit: String(limit) });
  if (severity) params.set("severity", severity);
  if (category) params.set("category", category);
  if (q.trim()) params.set("q", q.trim());
  return requestJson(`/api/incidents?${params.toString()}`, signal ? { signal } : undefined);
}

export function getIncidentDetails(incidentId) {
  return requestJson(`/api/incidents/${encodeURIComponent(incidentId)}`);
}

export async function getSeverityCounts() {
  const levels = ["Critical", "High", "Medium", "Low"];
  const results = await Promise.all(
    levels.map((sev) => getIncidents({ page: 1, limit: 1, severity: sev }))
  );
  return {
    Critical: results[0].total,
    High: results[1].total,
    Medium: results[2].total,
    Low: results[3].total,
  };
}

export function getDevices() {
  return requestJson("/api/devices");
}

export function allowDevice(mac) {
  return requestJson(`/api/devices/${encodeURIComponent(mac)}/allow`, { method: "POST" });
}

export function revokeDevice(mac) {
  return requestJson(`/api/devices/${encodeURIComponent(mac)}/revoke`, { method: "POST" });
}

export function trustAllDevices() {
  return requestJson("/api/devices/trust-all", { method: "POST" });
}

export function removeDevice(mac) {
  return requestJson(`/api/devices/${encodeURIComponent(mac)}`, { method: "DELETE" });
}

export function scanDevices() {
  return requestJson("/api/devices/scan", { method: "POST" });
}
