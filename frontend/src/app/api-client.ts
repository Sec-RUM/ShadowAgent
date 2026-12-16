import type { AppSettings, AuthSession } from "./types";

/** 后端返回 detail 的统一文字化：string 直用，message/error 字段优先，其余 JSON 化。 */
export function detailText(value: unknown) {
  if (typeof value === "string") return value;
  if (value === null || value === undefined) return "-";
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (typeof record.message === "string" && record.message.trim()) {
      return record.message;
    }
    if (typeof record.error === "string" && record.error.trim()) {
      return record.error;
    }
  }
  return JSON.stringify(value);
}

/** Console 会话是否仍然有效（expiresAt 为 unix 秒，与后端判定同源）。 */
export function isAuthSessionValid(session: AuthSession | null) {
  return Boolean(session?.accessToken && session.expiresAt * 1000 > Date.now());
}

/**
 * 请求头构造：admin/client 意图选对应 API Key，Bearer Token 优先于 X-API-Key。
 */
export function buildHeaders(
  settings: AppSettings,
  intent: "admin" | "client",
  json = false,
  authSession: AuthSession | null = null
) {
  const headers: Record<string, string> = {};
  const apiKey =
    intent === "admin"
      ? settings.adminApiKey.trim()
      : settings.clientApiKey.trim();
  const bearerToken = isAuthSessionValid(authSession) ? authSession?.accessToken ?? "" : "";

  if (json) headers["Content-Type"] = "application/json";
  if (bearerToken) {
    headers.Authorization = `Bearer ${bearerToken}`;
  } else if (apiKey) {
    headers["X-API-Key"] = apiKey;
  }

  return headers;
}

/** 带 HTTP 状态与后端 detail 的请求失败。 */
export class ApiError extends Error {
  readonly status: number;
  readonly detail: unknown;

  constructor(status: number, detail: unknown) {
    super(apiErrorMessage(status, detail));
    this.name = "ApiError";
    this.status = status;
    this.detail = detail;
  }
}

function apiErrorMessage(status: number, detail: unknown) {
  if (Array.isArray(detail) && detail.length) {
    // FastAPI validation payloads include raw input. Only surface the field and explanation.
    const issue = detail[0];
    if (issue && typeof issue.msg === "string") {
      const field = Array.isArray(issue.loc) ? issue.loc.slice(1).join(".") : "";
      return [field, issue.msg].filter(Boolean).join(" · ");
    }
  }
  if (typeof detail === "string" && detail.trim()) return detail;
  if (detail && typeof detail === "object") {
    const info = detail as Record<string, unknown>;
    for (const key of ["message", "reason", "error"]) {
      if (typeof info[key] === "string" && info[key]) return info[key];
    }
  }
  return "HTTP " + status;
}

export async function readJsonResponse(response: Response): Promise<unknown> {
  if (response.status === 204) return {};
  try {
    return await response.json();
  } catch (error) {
    if (error instanceof Error && error.name === "AbortError") throw error;
    if (response.ok) throw new Error("网关响应格式异常，请检查 API 地址");
    return {};
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, { cache: "no-store", ...init });
  const data = await readJsonResponse(response);
  if (!response.ok) {
    const detail = data && typeof data === "object" && "detail" in data ? data.detail : data;
    throw new ApiError(response.status, detail);
  }
  return data as T;
}

export function apiGet<T>(url: string, init?: RequestInit) {
  return requestJson<T>(url, init);
}

export function apiSend<T>(
  url: string,
  method: "POST" | "PUT" | "PATCH" | "DELETE",
  body?: unknown,
  init?: RequestInit
): Promise<T> {
  return requestJson<T>(url, {
    ...init, method,
    ...(body !== undefined ? { body: typeof body === "string" ? body : JSON.stringify(body) } : {}),
  });
}
