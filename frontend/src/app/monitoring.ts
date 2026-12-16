import type { ApprovalItem, InterceptLog } from "./types";
import { parseDateValue } from "./time-utils";

export const WINDOWS = { "1h": "1 小时", "24h": "24 小时", "7d": "7 天" } as const;
export type EventWindow = keyof typeof WINDOWS;
export type EventCounts = { total: number; blocked: number; monitored: number; redacted: number; other: number };
export type EventBucket = EventCounts & { start: string; end: string };
export type EventSummary = {
  window: EventWindow;
  start: string;
  end: string;
  totals: EventCounts;
  buckets: EventBucket[];
  threats: { threat_type: string; count: number }[];
};
export type LogQuery = { since?: string; until?: string; action?: string; threat_type?: string; request_id?: string };
export type Page<T> = { items: T[]; next_cursor?: string | null };
export type ApprovalPage = Page<ApprovalItem> & { total?: number };
export type ReviewStatus = "approved" | "rejected";

export const ACTIONS = [
  { key: "blocked", value: "Blocked", label: "已阻断", tone: "danger" },
  { key: "monitored", value: "Monitored", label: "仅监测", tone: "info" },
  { key: "redacted", value: "Redacted", label: "已脱敏", tone: "warning" },
] as const;

export function actionInfo(action: string) {
  if (action === "Allowed") return { label: "已放行", tone: "success" };
  return ACTIONS.find((item) => item.value === action) ?? { label: action || "未知", tone: "neutral" };
}

const threatLabels = new Map([
  ["Prompt Injection", "提示词注入"], ["Indirect Prompt Injection", "间接提示词注入"],
  ["Unauthorized Tool Use", "工具越权"], ["Data Exfiltration", "敏感信息外传"],
  ["Sensitive File Access", "敏感文件访问"], ["Internal Network Access", "内网访问"],
  ["Credential Access", "凭据访问"], ["Dangerous Command Execution", "高风险指令"],
  ["Destructive Command", "破坏性操作"], ["Privilege Escalation", "权限提升"],
  ["Security Evasion", "规避检测"], ["Persistence", "持久化行为"],
  ["Sensitive Data Exposure", "敏感数据暴露"], ["Tool execution approval", "工具执行审批"],
]);

export function threatLabel(value: string) {
  return threatLabels.get(value) ?? value;
}

export function requestId(log: InterceptLog) {
  return log.request_id || (typeof log.details.request_id === "string" ? log.details.request_id : "");
}

// A single request can have more than one event. Only a repeated *row* is a duplicate.
export function mergeLogs(first: InterceptLog[], second: InterceptLog[]) {
  const rows = new Map<number, InterceptLog>();
  for (const row of [...second, ...first]) rows.set(row.id, row);
  return Array.from(rows.values()).sort((a, b) =>
    (parseDateValue(b.timestamp)?.getTime() ?? 0) - (parseDateValue(a.timestamp)?.getTime() ?? 0) || b.id - a.id
  );
}

export function logPath(query: LogQuery, cursor?: string | null) {
  const params = new URLSearchParams({ limit: "80" });
  for (const [name, value] of Object.entries(query)) if (value) params.set(name, value);
  if (cursor) params.set("cursor", cursor);
  return "/api/v1/logs?" + params.toString();
}

export function approvalState(row: ApprovalItem, now: number) {
  if (row.status === "rejected") return { label: "已拒绝", tone: "danger", actionable: false };
  if (row.consumed_at) return { label: "授权已使用", tone: "success", actionable: false };
  const expiresAt = parseDateValue(row.expires_at);
  if (expiresAt && expiresAt.getTime() <= now) return { label: "已过期", tone: "neutral", actionable: false };
  if (row.status === "pending") return { label: "待审批", tone: "warning", actionable: true };
  if (row.status === "approved") return { label: "已通过", tone: "success", actionable: false };
  return { label: row.status, tone: "neutral", actionable: false };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function strings(value: Record<string, unknown>, ...fields: string[]) {
  return fields.every((field) => typeof value[field] === "string");
}

function count(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function counts(value: unknown) {
  return isRecord(value) && ["total", "blocked", "redacted", "monitored", "other"].every((key) => count(value[key]));
}

// A login page, proxy error or incompatible endpoint can also return HTTP 200.
// Validate the fields rendered by the charts and lists before caching a result.
export function validSummary(value: unknown) {
  return isRecord(value) && typeof value.window === "string" && Object.hasOwn(WINDOWS, value.window)
    && strings(value, "start", "end") && counts(value.totals)
    && Array.isArray(value.buckets) && value.buckets.length > 0 && value.buckets.every((bin) =>
      isRecord(bin) && strings(bin, "start", "end") && counts(bin))
    && Array.isArray(value.threats) && value.threats.every((row) =>
      isRecord(row) && typeof row.threat_type === "string" && count(row.count));
}

function pageShape(rowValid: (row: Record<string, unknown>) => boolean) {
  return (value: unknown) => isRecord(value) && Array.isArray(value.items)
    && (value.next_cursor == null || typeof value.next_cursor === "string")
    && (value.total === undefined || count(value.total))
    && value.items.every((row) => isRecord(row) && Number.isSafeInteger(row.id) && rowValid(row));
}

export const validLogs = pageShape((row) => isRecord(row.details)
  && strings(row, "timestamp", "action_taken", "threat_type", "original_prompt")
  && (row.request_id == null || typeof row.request_id === "string"));

export const validApprovals = pageShape((row) =>
  strings(row, "request_id", "status", "threat_type", "tool_name", "created_at", "original_prompt", "reason", "reviewed_by", "review_comment")
  && (row.expires_at == null || typeof row.expires_at === "string")
  && (row.consumed_at == null || typeof row.consumed_at === "string"));

export const validAlerts = pageShape((row) => strings(row, "title", "status", "summary", "created_at"));
export const validReplays = pageShape((row) => strings(row, "source_request_id", "verdict", "created_at"));
