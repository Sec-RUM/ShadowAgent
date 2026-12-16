import { requestId } from "./monitoring";
import { parseDateValue } from "./time-utils";
import type { InterceptLog } from "./types";

export type LiveEvent = {
  id: number | null;
  requestId: string;
  threat: string;
  action: string;
  layer: string;
  reason: string;
  risk: number | null;
  time: number;
};

export const EVENT_LIMIT = 24;

function text(value: unknown) {
  return typeof value === "string" ? value : "";
}

function score(value: unknown) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1 ? value : null;
}

export function historicEvent(log: InterceptLog): LiveEvent {
  return {
    id: log.id, requestId: requestId(log), threat: log.threat_type, action: log.action_taken,
    layer: text(log.details.layer), reason: text(log.details.reason), risk: score(log.details.risk_score),
    time: parseDateValue(log.timestamp)?.getTime() ?? 0,
  };
}

export function parseLiveEvent(raw: string, now: number): LiveEvent | null {
  let payload: unknown;
  try { payload = JSON.parse(raw); } catch { return null; }
  if (!payload || typeof payload !== "object") return null;
  const item = payload as Record<string, unknown>;
  if (item.type !== "intercept" || !text(item.threat_type)) return null;
  const time = typeof item.ts === "number" ? item.ts * 1000 : now;
  return {
    id: typeof item.log_id === "number" && Number.isSafeInteger(item.log_id) ? item.log_id : null,
    requestId: text(item.request_id), threat: text(item.threat_type), action: text(item.action_taken),
    layer: text(item.layer), reason: text(item.reason), risk: score(item.risk_score),
    time: Number.isFinite(new Date(time).getTime()) ? time : now,
  };
}

export function eventKey(event: LiveEvent) {
  return event.id !== null ? String(event.id) : JSON.stringify([
    event.requestId, event.threat, event.action, event.layer, event.time,
  ]);
}

export function mergeEvents(events: LiveEvent[]) {
  const seen = new Map<string, LiveEvent>();
  for (const event of events) {
    const key = eventKey(event);
    if (!seen.has(key)) seen.set(key, event);
  }
  return [...seen.values()].sort((a, b) => b.time - a.time || (b.id ?? 0) - (a.id ?? 0)).slice(0, EVENT_LIMIT);
}

export function riskBand(value: number | null) {
  if (value === null) return "未评分";
  return value >= 0.9 ? "高危" : value >= 0.75 ? "中危" : "低危";
}
