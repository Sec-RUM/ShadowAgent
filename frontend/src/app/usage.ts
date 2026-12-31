import type { UsageAggregate, UsageSummary } from "./types";

export type UsageRangeKey = "24h" | "7d" | "30d";

export const USAGE_RANGES: Array<{ key: UsageRangeKey; label: string; days: number }> = [
  { key: "24h", label: "最近 24 小时", days: 1 },
  { key: "7d", label: "最近 7 天", days: 7 },
  { key: "30d", label: "最近 30 天", days: 30 },
];

export type UsageWindow = { since: string; until: string };

export function usageWindow(days: number, now = Date.now()): UsageWindow {
  const span = Math.max(1, days) * 24 * 60 * 60 * 1000;
  return {
    since: new Date(now - span).toISOString(),
    until: new Date(now).toISOString(),
  };
}

export function usageQuery(window: UsageWindow): string {
  return "?" + new URLSearchParams({ since: window.since, until: window.until }).toString();
}

function validAggregate(value: unknown): value is UsageAggregate {
  const row = value as UsageAggregate | null;
  return !!row && Number.isFinite(row.requests) && Number.isFinite(row.prompt_tokens)
    && Number.isFinite(row.completion_tokens) && Number.isFinite(row.total_tokens)
    && (row.estimated_cost_usd === null || Number.isFinite(row.estimated_cost_usd))
    && Number.isFinite(row.unpriced_requests);
}

export function validUsageSummary(value: unknown): value is UsageSummary {
  const summary = value as UsageSummary | null;
  return !!summary && typeof summary.currency === "string"
    && !!summary.window && typeof summary.window.since === "string" && typeof summary.window.until === "string"
    && validAggregate(summary.totals)
    && Array.isArray(summary.by_model) && summary.by_model.every((row) => typeof row?.model === "string" && validAggregate(row))
    && Array.isArray(summary.by_key) && summary.by_key.every((row) => (row?.api_key_id === null || Number.isSafeInteger(row?.api_key_id))
      && typeof row?.key_prefix === "string" && validAggregate(row))
    && Array.isArray(summary.by_org) && summary.by_org.every((row) => (row?.org_id === null || Number.isSafeInteger(row?.org_id)) && validAggregate(row));
}

export function formatTokens(value: number): string {
  return Math.max(0, Math.round(value)).toLocaleString("en-US");
}

export function formatUsd(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "未定价";
  if (value === 0) return "$0.00";
  if (Math.abs(value) < 0.01) return "$" + value.toFixed(6);
  return "$" + value.toFixed(4);
}
