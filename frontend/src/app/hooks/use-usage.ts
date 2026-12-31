import { useAdminResource, type AdminConnection } from "./use-admin-resource";
import { detailText } from "../api-client";
import { validUsageSummary } from "../usage";
import type { UsageSummary } from "../types";

export function useUsage(connection: AdminConnection, query: string, refreshSeconds: number) {
  const path = "/api/v1/usage/summary" + query;
  const { data, busy, error, load } = useAdminResource<UsageSummary>(
    connection, path, validUsageSummary, refreshSeconds,
  );
  return { connection, path, summary: data, busy, error, load };
}

/** Fetch the server-generated CSV and trigger a browser download. */
export async function downloadUsageCsv(connection: AdminConnection, query: string): Promise<string> {
  if (!connection) throw new Error("未连接管理凭证");
  const response = await fetch(connection.base + "/api/v1/usage/export" + query, {
    headers: connection.headers, cache: "no-store",
  });
  if (!response.ok) {
    let detail: unknown = null;
    try { detail = (await response.json())?.detail ?? null; } catch { detail = null; }
    throw new Error(detail ? detailText(detail) : "HTTP " + response.status);
  }
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const match = /filename="?([^";]+)"?/.exec(disposition);
  const filename = match?.[1] ?? "shadow-agent-usage.csv";
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}
