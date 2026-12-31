import { useMemo } from "react";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";
import { useAdminMutation } from "./use-admin-mutation";
import { detailText } from "../api-client";
import { validGreybandPage, validGreybandStats } from "../greyband";
import type { GreybandPage, GreybandStats } from "../types";

export function useGreyband(
  connection: AdminConnection,
  candidatesQuery: string,
  statsQuery: string,
  refreshSeconds: number,
) {
  const queue = useAdminResource<GreybandPage>(
    connection, "/api/v1/greyband/candidates" + candidatesQuery, validGreybandPage, refreshSeconds,
  );
  const stats = useAdminResource<GreybandStats>(
    connection, "/api/v1/greyband/stats" + statsQuery, validGreybandStats, refreshSeconds,
  );
  const change = useAdminMutation(connection);
  const items = useMemo(() => queue.data?.items ?? [], [queue.data]);
  const loadMore = async () => {
    if (queue.busy || !queue.data?.next_cursor) return;
    await queue.load("&cursor=" + encodeURIComponent(queue.data.next_cursor), (previous, page) => ({
      ...page, items: [...previous.items, ...page.items],
    }));
  };
  const reload = async () => {
    await Promise.all([queue.load(), stats.load()]);
  };
  return {
    connection, queue, stats, items, change, reload, loadMore,
    hasMore: !!queue.data?.next_cursor,
  };
}

/** Fetch the filtered JSONL export and trigger a browser download. */
export async function downloadGreybandJsonl(connection: AdminConnection, query: string): Promise<string> {
  if (!connection) throw new Error("未连接管理凭证");
  const response = await fetch(connection.base + "/api/v1/greyband/export" + query, {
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
  const filename = match?.[1] ?? "greyband-candidates.jsonl";
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return filename;
}
