import { useCallback, useMemo, useState } from "react";
import type { InterceptLog } from "../types";
import { logPath, mergeLogs, validLogs, type LogQuery, type Page } from "../monitoring";
import { STORAGE_KEYS, writeStorage } from "../app-meta";
import { matchesQuery } from "../preview";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";

export function useLogs(connection: AdminConnection, active: boolean, refreshSeconds: number, preview: boolean) {
  const [savedLogs, setLogs] = useState<InterceptLog[]>([]);
  const [demoLogs, setDemoLogs] = useState<InterceptLog[]>([]);
  const localLogs = preview ? demoLogs : savedLogs;
  const [query, setQuery] = useState<LogQuery>({});
  const scoped = Object.keys(query).length > 0;
  const { data, busy, error, load } = useAdminResource<Page<InterceptLog>>(
    connection, logPath(query), validLogs, scoped ? 0 : refreshSeconds, active
  );

  const persistLocalLogs = useCallback((next: InterceptLog[]) => {
    writeStorage(STORAGE_KEYS.localLogs, next.filter((log) => log.id < 0).slice(0, 80));
  }, []);

  const logs = useMemo(() => {
    const rows = data?.items ?? [];
    // Drill-down is pinned to the server snapshot. Browser fixtures must not
    // change its totals, even if they happen to match the same time range.
    if (scoped) return connection ? rows : localLogs.filter((log) => matchesQuery(log, query));
    return mergeLogs(rows, localLogs);
  }, [connection, data, localLogs, query, scoped]);

  const loadMore = async () => {
    if (!data?.next_cursor || busy) return;
    await load("&cursor=" + encodeURIComponent(data.next_cursor), (prev, page) => ({
      ...page, items: mergeLogs(page.items, prev.items),
    }));
  };

  return {
    logs, setLogs, setDemoLogs, localLogs, savedCount: savedLogs.length, query, setQuery, logsLoading: busy, logsError: error, loadLogs: load,
    loadMore, hasMore: !!data?.next_cursor, mergeLogs, persistLocalLogs,
  };
}
