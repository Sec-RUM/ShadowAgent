import { useMemo } from "react";
import type { ManagedApiKeyItem } from "../types";
import type { Page } from "../monitoring";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";

type KeyPage = Page<ManagedApiKeyItem> & { can_manage?: boolean };

function validKeys(data: unknown) {
  const page = data as KeyPage | null;
  return Array.isArray(page?.items) && page.items.every((row) =>
    Number.isSafeInteger(row?.id) && typeof row.name === "string" && typeof row.key_prefix === "string"
    && typeof row.role === "string" && typeof row.is_active === "boolean");
}

export function useKeys(connection: AdminConnection, refreshSeconds: number) {
  const { data, busy, error, load } = useAdminResource<KeyPage>(
    connection, "/api/v1/api-keys?include_inactive=true", validKeys, refreshSeconds,
  );
  const items = useMemo(() => data?.items ?? [], [data]);
  const more = async () => {
    if (busy || !data?.next_cursor) return;
    await load("&cursor=" + encodeURIComponent(data.next_cursor), (before, next) => ({
      ...next, items: [...before.items, ...next.items],
    }));
  };
  return { connection, items, busy, error, load, more, hasMore: !!data?.next_cursor, canManage: !!data && data.can_manage !== false };
}
