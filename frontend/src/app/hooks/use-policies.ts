import { useMemo } from "react";
import type { BackendPolicy, BackendToolPolicy } from "../types";
import type { Page } from "../monitoring";
import { useAdminResource, type AdminConnection } from "./use-admin-resource";

function hasPolicies(data: unknown) {
  const items = (data as Page<BackendPolicy> | null)?.items;
  return Array.isArray(items) && items.every((item) => Number.isSafeInteger(item?.id)
    && typeof item.name === "string" && typeof item.enabled === "boolean" && typeof item.blacklist_keyword === "string");
}

function hasTools(data: unknown) {
  const items = (data as Page<BackendToolPolicy> | null)?.items;
  return Array.isArray(items) && items.every((item) => Number.isSafeInteger(item?.id)
    && typeof item.tool_name === "string" && typeof item.allowed === "boolean");
}

export function usePolicies(connection: AdminConnection) {
  const rules = useAdminResource<Page<BackendPolicy>>(connection, "/api/v1/policies", hasPolicies);
  const permissions = useAdminResource<Page<BackendToolPolicy>>(connection, "/api/v1/tool-policies", hasTools);
  const policies = useMemo(() => rules.data?.items ?? [], [rules.data]);
  const tools = useMemo(() => permissions.data?.items ?? [], [permissions.data]);
  return { rules, permissions, tools, policies, connection };
}
