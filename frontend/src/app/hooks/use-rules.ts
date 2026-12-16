import { useAdminResource, type AdminConnection } from "./use-admin-resource";
import { useAdminMutation } from "./use-admin-mutation";
import type { Page } from "../monitoring";
import type { CustomRuleItem, DlpStatusInfo } from "../types";
import { validRuleRow } from "../rules";

const endpoint = "/api/v1/rules";

function validRules(value: unknown) {
  const page = value as Page<CustomRuleItem> | null;
  return Array.isArray(page?.items) && page.items.every(validRuleRow);
}

function validStatus(value: unknown) {
  const status = value as DlpStatusInfo | null;
  return typeof status?.mode === "string" && Array.isArray(status.builtin_patterns)
    && status.builtin_patterns.every((row) => typeof row?.type === "string" && typeof row.risk_score === "number");
}

export function useRules(connection: AdminConnection) {
  const list = useAdminResource<Page<CustomRuleItem>>(connection, endpoint, validRules);
  const status = useAdminResource<DlpStatusInfo>(connection, endpoint + "/dlp-status", validStatus);
  const change = useAdminMutation(connection);
  const reload = () => Promise.all([list.load(), status.load()]);
  return { endpoint, list, rows: list.data?.items ?? [], status, change, reload };
}
