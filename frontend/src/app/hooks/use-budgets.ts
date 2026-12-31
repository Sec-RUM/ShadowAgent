import { useAdminResource, type AdminConnection } from "./use-admin-resource";
import { useAdminMutation } from "./use-admin-mutation";
import { validBudgetRow } from "../budgets";
import type { BudgetPolicyItem } from "../types";

type BudgetList = { items: BudgetPolicyItem[]; can_manage_platform?: boolean };

function validBudgetList(value: unknown) {
  const page = value as { items?: unknown } | null;
  return Array.isArray(page?.items) && page.items.every(validBudgetRow);
}

export function useBudgets(connection: AdminConnection, refreshSeconds: number) {
  const list = useAdminResource<BudgetList>(connection, "/api/v1/budgets", validBudgetList, refreshSeconds);
  const change = useAdminMutation(connection);
  return {
    connection, list, rows: list.data?.items ?? [], change,
    canManagePlatform: !!list.data?.can_manage_platform,
  };
}
