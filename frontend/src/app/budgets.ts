import type { BudgetDraft, BudgetPeriod, BudgetPolicyItem, BudgetStatus } from "./types";

export const budgetPeriods: Record<BudgetPeriod, string> = { day: "每日", month: "每月" };
export const budgetDraftDefaults: BudgetDraft = {
  name: "", org_id: "", api_key_id: "", model: "", period: "month",
  token_limit: "", cost_limit_usd: "", soft_threshold_percent: "80", enabled: true,
};

export function budgetDraftFrom(item: BudgetPolicyItem): BudgetDraft {
  return {
    name: item.name,
    org_id: item.org_id === null ? "" : String(item.org_id),
    api_key_id: item.api_key_id === null ? "" : String(item.api_key_id),
    model: item.model ?? "",
    period: item.period,
    token_limit: item.token_limit === null ? "" : String(item.token_limit),
    cost_limit_usd: item.cost_limit_usd === null ? "" : String(item.cost_limit_usd),
    soft_threshold_percent: String(item.soft_threshold_percent),
    enabled: item.enabled,
  };
}

function optionalPositiveInt(raw: string): number | null | undefined {
  const text = raw.trim();
  if (!text) return null;
  if (!/^\d+$/.test(text)) return undefined;
  const value = Number(text);
  return Number.isSafeInteger(value) && value >= 1 ? value : undefined;
}

function optionalPositiveNumber(raw: string): number | null | undefined {
  const text = raw.trim();
  if (!text) return null;
  const value = Number(text);
  return Number.isFinite(value) && value > 0 ? value : undefined;
}

export function budgetPayload(
  draft: BudgetDraft,
  mode: "create" | "update",
): { payload?: Record<string, unknown>; error?: string } {
  const name = draft.name.trim();
  if (!name) return { error: "请填写预算名称" };
  if (name.length > 128) return { error: "预算名称不能超过 128 个字符" };

  const tokenLimit = optionalPositiveInt(draft.token_limit);
  if (tokenLimit === undefined) return { error: "Token 上限必须为正整数（留空表示不限制）" };
  const costLimit = optionalPositiveNumber(draft.cost_limit_usd);
  if (costLimit === undefined) return { error: "金额上限必须大于 0（留空表示不限制）" };
  if (tokenLimit === null && costLimit === null) return { error: "请至少设置 Token 上限或金额上限之一" };

  const softRaw = draft.soft_threshold_percent.trim();
  const soft = Number(softRaw);
  if (!/^\d+$/.test(softRaw) || !Number.isSafeInteger(soft) || soft < 1 || soft > 100) {
    return { error: "软阈值必须是 1–100 的整数百分比" };
  }

  const payload: Record<string, unknown> = {
    name, period: draft.period, token_limit: tokenLimit, cost_limit_usd: costLimit,
    soft_threshold_percent: soft, enabled: draft.enabled,
  };
  if (mode === "create") {
    const apiKeyId = optionalPositiveInt(draft.api_key_id);
    if (apiKeyId === undefined) return { error: "API Key 选择无效" };
    const model = draft.model.trim();
    payload.api_key_id = apiKeyId;
    payload.model = model || null;
    if (draft.org_id.trim()) {
      const orgId = optionalPositiveInt(draft.org_id);
      if (orgId === undefined || orgId === null) return { error: "组织 ID 必须为正整数" };
      payload.org_id = orgId;
    } else {
      payload.org_id = null;
    }
  }
  return { payload };
}

export function budgetScopeLabel(item: Pick<BudgetPolicyItem, "org_id" | "api_key_id" | "model">): string {
  const parts: string[] = [];
  parts.push(item.org_id === null ? "平台全局" : "组织 #" + item.org_id);
  if (item.api_key_id !== null) parts.push("密钥 #" + item.api_key_id);
  if (item.model) parts.push(item.model);
  return parts.join(" · ");
}

export function budgetUsagePercent(status: BudgetStatus, dimension: "tokens" | "cost_usd"): number | null {
  const value = dimension === "tokens" ? status.token_usage_percent : status.cost_usage_percent;
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function budgetState(item: BudgetPolicyItem): { label: string; tone: "success" | "warning" | "danger" | "neutral" } {
  if (!item.enabled) return { label: "已停用", tone: "neutral" };
  if (item.status.hard_limit_exceeded) return { label: "已超限", tone: "danger" };
  if (item.status.soft_threshold_reached) return { label: "触达软阈值", tone: "warning" };
  return { label: "正常", tone: "success" };
}

export function validBudgetRow(value: unknown): value is BudgetPolicyItem {
  const row = value as BudgetPolicyItem | null;
  const status = row?.status as BudgetStatus | null;
  return Number.isSafeInteger(row?.id) && typeof row?.name === "string"
    && (row?.org_id === null || Number.isSafeInteger(row?.org_id))
    && (row?.api_key_id === null || Number.isSafeInteger(row?.api_key_id))
    && (row?.model === null || typeof row?.model === "string")
    && (row?.period === "day" || row?.period === "month")
    && (row?.token_limit === null || Number.isSafeInteger(row?.token_limit))
    && (row?.cost_limit_usd === null || Number.isFinite(row?.cost_limit_usd))
    && Number.isSafeInteger(row?.soft_threshold_percent) && typeof row?.enabled === "boolean"
    && typeof row?.can_manage === "boolean"
    && !!status && Number.isFinite(status.tokens_used)
    && (status.cost_usd_used === null || Number.isFinite(status.cost_usd_used))
    && (status.token_usage_percent === null || Number.isFinite(status.token_usage_percent))
    && (status.cost_usage_percent === null || Number.isFinite(status.cost_usage_percent))
    && typeof status.soft_threshold_reached === "boolean"
    && typeof status.hard_limit_exceeded === "boolean";
}
