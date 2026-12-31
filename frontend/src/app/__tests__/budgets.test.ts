import { describe, expect, it } from "vitest";
import {
  budgetDraftDefaults,
  budgetDraftFrom,
  budgetPayload,
  budgetScopeLabel,
  budgetState,
  budgetUsagePercent,
  validBudgetRow,
} from "../budgets";
import { formatTokens, formatUsd, usageQuery, usageWindow, validUsageSummary } from "../usage";
import type { BudgetPolicyItem, UsageSummary } from "../types";

const status = {
  period_key: "month:2026-12",
  period_start: "2026-12-01T00:00:00+00:00",
  period_end: "2027-01-01T00:00:00+00:00",
  tokens_used: 850,
  cost_usd_used: null,
  unpriced_requests: 0,
  token_usage_percent: 85,
  cost_usage_percent: null,
  soft_threshold_reached: true,
  hard_limit_exceeded: false,
};

const row: BudgetPolicyItem = {
  id: 7, org_id: 2, api_key_id: null, model: "gpt-4o", name: "prod",
  period: "month", token_limit: 1000, cost_limit_usd: null, soft_threshold_percent: 80,
  enabled: true, last_soft_alert_period: null, can_manage: true,
  created_at: "2026-12-01T00:00:00+00:00", updated_at: "2026-12-01T00:00:00+00:00",
  status,
};

describe("usage window helpers", () => {
  it("builds a stable half-open query window", () => {
    const fixed = Date.UTC(2026, 11, 31, 12, 0, 0);
    const window = usageWindow(7, fixed);
    expect(window.until).toBe("2026-12-31T12:00:00.000Z");
    expect(window.since).toBe("2026-12-24T12:00:00.000Z");
    expect(usageQuery(window)).toContain("since=2026-12-24T12%3A00%3A00.000Z");
    expect(usageQuery(window)).toContain("until=2026-12-31T12%3A00%3A00.000Z");
  });

  it("accepts the summary shape and rejects malformed pages", () => {
    const summary: UsageSummary = {
      window: { since: "2026-01-01T00:00:00Z", until: "2026-01-02T00:00:00Z" },
      currency: "USD",
      totals: { requests: 1, prompt_tokens: 2, completion_tokens: 3, total_tokens: 5, estimated_cost_usd: null, unpriced_requests: 1 },
      by_model: [{ model: "m", requests: 1, prompt_tokens: 2, completion_tokens: 3, total_tokens: 5, estimated_cost_usd: null, unpriced_requests: 1 }],
      by_key: [{ api_key_id: null, key_prefix: "", requests: 1, prompt_tokens: 2, completion_tokens: 3, total_tokens: 5, estimated_cost_usd: null, unpriced_requests: 1 }],
      by_org: [{ org_id: 3, requests: 1, prompt_tokens: 2, completion_tokens: 3, total_tokens: 5, estimated_cost_usd: null, unpriced_requests: 1 }],
    };
    expect(validUsageSummary(summary)).toBe(true);
    expect(validUsageSummary(null)).toBe(false);
    expect(validUsageSummary({ ...summary, totals: { ...summary.totals, requests: "1" } })).toBe(false);
    expect(validUsageSummary({ ...summary, by_model: [{ ...summary.by_model[0], model: 3 }] })).toBe(false);
    expect(validUsageSummary({ ...summary, by_key: [{ ...summary.by_key[0], api_key_id: 1.5 }] })).toBe(false);
    expect(validUsageSummary({ ...summary, by_org: [{ ...summary.by_org[0], org_id: "3" }] })).toBe(false);
  });

  it("formats tokens and keeps unknown cost distinct from zero", () => {
    expect(formatTokens(1234567)).toBe("1,234,567");
    expect(formatUsd(null)).toBe("未定价");
    expect(formatUsd(undefined)).toBe("未定价");
    expect(formatUsd(0)).toBe("$0.00");
    expect(formatUsd(0.001234)).toBe("$0.001234");
    expect(formatUsd(12.5)).toBe("$12.5000");
  });
});

describe("budget form payload", () => {
  it("builds a create payload with scope and coerces empty optional fields", () => {
    const result = budgetPayload({ ...budgetDraftDefaults, name: "  daily  ", org_id: "2", api_key_id: "5", model: " gpt-4o ", period: "day", token_limit: "1000", soft_threshold_percent: "90" }, "create");
    expect(result).toEqual({
      payload: {
        name: "daily", period: "day", token_limit: 1000, cost_limit_usd: null,
        soft_threshold_percent: 90, enabled: true, api_key_id: 5, model: "gpt-4o", org_id: 2,
      },
    });
  });

  it("never sends immutable scope fields on update", () => {
    const draft = budgetDraftFrom(row);
    const result = budgetPayload({ ...draft, name: "renamed", cost_limit_usd: "2.5", token_limit: "" }, "update");
    expect(result.payload).toEqual({
      name: "renamed", period: "month", token_limit: null, cost_limit_usd: 2.5,
      soft_threshold_percent: 80, enabled: true,
    });
    expect(result.payload).not.toHaveProperty("org_id");
    expect(result.payload).not.toHaveProperty("api_key_id");
    expect(result.payload).not.toHaveProperty("model");
  });

  it.each([
    [{ name: " " }, "请填写预算名称"],
    [{ token_limit: "", cost_limit_usd: "" }, "至少设置"],
    [{ token_limit: "1.5" }, "正整数"],
    [{ token_limit: "10", cost_limit_usd: "-1" }, "大于 0"],
    [{ token_limit: "10", soft_threshold_percent: "0" }, "1–100"],
    [{ token_limit: "10", soft_threshold_percent: "101" }, "1–100"],
    [{ token_limit: "10", soft_threshold_percent: "80.5" }, "1–100"],
    [{ token_limit: "10", org_id: "abc" }, "组织 ID"],
    [{ token_limit: "10", api_key_id: "0" }, "API Key"],
  ])("rejects invalid draft %#", (patch, message) => {
    const result = budgetPayload({ ...budgetDraftDefaults, name: "x", token_limit: "10", ...patch }, "create");
    expect(result.payload).toBeUndefined();
    expect(result.error).toContain(message);
  });
});

describe("budget display helpers", () => {
  it("labels scope combinations", () => {
    expect(budgetScopeLabel({ org_id: null, api_key_id: null, model: null })).toBe("平台全局");
    expect(budgetScopeLabel({ org_id: 2, api_key_id: 5, model: "gpt-4o" })).toBe("组织 #2 · 密钥 #5 · gpt-4o");
    expect(budgetScopeLabel({ org_id: null, api_key_id: 9, model: null })).toBe("平台全局 · 密钥 #9");
  });

  it("derives state chips from enabled and thresholds", () => {
    expect(budgetState(row)).toEqual({ label: "触达软阈值", tone: "warning" });
    expect(budgetState({ ...row, enabled: false })).toEqual({ label: "已停用", tone: "neutral" });
    expect(budgetState({ ...row, status: { ...status, hard_limit_exceeded: true } })).toEqual({ label: "已超限", tone: "danger" });
    expect(budgetState({ ...row, status: { ...status, soft_threshold_reached: false } })).toEqual({ label: "正常", tone: "success" });
  });

  it("exposes usage percentages per dimension", () => {
    expect(budgetUsagePercent(status, "tokens")).toBe(85);
    expect(budgetUsagePercent(status, "cost_usd")).toBeNull();
  });

  it("validates budget rows from the API", () => {
    expect(validBudgetRow(row)).toBe(true);
    expect(validBudgetRow({ ...row, id: "7" })).toBe(false);
    expect(validBudgetRow({ ...row, period: "week" })).toBe(false);
    expect(validBudgetRow({ ...row, soft_threshold_percent: 0.5 })).toBe(false);
    expect(validBudgetRow({ ...row, status: { ...status, tokens_used: "850" } })).toBe(false);
    expect(validBudgetRow({ ...row, status: null })).toBe(false);
  });
});
