import type { CustomRuleDraft, CustomRuleItem, RuleTestResult } from "./types";

export const targets = { prompt: "请求", response: "模型输出", any: "双向" };
export const actions = { alert: "仅告警", redact: "脱敏", block: "阻断" };
export const kinds = { keyword: "关键词", regex: "正则表达式" };
export const draftDefaults: CustomRuleDraft = {
  name: "", description: "", target: "prompt", action: "block", enabled: true,
  pattern: "", rule_type: "keyword", risk_score: 0.8,
};

function validDraft(value: unknown): value is CustomRuleDraft {
  const row = value as Partial<CustomRuleDraft> | null;
  return !!row && typeof row.name === "string" && !!row.name.trim() && row.name.length <= 128
    && typeof row.description === "string" && row.description.length <= 4000
    && typeof row.pattern === "string" && !!row.pattern.trim() && row.pattern.length <= 512
    && typeof row.rule_type === "string" && Object.hasOwn(kinds, row.rule_type)
    && typeof row.target === "string" && Object.hasOwn(targets, row.target)
    && typeof row.action === "string" && Object.hasOwn(actions, row.action)
    && !(row.action === "redact" && row.target === "prompt")
    && typeof row.enabled === "boolean" && typeof row.risk_score === "number"
    && row.risk_score >= 0 && row.risk_score <= 1;
}

export function ruleDraft({ name, description, target, action, pattern, rule_type, risk_score, enabled }: CustomRuleDraft): CustomRuleDraft {
  return { name, description, target, action, pattern, rule_type, risk_score, enabled };
}

export function validRuleRow(value: unknown): value is CustomRuleItem {
  const row = value as CustomRuleItem | null;
  return Number.isSafeInteger(row?.id) && validDraft(row);
}

export function parseRuleImport(text: string): CustomRuleDraft[] {
  let payload: { version?: number; exported_rules?: unknown };
  try { payload = JSON.parse(text.replace(/^\uFEFF/, "")); }
  catch { throw new Error("无法解析 JSON，请选择从控制台导出的规则文件"); }
  const rules = payload?.exported_rules;
  if (!Array.isArray(rules) || (payload.version !== undefined && payload.version !== 1)) {
    throw new Error("需要 ShadowAgent 导出的规则文件（版本 1）");
  }
  if (!rules.length || rules.length > 200) throw new Error("请一次导入 1 至 200 条规则");
  const names = new Set<string>();
  return rules.map((item, index) => {
    if (!validDraft(item)) throw new Error("第 " + (index + 1) + " 条规则字段不完整或格式有误");
    const name = item.name.trim();
    if (names.has(name)) throw new Error("存在重复的规则名称「" + name + "」");
    names.add(name);
    return { ...ruleDraft(item), name };
  });
}

export function validTestResult(result: RuleTestResult) {
  return Number.isSafeInteger(result.match_count) && result.match_count >= 0
    && result.matched === (result.match_count > 0)
    && Array.isArray(result.matches) && result.matches.length === Math.min(result.match_count, 50)
    && result.matches.every((match) => typeof match?.matched_text === "string" && Array.isArray(match.span)
      && match.span.length === 2 && match.span.every(Number.isSafeInteger));
}
