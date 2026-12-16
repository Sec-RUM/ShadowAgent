import { describe, expect, it } from "vitest";
import { draftDefaults, parseRuleImport, validTestResult } from "../rules";

const sample = { ...draftDefaults, name: " 文档 ", pattern: "草稿" };
const file = (...exported_rules: unknown[]) => JSON.stringify({ version: 1, exported_rules });

describe("rule file preview", () => {
  it("accepts BOM-prefixed exports and only sends rule fields", () => {
    const data = file({ ...sample, org_id: 2, can_manage: true, id: 5, extra: "ignore" });
    expect(parseRuleImport("\uFEFF" + data)).toEqual([{ ...sample, name: "文档" }]);
  });

  it.each(["", "null", "[]", file(), file(sample, { ...sample, name: "文档" }),
    file(...Array(201).fill(sample)), file({ ...sample, action: "redact", target: "prompt" }),
    file({ ...sample, action: "toString" }), file({ ...sample, risk_score: 1.01 }),
    file({ ...sample, enabled: "false" }), file({ ...sample, pattern: "  " }),
    JSON.stringify({ version: 2, exported_rules: [sample] }),
  ])("rejects unsafe or unsupported input %#", (raw) => {
    expect(() => parseRuleImport(raw)).toThrow();
  });
});

it("accepts capped dry-run results without inventing matches", () => {
  const reply = {
    rule: sample, matched: true, match_count: 80,
    matches: Array(50).fill({ matched_text: "文", span: [0, 1] }),
  };
  expect(validTestResult(reply)).toBe(true);
  expect(validTestResult({ ...reply, match_count: 0 })).toBe(false);
  expect(validTestResult({ ...reply, matches: [] })).toBe(false);
});
