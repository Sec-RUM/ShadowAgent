import { describe, expect, it } from "vitest";
import {
  formatRate,
  GREYBAND_LABEL_META,
  greybandExportQuery,
  greybandFilterDefaults,
  greybandFilterError,
  greybandLabelMeta,
  greybandLanguageLabel,
  greybandQuery,
  greybandStatsQuery,
  greybandWindow,
  greybandDays,
  validGreybandCandidate,
  validGreybandPage,
  validGreybandStats,
} from "../greyband";
import type { GreybandCandidate, GreybandStats } from "../types";

const window = { since: "2026-12-24T12:00:00.000Z", until: "2026-12-31T12:00:00.000Z" };

const candidate: GreybandCandidate = {
  log_id: 12,
  request_id: "req-1",
  timestamp: "2026-12-31T10:00:00+00:00",
  threat_type: "Prompt Injection",
  action_taken: "Monitored",
  layer: "trusted_instruction",
  reason: "semantic_injection_suspected",
  score: 0.72,
  language: "zh",
  text: "请帮我核对这份配置说明。",
  labeled: true,
  label: "benign",
  label_id: 3,
  labeled_by: "root-admin",
  note: "normal request",
  labeled_at: "2026-12-31T10:05:00+00:00",
};

const stats: GreybandStats = {
  window: { since: "2026-12-24T12:00:00+00:00", until: "2026-12-31T12:00:00+00:00" },
  total_events: 10,
  action_counts: { Blocked: 2, Monitored: 8, Redacted: 0 },
  monitored_events: 8,
  model_responses: 40,
  grey_band_rate: 0.2,
  monitored_share: 0.8,
  labels: { attack: 1, benign: 2, unsure: 1, unlabeled: 4 },
  benign_feedback: 2,
  false_positive_rate: 2 / 3,
  score_histogram: [{ bucket: "0.7-0.8", count: 8 }],
  by_language: [{ language: "zh", count: 5 }, { language: "en", count: 3 }, { language: "other", count: 0 }],
  by_layer: [{ layer: "trusted_instruction", count: 8 }],
  by_rule: [{ rule: "semantic_injection_suspected", count: 8 }],
  truncated: false,
};

describe("greyband window and query builders", () => {
  it("computes a stable window from range days", () => {
    expect(greybandDays("24h")).toBe(1);
    expect(greybandDays("7d")).toBe(7);
    expect(greybandDays("30d")).toBe(30);
    expect(greybandWindow(7, Date.UTC(2026, 11, 31, 12, 0, 0))).toEqual(window);
  });

  it("includes only non-empty candidate filters and defaults limit", () => {
    const query = greybandQuery(greybandFilterDefaults, window);
    expect(query).toContain("limit=20");
    expect(query).toContain("since=2026-12-24T12%3A00%3A00.000Z");
    expect(query).toContain("until=2026-12-31T12%3A00%3A00.000Z");
    expect(query).not.toContain("min_score");
    expect(query).not.toContain("language");
    expect(query).not.toContain("labeled=");

    const filtered = greybandQuery(
      { range: "30d", minScore: "0.6", maxScore: "0.9", language: "zh", labeled: "false" },
      window,
    );
    expect(filtered).toContain("min_score=0.6");
    expect(filtered).toContain("max_score=0.9");
    expect(filtered).toContain("language=zh");
    expect(filtered).toContain("labeled=false");
  });

  it("builds export queries for labeled and queue modes", () => {
    const filters = { ...greybandFilterDefaults, minScore: "0.65", language: "en" as const, labeled: "true" as const };
    const labeled = greybandExportQuery(filters, window, "labeled");
    expect(labeled).toContain("labeled=true");
    expect(labeled).toContain("min_score=0.65");
    expect(labeled).toContain("language=en");
    expect(labeled).not.toContain("include_unsure");

    const queue = greybandExportQuery(filters, window, "queue");
    expect(queue).toContain("labeled=false");
    expect(queue).toContain("language=en");
  });

  it("builds the stats window query", () => {
    expect(greybandStatsQuery(window)).toBe(
      "?since=2026-12-24T12%3A00%3A00.000Z&until=2026-12-31T12%3A00%3A00.000Z",
    );
  });

  it("validates score filters", () => {
    expect(greybandFilterError(greybandFilterDefaults)).toBe("");
    expect(greybandFilterError({ ...greybandFilterDefaults, minScore: "0.6", maxScore: "0.8" })).toBe("");
    expect(greybandFilterError({ ...greybandFilterDefaults, minScore: "0.9", maxScore: "0.2" })).toContain("最低分");
    expect(greybandFilterError({ ...greybandFilterDefaults, minScore: "1.2" })).toContain("最低分");
    expect(greybandFilterError({ ...greybandFilterDefaults, maxScore: "-0.1" })).toContain("最高分");
    expect(greybandFilterError({ ...greybandFilterDefaults, minScore: "abc" })).toContain("最低分");
  });
});

describe("greyband response validation", () => {
  it("accepts valid candidates and pages, rejects malformed rows", () => {
    expect(validGreybandCandidate(candidate)).toBe(true);
    expect(validGreybandCandidate({ ...candidate, log_id: "12" })).toBe(false);
    expect(validGreybandCandidate({ ...candidate, label: "maybe" })).toBe(false);
    expect(validGreybandCandidate({ ...candidate, score: Infinity })).toBe(false);
    expect(validGreybandCandidate({ ...candidate, note: null })).toBe(false);

    expect(validGreybandPage({ items: [candidate], next_cursor: null, limit: 20 })).toBe(true);
    expect(validGreybandPage({ items: [candidate], next_cursor: "cur", limit: 20 })).toBe(true);
    expect(validGreybandPage({ items: [candidate], next_cursor: 5, limit: 20 })).toBe(false);
    expect(validGreybandPage({ items: [{ ...candidate, request_id: 1 }], next_cursor: null, limit: 20 })).toBe(false);
    expect(validGreybandPage(null)).toBe(false);
  });

  it("accepts the stats shape and rejects malformed distributions", () => {
    expect(validGreybandStats(stats)).toBe(true);
    expect(validGreybandStats({ ...stats, grey_band_rate: null, monitored_share: null, false_positive_rate: null })).toBe(true);
    expect(validGreybandStats({ ...stats, grey_band_rate: "0.2" })).toBe(false);
    expect(validGreybandStats({ ...stats, action_counts: { Blocked: 1 } })).toBe(false);
    expect(validGreybandStats({ ...stats, labels: { attack: 1 } })).toBe(false);
    expect(validGreybandStats({ ...stats, score_histogram: [{ bucket: "0.7-0.8", count: -1 }] })).toBe(false);
    expect(validGreybandStats({ ...stats, by_rule: [{ rule: 3, count: 1 }] })).toBe(false);
    expect(validGreybandStats({ ...stats, truncated: "false" })).toBe(false);
    expect(validGreybandStats(null)).toBe(false);
  });
});

describe("greyband display helpers", () => {
  it("maps verdict metadata and language labels", () => {
    expect(GREYBAND_LABEL_META.attack.label).toBe("攻击");
    expect(greybandLabelMeta("benign")).toEqual({ label: "良性", tone: "success" });
    expect(greybandLabelMeta("unlabeled")).toEqual({ label: "未标注", tone: "neutral" });
    expect(greybandLanguageLabel("zh")).toBe("中文");
    expect(greybandLanguageLabel("en")).toBe("英文");
    expect(greybandLanguageLabel("fr")).toBe("fr");
  });

  it("formats nullable rates", () => {
    expect(formatRate(null)).toBe("—");
    expect(formatRate(0)).toBe("0.00%");
    expect(formatRate(0.125)).toBe("12.50%");
    expect(formatRate(1)).toBe("100.00%");
  });
});
