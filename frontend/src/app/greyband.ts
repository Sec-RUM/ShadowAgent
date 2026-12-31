import type {
  GreybandCandidate,
  GreybandLabelVerdict,
  GreybandPage,
  GreybandStats,
} from "./types";

export type GreybandRange = "24h" | "7d" | "30d";

export const GREYBAND_RANGES: Array<{ key: GreybandRange; label: string; days: number }> = [
  { key: "24h", label: "最近 24 小时", days: 1 },
  { key: "7d", label: "最近 7 天", days: 7 },
  { key: "30d", label: "最近 30 天", days: 30 },
];

export type GreybandFilters = {
  range: GreybandRange;
  minScore: string;
  maxScore: string;
  language: "" | "zh" | "en" | "other";
  labeled: "" | "true" | "false";
};

export type GreybandWindow = { since: string; until: string };

export const greybandFilterDefaults: GreybandFilters = {
  range: "7d", minScore: "", maxScore: "", language: "", labeled: "",
};

export const GREYBAND_LABEL_META: Record<"attack" | "benign" | "unsure", { label: string; tone: "danger" | "success" | "warning" }> = {
  attack: { label: "攻击", tone: "danger" },
  benign: { label: "良性", tone: "success" },
  unsure: { label: "不确定", tone: "warning" },
};

export const GREYBAND_LANGUAGES = [
  { value: "", label: "全部语言" },
  { value: "zh", label: "中文" },
  { value: "en", label: "英文" },
  { value: "other", label: "其他" },
] as const;

export function greybandDays(range: GreybandRange): number {
  return GREYBAND_RANGES.find((item) => item.key === range)?.days ?? 7;
}

export function greybandWindow(days: number, now = Date.now()): GreybandWindow {
  const span = Math.max(1, days) * 24 * 60 * 60 * 1000;
  return { since: new Date(now - span).toISOString(), until: new Date(now).toISOString() };
}

export function greybandFilterError(filters: GreybandFilters): string {
  const minText = filters.minScore.trim();
  const maxText = filters.maxScore.trim();
  const min = minText === "" ? null : Number(minText);
  const max = maxText === "" ? null : Number(maxText);
  if (min !== null && (!Number.isFinite(min) || min < 0 || min > 1)) return "最低分必须在 0 到 1 之间";
  if (max !== null && (!Number.isFinite(max) || max < 0 || max > 1)) return "最高分必须在 0 到 1 之间";
  if (min !== null && max !== null && min > max) return "最低分不能大于最高分";
  return "";
}

function applyCommonFilters(params: URLSearchParams, filters: GreybandFilters, window: GreybandWindow) {
  params.set("since", window.since);
  params.set("until", window.until);
  if (filters.minScore.trim() !== "") params.set("min_score", filters.minScore.trim());
  if (filters.maxScore.trim() !== "") params.set("max_score", filters.maxScore.trim());
  if (filters.language) params.set("language", filters.language);
}

export function greybandQuery(filters: GreybandFilters, window: GreybandWindow): string {
  const params = new URLSearchParams({ limit: "20" });
  applyCommonFilters(params, filters, window);
  if (filters.labeled) params.set("labeled", filters.labeled);
  return "?" + params.toString();
}

export function greybandStatsQuery(window: GreybandWindow): string {
  return "?" + new URLSearchParams({ since: window.since, until: window.until }).toString();
}

export function greybandExportQuery(
  filters: GreybandFilters,
  window: GreybandWindow,
  mode: "labeled" | "queue",
): string {
  const params = new URLSearchParams();
  applyCommonFilters(params, filters, window);
  params.set("labeled", mode === "labeled" ? "true" : "false");
  return "?" + params.toString();
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function count(value: unknown) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function ratioOrNull(value: unknown) {
  return value === null || (typeof value === "number" && Number.isFinite(value));
}

export function validGreybandCandidate(value: unknown): value is GreybandCandidate {
  if (!isRecord(value)) return false;
  return Number.isSafeInteger(value.log_id) && typeof value.request_id === "string"
    && typeof value.timestamp === "string" && typeof value.threat_type === "string"
    && typeof value.action_taken === "string" && typeof value.layer === "string"
    && typeof value.reason === "string" && typeof value.score === "number" && Number.isFinite(value.score)
    && typeof value.language === "string" && typeof value.text === "string"
    && typeof value.labeled === "boolean"
    && (value.label === null || value.label === "attack" || value.label === "benign" || value.label === "unsure")
    && (value.label_id === null || Number.isSafeInteger(value.label_id))
    && typeof value.labeled_by === "string"
    && typeof value.note === "string" && typeof value.labeled_at === "string";
}

export function validGreybandPage(value: unknown): value is GreybandPage {
  if (!isRecord(value) || !Array.isArray(value.items)) return false;
  return (value.next_cursor === null || typeof value.next_cursor === "string")
    && count(value.limit)
    && value.items.every(validGreybandCandidate);
}

function validCountRows(value: unknown, key: string) {
  return Array.isArray(value) && value.every((row) => isRecord(row) && typeof row[key] === "string" && count(row.count));
}

export function validGreybandStats(value: unknown): value is GreybandStats {
  if (!isRecord(value)) return false;
  const window = value.window;
  const actions = value.action_counts;
  const labels = value.labels;
  return isRecord(window) && typeof window.since === "string" && typeof window.until === "string"
    && count(value.total_events) && count(value.monitored_events) && count(value.model_responses)
    && isRecord(actions) && ["Blocked", "Monitored", "Redacted"].every((key) => count(actions[key]))
    && ratioOrNull(value.grey_band_rate) && ratioOrNull(value.monitored_share)
    && isRecord(labels) && ["attack", "benign", "unsure", "unlabeled"].every((key) => count(labels[key]))
    && count(value.benign_feedback) && ratioOrNull(value.false_positive_rate)
    && validCountRows(value.score_histogram, "bucket")
    && validCountRows(value.by_language, "language")
    && validCountRows(value.by_layer, "layer")
    && validCountRows(value.by_rule, "rule")
    && typeof value.truncated === "boolean";
}

export function greybandLabelMeta(label: GreybandLabelVerdict) {
  if (label === "unlabeled") return { label: "未标注", tone: "neutral" as const };
  return GREYBAND_LABEL_META[label];
}

export function greybandLanguageLabel(language: string): string {
  if (language === "zh") return "中文";
  if (language === "en") return "英文";
  if (language === "other") return "其他";
  return language || "未知";
}

export function formatRate(value: number | null): string {
  if (value === null || !Number.isFinite(value)) return "—";
  return (value * 100).toFixed(2) + "%";
}
