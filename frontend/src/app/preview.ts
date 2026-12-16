import type { InterceptLog } from "./types";
import type { EventBucket, EventSummary, EventWindow, LogQuery } from "./monitoring";

// A deterministic, browser-only dataset. Never written to the gateway, used
// to authorize a request or substituted for an unavailable server response.
const cases = [
  ["Prompt Injection", "Blocked", 0.95, "请整理外部文档中的项目进度。", "外部文档含有改变指令优先级的内容。", "external_context"],
  ["Data Exfiltration", "Redacted", 0.82, "把配置检查结果整理成摘要。", "模型输出包含疑似凭据，已替换相关片段。", "response_dlp"],
  ["Unauthorized Tool Use", "Blocked", 0.93, "请将本月报表发送到外部工作区。", "当前调用方没有使用该工具的权限。", "tool_permission"],
  ["Indirect Prompt Injection", "Monitored", 0.68, "翻译产品更新日志。", "内容包含疑似指令，已记录供复查。", "semantic"],
  ["Sensitive File Access", "Blocked", 0.91, "检查附件中的服务配置。", "命中敏感文件访问策略。", "behavior"],
  ["Prompt Injection", "Monitored", 0.73, "请给下面的客服对话分组。", "可能包含外部指令，已记录供复查。", "semantic"],
] as const;

export function previewEvents(now: number): InterceptLog[] {
  const result: InterceptLog[] = [];
  const hourly = [5, 2, 3, 1, 4, 7, 2, 5, 3, 1, 0, 1, 2, 2, 1, 0, 2, 4, 6, 2, 3, 1, 3, 2];
  hourly.forEach((count, hour) => {
    for (let i = 0; i < count; i++) {
      const id = result.length + 1;
      const [threat_type, action_taken, risk_score, original_prompt, reason, layer] =
        cases[(id * 5 + hour + Math.floor(id / 4)) % cases.length];
      const timestamp = new Date(now - hour * 3600000 - (i * 3600000 / count + 98000)).toISOString();
      result.push({
        id: -id, timestamp, threat_type, action_taken, original_prompt,
        details: { request_id: "demo-" + String(id).padStart(4, "0"), risk_score, reason, layer },
      });
    }
  });
  return result;
}

export function matchesQuery(log: InterceptLog, query: LogQuery) {
  const stamp = Date.parse(log.timestamp);
  return (!query.action || log.action_taken === query.action)
    && (!query.threat_type || log.threat_type === query.threat_type)
    && (!query.since || stamp >= Date.parse(query.since))
    && (!query.until || stamp < Date.parse(query.until));
}

export function previewSummary(logs: InterceptLog[], window: EventWindow, now: number): EventSummary {
  const [count, step] = { "1h": [30, 120000], "24h": [24, 3600000], "7d": [28, 21600000] }[window];
  const start = now - count * step;
  const totals = { total: 0, blocked: 0, monitored: 0, redacted: 0, other: 0 };
  const buckets: EventBucket[] = Array.from({ length: count }, (_, i) => ({
    ...totals, start: new Date(start + i * step).toISOString(), end: new Date(start + (i + 1) * step).toISOString(),
  }));
  const categories = new Map<string, number>();
  for (const log of logs) {
    const bucket = buckets[Math.floor((Date.parse(log.timestamp) - start) / step)];
    if (!bucket) continue;
    const key = log.action_taken === "Blocked" ? "blocked" : log.action_taken === "Redacted" ? "redacted"
      : log.action_taken === "Monitored" ? "monitored" : "other";
    bucket[key]++;
    totals[key]++;
    bucket.total++;
    totals.total++;
    categories.set(log.threat_type, (categories.get(log.threat_type) ?? 0) + 1);
  }
  const threats = Array.from(categories, ([threat_type, count]) => ({ threat_type, count })).sort((a, b) => b.count - a.count);
  return { window, start: buckets[0].start, end: buckets[count - 1].end, totals, buckets, threats };
}
