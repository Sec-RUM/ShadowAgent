import type { MetricsHistoryPoint, MetricsRouteRow, ParsedMetrics } from "./types";

function parseMetricLabels(raw: string): Record<string, string> {
  const labels: Record<string, string> = {};
  const labelPattern = /(\w+)="((?:[^"\\]|\\.)*)"/g;
  let match = labelPattern.exec(raw);
  while (match !== null) {
    labels[match[1]] = match[2].replace(/\\(.)/g, "$1");
    match = labelPattern.exec(raw);
  }
  return labels;
}

export function parsePrometheusText(body: string): ParsedMetrics {
  if (!/^# TYPE shadow_agent_http_requests_total counter\s*$|^shadow_agent_http_requests_total\{/m.test(body)) {
    throw new Error("网关未返回有效的 Prometheus 指标");
  }
  const routes = new Map<string, MetricsRouteRow>();
  const retentionPurged: Record<string, number> = {};
  let totalRequests = 0;
  let forbiddenRequests = 0;
  let serverErrors = 0;
  let clientErrors = 0;
  let latencySum = 0;
  let latencyCount = 0;

  for (const rawLine of body.split("\n")) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;

    const spaceIndex = line.lastIndexOf(" ");
    if (spaceIndex === -1) continue;

    const series = line.slice(0, spaceIndex);
    const value = Number.parseFloat(line.slice(spaceIndex + 1));
    if (!Number.isFinite(value)) continue;

    const braceIndex = series.indexOf("{");
    const metricName = braceIndex === -1 ? series : series.slice(0, braceIndex);
    const labels = braceIndex === -1 ? {} : parseMetricLabels(series.slice(braceIndex));

    if (metricName === "shadow_agent_http_requests_total") {
      const route = labels.route ?? "unknown";
      const status = labels.status ?? "";
      const row = routes.get(route) ?? { route, requests: 0, statusCodes: {}, latencySum: 0, latencyCount: 0 };
      row.requests += value;
      row.statusCodes[status] = (row.statusCodes[status] ?? 0) + value;
      routes.set(route, row);

      totalRequests += value;
      if (status === "403") forbiddenRequests += value;
      if (status.startsWith("5")) serverErrors += value;
      if (status.startsWith("4")) clientErrors += value;
    } else if (metricName === "shadow_agent_http_request_duration_seconds_sum") {
      const route = labels.route ?? "unknown";
      const row = routes.get(route) ?? { route, requests: 0, statusCodes: {}, latencySum: 0, latencyCount: 0 };
      row.latencySum += value;
      routes.set(route, row);
      latencySum += value;
    } else if (metricName === "shadow_agent_http_request_duration_seconds_count") {
      const route = labels.route ?? "unknown";
      const row = routes.get(route) ?? { route, requests: 0, statusCodes: {}, latencySum: 0, latencyCount: 0 };
      row.latencyCount += value;
      routes.set(route, row);
      latencyCount += value;
    } else if (metricName === "shadow_agent_retention_purged_rows_total") {
      retentionPurged[labels.table ?? "unknown"] = value;
    }
  }

  return {
    totalRequests,
    forbiddenRequests,
    serverErrors,
    clientErrors,
    latencySum,
    latencyCount,
    routes: Array.from(routes.values()).sort((a, b) => b.requests - a.requests),
    retentionPurged,
  };
}

// Prometheus _sum and _count are cumulative. Use interval deltas for the
// latest average and weight QPS by elapsed time when polling is irregular.
export function metricIntervals(samples: MetricsHistoryPoint[]) {
  const qpsSeries: number[] = [];
  let requests = 0;
  let windowSeconds = 0;
  let latestLatency: number | null = null;
  for (let i = 1; i < samples.length; i++) {
    const before = samples[i - 1];
    const after = samples[i];
    const seconds = (after.ts - before.ts) / 1000;
    if (seconds <= 0) continue;
    const count = after.totalRequests - before.totalRequests;
    const observed = after.latencyCount - before.latencyCount;
    const elapsed = after.latencySum - before.latencySum;
    if (count < 0 || observed < 0 || elapsed < 0) {
      qpsSeries.length = 0;
      latestLatency = null;
      requests = windowSeconds = 0;
      continue;
    }
    windowSeconds += seconds;
    requests += count;
    qpsSeries.push(count / seconds);
    latestLatency = observed > 0 ? elapsed / observed : null;
  }
  return { qpsSeries, averageQps: windowSeconds > 0 ? requests / windowSeconds : null, latestLatency, windowSeconds };
}
