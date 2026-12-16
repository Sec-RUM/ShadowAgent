import { describe, expect, it } from "vitest";
import { EVENT_LIMIT, historicEvent, mergeEvents, parseLiveEvent, riskBand } from "../live-events";
import { metricIntervals, parsePrometheusText } from "../metrics";
import { previewEvents } from "../preview";

describe("live board", () => {
  const payload = { type: "intercept", log_id: 5, request_id: "same", threat_type: "Test", action_taken: "Monitored" };
  const timestamp = Date.now();

  it("uses seconds on the wire and milliseconds for a missing timestamp", () => {
    expect(parseLiveEvent(JSON.stringify(payload), timestamp)?.time).toBe(timestamp);
    expect(parseLiveEvent(JSON.stringify({ ...payload, ts: 42 }), timestamp)?.time).toBe(42000);
    expect(parseLiveEvent(JSON.stringify(payload), timestamp)?.action).toBe("Monitored");
    expect(parseLiveEvent("bad-json", timestamp)).toBeNull();
    expect(parseLiveEvent('{"type":"other"}', timestamp)).toBeNull();
  });

  it("deduplicates a replay and a delayed history page without merging different log rows", () => {
    const live = parseLiveEvent(JSON.stringify(payload), timestamp)!;
    const historic = historicEvent({ ...previewEvents(timestamp)[0], id: 5, request_id: "same" });
    const earlier = { ...historic, id: 4 };
    const rows = mergeEvents([live, live, historic, earlier]);
    expect(rows.map((row) => row.id)).toEqual([5, 4]);
    expect(rows[0].action).toBe("Monitored");
    expect(mergeEvents(previewEvents(timestamp).map(historicEvent))).toHaveLength(EVENT_LIMIT);
    expect([null, 0.74, 0.75, 0.9].map(riskBand)).toEqual(["未评分", "低危", "中危", "高危"]);
  });
});

describe("Prometheus counters", () => {
  const point = (ts: number, count: number, seconds: number) => ({
    ts, totalRequests: count, forbiddenRequests: 0, serverErrors: 0, latencyCount: count, latencySum: seconds,
  });
  it("keeps 403 responses separate from security decisions", () => {
    const data = parsePrometheusText([
      'shadow_agent_http_requests_total{status="403",route="/audit"} 3',
      'shadow_agent_http_requests_total{status="200",route="/audit"} 6',
      'shadow_agent_http_requests_total{status="502",route="/chat"} 2',
      'shadow_agent_security_decisions_total{action="Blocked"} 1',
      'shadow_agent_http_request_duration_seconds_sum{route="/chat"} 2.8',
      'shadow_agent_http_request_duration_seconds_count{route="/chat"} 2',
    ].join("\n"));
    expect(data.totalRequests).toBe(11);
    expect(data.forbiddenRequests).toBe(3);
    expect(data.serverErrors).toBe(2);
    expect(data.routes[0].requests).toBe(9);
    expect(data.latencySum).toBe(2.8);
    expect(() => parsePrometheusText("<html>")).toThrow();
  });
  it("weights QPS by real elapsed time and subtracts cumulative latency", () => {
    const data = metricIntervals([point(0, 100, 2), point(2000, 104, 6), point(10000, 112, 8)]);
    expect(data.qpsSeries).toEqual([2, 1]);
    expect(data.averageQps).toBeCloseTo(1.2);
    expect(data.latestLatency).toBeCloseTo(0.25);
    expect(data.windowSeconds).toBe(10);
  });
  it("handles idle intervals, restarts and zero-duration samples", () => {
    const data = metricIntervals([point(0, 20, 2), point(1000, 1, 0.1), point(2000, 1, 0.1)]);
    expect(data.qpsSeries).toEqual([0]);
    expect(data.latestLatency).toBeNull();
    expect(metricIntervals([point(1, 1, 0), point(1, 1, 0)]).averageQps).toBeNull();
  });
});
