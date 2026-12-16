import { describe, expect, it } from "vitest";
import {
  actionInfo, approvalState, logPath, mergeLogs, requestId, validApprovals, validLogs, validSummary, type EventWindow,
} from "../monitoring";
import { availableViews, findViews } from "../navigation";
import { matchesQuery, previewEvents, previewSummary } from "../preview";
import type { ApprovalItem } from "../types";

const now = Date.parse("2026-01-01T00:00:00Z");

describe("monitoring wire format", () => {
  it.each([null, undefined, {}, [], "<html>", { items: [null] }, { items: [], total: -1 }])(
    "rejects incompatible data %j", (data) => {
      expect(validSummary(data)).toBe(false);
      expect(validLogs(data)).toBe(false);
      expect(validApprovals(data)).toBe(false);
    }
  );

  it("distinguishes an empty queue from a broken or partial response", () => {
    const rows = previewEvents(now);
    const summary = previewSummary(rows, "24h", now);
    expect(validSummary(summary)).toBe(true);
    expect(validSummary({ ...summary, totals: { total: 3 } })).toBe(false);
    expect(validSummary({ ...summary, buckets: [] })).toBe(false);
    expect(validApprovals({ items: [], total: 0, next_cursor: null })).toBe(true);
    expect(validLogs({ items: rows })).toBe(true);
    expect(validLogs({ items: [{ ...rows[0], details: null }] })).toBe(false);
    expect(validLogs({ items: [], next_cursor: 1 })).toBe(false);
  });
});

describe("event inspection", () => {
  it("preserves two events for one request and deduplicates repeated page rows", () => {
    const first = { ...previewEvents(now)[0], id: 1, request_id: "same" };
    const second = { ...first, id: 2, action_taken: "Monitored" };
    expect(mergeLogs([first], [first, second]).map((log) => log.id)).toEqual([2, 1]);
    expect(requestId(first)).toBe("same");
    expect(requestId({ ...first, request_id: undefined, details: {} })).toBe("");
    expect(requestId({ ...first, request_id: undefined, details: { request_id: "legacy" } })).toBe("legacy");
  });

  it("keeps time offsets, category punctuation and cursor in independent parameters", () => {
    const url = new URL(logPath({ since: "2026-01-02T01:02:03+08:00", threat_type: "A & B", action: undefined }, "date|89"), "https://example.test");
    expect(Object.fromEntries(url.searchParams)).toEqual({
      since: "2026-01-02T01:02:03+08:00", threat_type: "A & B", limit: "80", cursor: "date|89",
    });
  });

  it("does not relabel monitor, redact, allow or unknown actions as blocks", () => {
    for (const action of ["Monitored", "Redacted", "Allowed", "Other"]) expect(actionInfo(action).tone).not.toBe("danger");
    expect(actionInfo("Blocked").tone).toBe("danger");
  });

  it.each(["1h", "24h", "7d"] as EventWindow[])("every %s preview drill-down matches its source", (window) => {
    const rows = previewEvents(now);
    const { totals, buckets, threats, start, end } = previewSummary(rows, window, now);
    expect(rows.every((row) => row.id < 0)).toBe(true);
    expect(totals.total).toBe(totals.blocked + totals.monitored + totals.redacted);
    expect(totals.total).toBe(threats.reduce((n, threat) => n + threat.count, 0));
    for (const bin of buckets) {
      const selected = rows.filter((row) => matchesQuery(row, { since: bin.start, until: bin.end }));
      expect(selected).toHaveLength(bin.total);
    }
    for (const { threat_type, count } of threats) {
      expect(rows.filter((row) => matchesQuery(row, { since: start, until: end, threat_type }))).toHaveLength(count);
    }
    expect(rows.filter((row) => matchesQuery(row, { since: start, until: end, action: "Blocked" }))).toHaveLength(totals.blocked);
  });

  it("uses a half-open interval", () => {
    const row = previewEvents(now)[0];
    expect(matchesQuery(row, { since: row.timestamp })).toBe(true);
    expect(matchesQuery(row, { until: row.timestamp })).toBe(false);
  });
});

describe("approval and navigation states", () => {
  it("marks an expired grant as unavailable without expiring ordinary reviews", () => {
    const pending = { status: "pending", expires_at: new Date(now).toISOString() } as ApprovalItem;
    expect(approvalState(pending, now - 1).actionable).toBe(true);
    expect(approvalState(pending, now).label).toBe("已过期");
    expect(approvalState({ ...pending, expires_at: null }, now).actionable).toBe(true);
    expect(approvalState({ ...pending, consumed_at: "date", status: "approved" }, now).label).toBe("授权已使用");
    expect(approvalState({ ...pending, status: "rejected" }, now).label).toBe("已拒绝");
    expect(approvalState({ ...pending, status: "unknown" }, now - 1).actionable).toBe(false);
  });

  it("only exposes preview data in demo mode, never administrative actions", () => {
    const demo = availableViews(false, true);
    expect(demo.map((row) => row.id)).toEqual(["overview", "logs", "chat", "settings", "help"]);
    expect(findViews(demo, "keys")).toEqual([]);
    expect(availableViews(false, false).map((row) => row.id)).toEqual(["chat", "settings", "help"]);
    const admin = availableViews(true, false);
    expect(findViews(admin, "  ApPROVALs ")[0].id).toBe("approvals");
    expect(findViews(admin, "签发")[0].id).toBe("keys");
  });
});
