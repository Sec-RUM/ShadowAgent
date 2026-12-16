"use client";

import { useMemo, useState } from "react";
import { Activity, Clock4, ArrowUpRight, ChevronRight, ClipboardCheck, Eye, FileLock2, Play, RefreshCcw, ShieldBan } from "lucide-react";
import { GatewayIllustration } from "../components/gateway-illustration";
import { EventTrend, ThreatBreakdown } from "../components/event-charts";
import { LogList, type CopyText } from "../components/intercept-log-card";
import { useAdminResource, type AdminConnection } from "../hooks/use-admin-resource";
import type { Operations } from "../hooks/use-operations";
import type { useLogs } from "../hooks/use-logs";
import { WINDOWS, validSummary, type EventWindow, type EventSummary, type LogQuery } from "../monitoring";
import { previewSummary } from "../preview";
import { formatBeijingTime } from "../time-utils";
import type { ApprovalItem, InterceptLog, ViewKey } from "../types";
import { ApprovalRows } from "./approvals-view";

const stats = [
  { field: "total", label: "安全事件", icon: Activity, tone: "accent", action: undefined },
  { field: "blocked", label: "已阻断", icon: ShieldBan, tone: "danger", action: "Blocked" },
  { field: "monitored", label: "仅监测", icon: Eye, tone: "info", action: "Monitored" },
  { field: "redacted", label: "已脱敏", icon: FileLock2, tone: "warning", action: "Redacted" },
] as const;

export function OverviewView({
  connection, feed, operations, preview, refreshSeconds, copyText, navigateTo,
  onDrill, onSelect, onReview, children,
}: {
  connection: AdminConnection;
  feed: ReturnType<typeof useLogs>;
  operations: Operations;
  preview: boolean;
  refreshSeconds: number;
  copyText: CopyText;
  navigateTo: (key: ViewKey) => void;
  onDrill: (query: LogQuery) => void;
  onSelect: (log: InterceptLog) => void;
  onReview: (row: ApprovalItem) => void;
  children: React.ReactNode;
}) {
  const [period, setPeriod] = useState<EventWindow>("24h");
  const [previewTime, setPreviewTime] = useState(Date.now);
  const { data, busy, error, load } = useAdminResource<EventSummary>(
    connection, "/api/v1/logs/summary?window=" + period, validSummary, refreshSeconds
  );
  const demo = useMemo(() => preview ? previewSummary(feed.localLogs, period, previewTime) : null,
    [feed.localLogs, period, preview, previewTime]);
  const summary = demo ?? data;
  const logs = preview ? feed.logs : feed.logs.filter((log) => log.id > 0);
  const { pending, approvals, queue } = operations;
  const refreshing = busy || feed.logsLoading || queue.busy;
  const refresh = () => {
    if (preview) setPreviewTime(Date.now());
    else void Promise.all([load(), feed.loadLogs(), operations.loadOperations()]);
  };

  return (
    <div className="overview">
      <section className="event-hero" aria-label="事件统计">
        <GatewayIllustration />
        <div className="overview-tools">
          <div className="overview-timestamp">
            <span>{preview ? "本地演示数据" : "网关安全事件"}</span>
            <small>{summary ? "更新于 " + formatBeijingTime(summary.end).slice(-8) : busy ? "同步中…" : "暂不可用"}</small>
          </div>
          <div className="segment" role="group" aria-label="统计时段">
            {Object.entries(WINDOWS).map(([key, label]) => (
              <button type="button" key={key} aria-pressed={key === period}
                onClick={() => setPeriod(key as EventWindow)}>{label}</button>
            ))}
          </div>
          <button type="button" className="overview-refresh" disabled={refreshing}
            onClick={refresh} title="刷新总览" aria-label="刷新总览">
            <RefreshCcw className={refreshing ? "animate-spin" : ""} aria-hidden /><span>刷新</span>
          </button>
        </div>
        <div className="stat-band">
          {stats.map(({ field, icon: Icon, label, tone, action }) => (
            <button type="button" key={field} data-tone={tone} disabled={!summary} onClick={() => {
              if (summary) onDrill({ since: summary.start, until: summary.end, action });
            }}>
              <span className="stat-label"><Icon aria-hidden />{label}</span>
              <b key={summary?.totals[field]} className="tnum" data-long={(summary?.totals[field] ?? 0) > 99999}>{summary ? summary.totals[field].toLocaleString("zh-CN") : "—"}</b>
              <ArrowUpRight aria-hidden />
            </button>
          ))}
        </div>
      </section>
      {error && <div className="notice is-error" role="alert">统计加载失败 · {error}。{summary ? "保留上次统计。" : "请确认网关支持统计接口。"}</div>}
      <div className="dashboard-columns">
        {summary ? <>
          <EventTrend key={"trend-" + period} data={summary} onDrill={onDrill} />
          <ThreatBreakdown key={"types-" + period} data={summary} onDrill={onDrill} />
        </> : [0, 1].map((i) => <div key={i} className={"chart-wait surface-panel" + (busy ? " skeleton" : "")}>
          {!busy && <button type="button" onClick={refresh} className="text-action">重试</button>}
        </div>)}
      </div>
      <div className="dashboard-columns overview-bottom">
        <section className="surface-panel latest-panel">
          <div className="panel-heading">
            <h2><Activity aria-hidden />最新事件</h2>
            <button type="button" className="text-action" onClick={() => navigateTo("logs")}>全部日志<ChevronRight aria-hidden /></button>
          </div>
          {feed.logsError && <p role="alert" className="notice is-error">日志加载失败 · {feed.logsError}</p>}
          <LogList logs={logs.slice(0, 5)} busy={feed.logsLoading} compact copyText={copyText} onSelect={onSelect}
            empty={feed.logsError ? "暂时无法显示网关记录" : "还没有审计事件，接入网关后可在这里查看。"} />
        </section>
        <div className="overview-side">
          {preview ? (
            <section className="surface-panel preview-note">
              <h2>体验安全审计</h2>
              <p>这里展示浏览器生成的示例。点击趋势图中的时段或风险类型即可查看对应日志。</p>
              <p>使用管理员账号登录后，可管理策略、密钥和审批。</p>
              <button type="button" className="text-action" onClick={() => navigateTo("help")}>查看接入说明<ChevronRight aria-hidden /></button>
            </section>
          ) : (
            <section className="surface-panel approvals-panel">
              <div className="panel-heading">
                <h2><Clock4 aria-hidden />待审批 <b className="counter">{pending ?? "—"}</b></h2>
                <button type="button" className="text-action" onClick={() => navigateTo("approvals")}>审批中心<ChevronRight aria-hidden /></button>
              </div>
              {queue.error && <p className="notice is-error" role="alert">队列刷新失败 · {queue.error}</p>}
              {approvals.length ? <ApprovalRows rows={approvals.slice(0, 3)} onSelect={onReview} compact /> :
                !queue.error && <div className="state-message"><ClipboardCheck aria-hidden />{queue.busy ? "加载中…" : "暂无待审批申请"}</div>}
            </section>
          )}
          {!preview && <button className="gateway-shortcut" type="button" onClick={() => navigateTo("gateway")}>
            <Play aria-hidden /><span>网关测试<small>验证请求与策略</small></span><ArrowUpRight aria-hidden />
          </button>}
        </div>
      </div>
      {!preview && children}
    </div>
  );
}
