"use client";

import { useEffect, useMemo, useState } from "react";
import { Activity, ArrowUpRight, Clock3, Pause, Play, Radio, ShieldCheck, X } from "lucide-react";
import { useLiveEvents } from "../hooks/use-live-events";
import type { AdminConnection } from "../hooks/use-admin-resource";
import { eventKey, EVENT_LIMIT, riskBand, type LiveEvent } from "../live-events";
import { actionInfo, threatLabel } from "../monitoring";
import { formatBeijingTime } from "../time-utils";
import { formatMetricsLatency } from "../app-meta";
import type { ParsedMetrics } from "../types";
import { AnimatedNumber } from "./animated-number";
import { Wordmark } from "./brand";
import { Dialog } from "./dialog";
import { buttonClass, reasonLabel } from "./ui-kit";

type Source = NonNullable<AdminConnection>;
type Props = {
  connection: Source;
  metrics: ParsedMetrics | null;
  error: string;
  onExit: () => void;
  onInspect: (requestId: string) => void;
};

const statusLabels = { live: "实时连接", connecting: "连接中", retry: "正在重连", denied: "访问受限" };
const grades = ["高危", "中危", "低危", "未评分"] as const;
const integer = (value: number) => Math.round(value).toLocaleString("zh-CN");

function Clock() {
  const [now, setNow] = useState(() => new Date().toISOString());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date().toISOString()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return <time className="live-clock tnum" dateTime={now}>北京 {formatBeijingTime(now)}</time>;
}

function EventRow({ event, inspect, highlight, select }: {
  event: LiveEvent; inspect: Props["onInspect"]; highlight: string; select: (key: string) => void;
}) {
  const action = actionInfo(event.action);
  const name = threatLabel(event.threat);
  const time = event.time ? new Date(event.time).toISOString() : undefined;
  return (
    <button type="button" className="live-row" onClick={() => inspect(event.requestId)}
      data-active={eventKey(event) === highlight} onMouseEnter={() => select(eventKey(event))}
      onMouseLeave={() => select("")} onFocus={() => select(eventKey(event))} onBlur={() => select("")}
      disabled={!event.requestId} title={event.requestId ? "查看对应请求的所有审计事件" : "未记录请求 ID"}>
      <time className="tnum" dateTime={time} title={formatBeijingTime(time)}>
        {time ? formatBeijingTime(time).slice(-8) : "—"}
      </time>
      <span className={"chip chip-" + action.tone}>{action.label}</span>
      <span className="live-summary">
        <strong>{name}</strong>
        <small>{reasonLabel(event.reason) || event.layer || "未记录原因"}</small>
      </span>
      <span className="live-request"><code>{event.requestId || "—"}</code><small>{event.layer}</small></span>
      <span className="live-score tnum" data-grade={riskBand(event.risk)}>{event.risk?.toFixed(2) ?? "—"}</span>
      <ArrowUpRight aria-hidden />
    </button>
  );
}

function RiskDial({ events, inspect, highlight, select }: {
  events: LiveEvent[];
  inspect: Props["onInspect"];
  highlight: string;
  select: (key: string) => void;
}) {
  const active = events.find((event) => eventKey(event) === highlight);
  const scored = events.filter((event) => event.risk !== null);
  const max = scored.length ? Math.max(...scored.map((event) => event.risk ?? 0)) : null;
  return <section className="surface-panel risk-dial">
    <h2>风险评分<small>从顶部顺时针，由新到旧</small></h2>
    <div className="risk-plot">
      <div className="risk-ring">
        <svg viewBox="-110 -110 220 220" aria-hidden fill="none" onMouseLeave={() => select("")}>
          <circle r="105" stroke="var(--text-muted)" opacity=".55" strokeDasharray=".3 1.7" pathLength="240" strokeWidth="3" />
          <circle r="54" stroke="var(--divider-strong)" />
          <path d="M-3-110h6l-3 5z" fill="var(--text-primary)" />
          {Array.from({ length: EVENT_LIMIT }, (_, i) => {
            const event = events[i];
            const key = event ? eventKey(event) : "";
            const distance = 63 + (event?.risk || 0) * 33;
            const grade = riskBand(event?.risk ?? null);
            return <g key={key || "empty-" + i} data-grade={grade} transform={"rotate(" + i * (360 / EVENT_LIMIT) + ")"}
              onMouseEnter={() => select(key)} onClick={() => event?.requestId && inspect(event.requestId)}
              className={event?.requestId ? "risk-sample" : ""} strokeLinecap="round"
              opacity={active && key !== highlight ? .38 : 1}>
              <path d="M0-64V-96" stroke="var(--divider)" strokeWidth="10" />
              {event && <>
                <path d={"M0-63V-" + distance} stroke="currentColor" strokeWidth="9" />
                <path d="M0-56V-102" stroke="transparent" strokeWidth="15" />
                <title>{threatLabel(event.threat)} · {event.risk?.toFixed(2) ?? "未评分"}</title>
              </>}
            </g>;
          })}
        </svg>
        <div className="risk-center" data-grade={riskBand(active ? active.risk : max)}>
          <strong>{(active ? active.risk : max)?.toFixed(2) ?? "—"}</strong>
          <small>{active ? riskBand(active.risk) : "最高分"}</small>
        </div>
      </div>
      <div className="grade-grid">
        {grades.map((grade) => <div key={grade} data-grade={grade}><span>{grade}</span>
          <b className="tnum">{events.filter((event) => riskBand(event.risk) === grade).length}</b></div>)}
      </div>
    </div>
    {active && <p>{threatLabel(active.threat)} · {active.time ? formatBeijingTime(new Date(active.time).toISOString()).slice(-8) : "时间未知"}</p>}
  </section>;
}

export default function SecurityDashboard({ connection, metrics, error, onExit, onInspect }: Props) {
  const feed = useLiveEvents(connection);
  const [highlight, select] = useState("");
  const [snapshot, freeze] = useState<{ source: Source; events: LiveEvent[] } | null>(null);
  const paused = snapshot?.source === connection;
  const events = paused ? snapshot.events : feed.events;
  const threats = useMemo(() => {
    const counts = new Map<string, number>();
    for (const event of events) counts.set(event.threat, (counts.get(event.threat) ?? 0) + 1);
    return [...counts].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [events]);
  const stats = [
    { label: "HTTP 请求", value: metrics?.totalRequests, icon: Activity },
    { label: "HTTP 403", value: metrics?.forbiddenRequests, icon: ShieldCheck },
    { label: "服务端错误", value: metrics?.serverErrors, icon: Radio },
    { label: "平均响应延迟", value: metrics?.latencyCount ? metrics.latencySum / metrics.latencyCount : null,
      icon: Clock3, format: formatMetricsLatency },
  ];

  return (
    <Dialog label="安全大屏" className="soc-shell" onClose={onExit}>
      <div className="live-board">
        <header className="live-header">
          <Wordmark />
          <h2>安全大屏</h2>
          <span className={"chip chip-" + (feed.status === "live" ? "success" : "warning")} role="status">
            <span className="status-dot" data-health={feed.status === "live" ? "online" : "checking"} />
            {statusLabels[feed.status]}
          </span>
          <Clock />
          <button type="button" data-initial-focus className={buttonClass()} onClick={onExit} aria-label="退出大屏">
            <X aria-hidden /><span>退出大屏</span>
          </button>
        </header>
        <div className="live-content">
          <section className="live-counters surface-panel" aria-label="网关进程累计指标">
            {stats.map(({ label, value, icon: Icon, format }) => (
              <div key={label}><span><Icon aria-hidden />{label}</span>
                <strong className="tnum">{value == null ? "—" : <AnimatedNumber value={value} durationMs={450} format={format ?? integer} />}</strong>
              </div>
            ))}
          </section>
          <p className="live-caption"><span>{error ? "指标更新失败 · " + error : "当前网关进程自启动以来的统计 · 每 10 秒更新"}</span>
            <code title={connection.base}>{connection.base}</code></p>
          <div className="live-columns">
            <section className="surface-panel live-feed">
              <header className="panel-heading">
                <h2>安全事件流</h2>
                <small>最近 {events.length} 条 · 北京时间 · 点选查看日志</small>
                <button type="button" className={buttonClass()} aria-pressed={paused}
                  onClick={() => freeze(paused ? null : { source: connection, events })}>
                  {paused ? <Play aria-hidden /> : <Pause aria-hidden />}{paused ? "继续更新" : "暂停列表"}
                </button>
              </header>
              {feed.error && <p role="alert" className="notice is-error">历史日志读取失败 · {feed.error}</p>}
              <div className="live-rows">
                {events.length ? events.map((event) => (
                  <EventRow key={eventKey(event)} event={event} inspect={onInspect} highlight={highlight} select={select} />
                )) : <div className="state-message"><Radio aria-hidden />{feed.busy ? "加载近期事件…" : "等待网关记录安全事件"}</div>}
              </div>
            </section>
            <aside className="live-breakdown">
              <RiskDial events={events} inspect={onInspect} highlight={highlight} select={select} />
              <section className="surface-panel">
                <h2>事件类型 <small>当前列表</small></h2>
                {threats.length ? threats.map(([name, count]) => (
                  <div className="live-bar" key={name}>
                    <span><span>{threatLabel(name)}</span><b className="tnum">{count}</b></span>
                    <div><i style={{ width: (100 * count / events.length) + "%" }} /></div>
                  </div>
                )) : <div className="state-message">暂无事件</div>}
              </section>
            </aside>
          </div>
        </div>
      </div>
    </Dialog>
  );
}
