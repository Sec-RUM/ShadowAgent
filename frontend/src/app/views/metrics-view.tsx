"use client";

import { useState } from "react";
import { Activity, ArrowDownWideNarrow, Clock3, Database, Gauge, Radio, RefreshCcw, Search, ShieldAlert, TriangleAlert } from "lucide-react";
import { buttonClass, inputBase } from "../components/ui-kit";
import { formatMetricsCount as count, formatMetricsLatency as latency } from "../app-meta";
import { metricIntervals } from "../metrics";
import { formatBeijingTime } from "../time-utils";
import type { useMetrics } from "../hooks/use-metrics";
import type { HealthState, MetricsRouteRow } from "../types";

const average = (row: Pick<MetricsRouteRow, "latencyCount" | "latencySum">) =>
  row.latencyCount ? row.latencySum / row.latencyCount : null;
const statusTone = (code: string) =>
  code.startsWith("2") ? "success" : code.startsWith("5") ? "danger" : code.startsWith("4") ? "warning" : "info";
const qps = (n?: number | null) => n == null ? "—" : n.toLocaleString("zh-CN", { maximumFractionDigits: 2 });
const time = (stamp: number) => formatBeijingTime(new Date(stamp).toISOString()).slice(-8);

function IntervalPlot({ series, stamps }: { series: number[]; stamps: number[] }) {
  const [index, setIndex] = useState<number | null>(null);
  const max = Math.max(.01, ...series);
  const i = index != null && index < series.length ? index : series.length - 1;
  const end = stamps.length - 1;
  return <section className="surface-panel qps-plot">
    <div className="panel-heading"><h2>请求速率</h2><span className="unit">请求数 / 秒</span></div>
    {series.length ? <>
      <div className="rate-readout"><strong>{qps(series[i])}</strong>
        <span>{time(stamps[end - series.length + i])} – {time(stamps[end - series.length + i + 1])}</span>
      </div>
      <div className="rate-bars" onMouseLeave={() => setIndex(null)} aria-label="各采样区间的请求速率">
        {series.map((value, j) => <span key={stamps[end - series.length + j + 1]} onMouseEnter={() => setIndex(j)}
          data-active={i === j}><i style={{ height: 100 * value / max + "%" }} /></span>)}
      </div>
      <input className="rate-picker" type="range" aria-label="查看采样区间" min={0} max={series.length - 1} value={i}
        aria-valuetext={qps(series[i]) + " 次每秒"} onChange={(event) => setIndex(Number(event.target.value))}
        onBlur={() => setIndex(null)} />
    </> : <div className="state-message"><Radio aria-hidden />再采集一次即可计算区间速率</div>}
  </section>;
}

function Routes({ routes }: { routes: MetricsRouteRow[] }) {
  const [term, search] = useState("");
  const [sort, reorder] = useState("traffic");
  const rows = routes.filter((row) => row.route.toLowerCase().includes(term.trim().toLowerCase()));
  if (sort === "latency") rows.sort((a, b) => (average(b) ?? -1) - (average(a) ?? -1));
  return <section className="surface-panel">
    <div className="panel-heading"><h2>路由统计</h2><span className="unit">{rows.length} / {routes.length} 个路由</span></div>
    <div className="manage-filters">
      <label className="search-field"><Search aria-hidden /><input type="search" className={inputBase} aria-label="搜索路由"
        value={term} onChange={(event) => search(event.target.value)} placeholder="按路由查找" /></label>
      <label className="sort-metrics"><ArrowDownWideNarrow aria-hidden />
        <select aria-label="路由排序" value={sort} onChange={(event) => reorder(event.target.value)} className={inputBase}>
          <option value="traffic">请求最多</option><option value="latency">延迟最高</option>
        </select>
      </label>
    </div>
    <div className="manage-row route-row column-labels"><span>路由</span><span>累计请求</span><span>平均延迟</span><span>HTTP 状态码与次数</span></div>
    {rows.length ? rows.map((row) => {
      const seconds = average(row);
      return <div key={row.route} className="manage-row route-row">
        <code>{row.route}</code>
        <span><small>请求数 </small>{count(row.requests)}</span>
        <span><small>平均延迟 </small>{seconds == null ? "—" : latency(seconds)}</span>
        <div>{Object.entries(row.statusCodes).map(([code, total]) => <span key={code} className={"chip chip-" + statusTone(code)}>{code} × {count(total)}</span>)}</div>
      </div>;
    }) : <div className="state-message">{term ? "没有匹配的路由" : "等待网关接收请求"}</div>}
  </section>;
}

export function MetricsView({
  hasAdminAccess, health, loadMetrics, metricsAutoRefresh: auto, metricsError: error, metricsHistory: history,
  metricsLoading, metricsSnapshot: snapshot, setMetricsAutoRefresh: setAuto,
}: ReturnType<typeof useMetrics> & { hasAdminAccess: boolean; health: HealthState }) {
  if (!hasAdminAccess) return <p className="notice">运行状态需要管理员权限。</p>;
  const last = history.at(-1);
  const { qpsSeries, averageQps, latestLatency, windowSeconds } = metricIntervals(history);
  const allLatency = snapshot ? average(snapshot) : null;
  const codes = new Map<string, number>();
  for (const row of snapshot?.routes ?? []) {
    for (const [code, value] of Object.entries(row.statusCodes)) codes.set(code, (codes.get(code) ?? 0) + value);
  }
  const groups = [...codes].sort((a, b) => b[1] - a[1]);
  const stats = [
    { label: "累计请求", value: snapshot ? count(snapshot.totalRequests) : "—", icon: Activity, hint: health.message },
    { label: "HTTP 403", value: snapshot ? count(snapshot.forbiddenRequests) : "—", icon: ShieldAlert, hint: "含权限不足和策略阻断" },
    { label: "服务端错误", value: snapshot ? count(snapshot.serverErrors) : "—", icon: TriangleAlert, hint: "HTTP 5xx" },
    { label: "平均延迟", value: allLatency != null ? latency(allLatency) : "—", icon: Clock3, hint: snapshot ? count(snapshot.latencyCount) + " 次采样" : "尚未采集" },
  ];
  const retention = Object.entries(snapshot?.retentionPurged ?? {});
  return <div className="manage-screen runtime-screen">
    <div className="manage-toolbar">
      <span>当前网关进程 · {last ? "采集于 " + time(last.ts) : "等待采集"}</span>
      <div className="tools-cluster">
        <button type="button" className={buttonClass()} aria-pressed={auto} onClick={() => setAuto(!auto)}>
          <span className="status-dot" data-health={auto ? "online" : "unknown"} />{auto ? "每 5 秒刷新" : "已暂停刷新"}
        </button>
        <button type="button" className={buttonClass()} disabled={metricsLoading} onClick={() => loadMetrics({ silent: false })}>
          <RefreshCcw aria-hidden className={metricsLoading ? "animate-spin" : ""} />刷新
        </button>
      </div>
    </div>
    {error && <div className="notice is-error" role="alert">指标更新失败 · {error}。{snapshot ? "正在显示上次采集结果。" : "请检查网关连接和管理员凭据。"}</div>}
    <section className="surface-panel runtime-totals" aria-label="进程启动以来的指标">
      {stats.map(({ label, value, icon: Icon, hint }) => <div key={label}>
        <span><Icon aria-hidden />{label}</span><b>{value}</b><small>{hint}</small>
      </div>)}
    </section>
    <div className="dashboard-columns">
      <IntervalPlot series={qpsSeries} stamps={history.map((s) => s.ts)} />
      <section className="surface-panel status-groups">
        <div className="panel-heading"><h2>状态码分布</h2><span className="unit">累计</span></div>
        {groups.length ? groups.map(([code, value]) => {
          const ratio = 100 * value / (snapshot?.totalRequests || 1);
          return <div key={code} className="code-bar">
            <span className={"chip chip-" + statusTone(code)}>{code}</span>
            <div><i style={{ width: ratio + "%", backgroundColor: "var(--tone-" + statusTone(code) + ")" }} /></div>
            <b>{count(value)}</b><span>{ratio.toFixed(1)}%</span>
          </div>;
        }) : <div className="state-message">暂无请求</div>}
      </section>
    </div>
    <div className="runtime-note"><Gauge aria-hidden />最近 {Math.round(windowSeconds)} 秒平均 {qps(averageQps)} 请求 / 秒
      <span>最新区间平均延迟 {latestLatency != null ? latency(latestLatency) : "—"}</span>
      <span>采集时间均为北京时间</span>
    </div>
    <Routes routes={snapshot?.routes ?? []} />
    {!!retention.length && <section className="surface-panel retention-panel">
      <div className="panel-heading"><h2>数据保留清理</h2><Database aria-hidden /></div>
      {retention.map(([table, purged]) => <div className="manage-row" key={table}><code>{table}</code><span>已清理 {count(purged)} 行</span></div>)}
    </section>}
  </div>;
}
