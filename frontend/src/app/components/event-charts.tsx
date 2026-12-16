"use client";

import { useState } from "react";
import { ChartNoAxesCombined, ChartSpline, ChartPie } from "lucide-react";
import { threatLabel, type EventBucket, type EventSummary, type LogQuery } from "../monitoring";
import { formatBeijingTime } from "../time-utils";

type ChartProps = { data: EventSummary; onDrill: (query: LogQuery) => void };
const n = (value: number) => value.toLocaleString("zh-CN");

function intervalLabel(bucket: EventBucket, week: boolean) {
  const start = formatBeijingTime(bucket.start).slice(5, 16);
  const end = formatBeijingTime(bucket.end).slice(5, 16);
  return [start, week || end.slice(0, 5) !== start.slice(0, 5) ? end : end.slice(6)].join(" – ");
}

// Horizontal tangents between sample centers keep the curve inside each
// pair of measured values. The buttons always refer to the actual buckets.
export function EventTrend({ data, onDrill }: ChartProps) {
  const [hover, setHover] = useState<number | null>(null);
  const week = data.window === "7d";
  const { buckets } = data;
  const peak = Math.max(...buckets.map((b) => b.total), 1);
  const step = Math.max(1, Math.ceil(peak / 4));
  const max = step * 4;
  const width = 1000 / buckets.length;
  const points = buckets.map((b, i) => ({ x: (i + .5) * width, y: 100 - (b.total / max) * 100 }));
  const curve = points.map(({ x, y }, i) => {
    if (!i) return "M" + x + "," + y;
    const mid = x - width / 2;
    return "C" + mid + "," + points[i - 1].y + " " + mid + "," + y + " " + x + "," + y;
  }).join(" ");
  const ticks = [0, .25, .5, .75, 1];
  const formatAxis = (date: string) => formatBeijingTime(date).slice(week ? 5 : 11, week ? 10 : 16);

  return (
    <section className="surface-panel trend-panel">
      <div className="panel-heading"><h2><ChartSpline aria-hidden />事件趋势</h2><span className="unit">{week ? "每 6 小时" : data.window === "1h" ? "每 2 分钟" : "每小时"} · 北京时间</span></div>
      <div className="trend-chart" role="group" aria-label="按时段查看日志">
        {ticks.map((fraction) => <div key={fraction} className="axis-line" style={{ bottom: fraction * 100 + "%" }}>
          <span>{n(fraction * max)}</span>
        </div>)}
        {data.totals.total > 0 ? <>
          <svg aria-hidden viewBox="0 0 1000 100" preserveAspectRatio="none" className="area-chart">
            <defs>
              <linearGradient id="trend-line" x1="0" y1="0" x2="1" y2="0">
                <stop stopColor="var(--tone-info)" />
                <stop offset=".48" stopColor="var(--chart-main)" />
                <stop offset="1" stopColor="var(--tone-accent)" />
              </linearGradient>
              <linearGradient id="trend-fill" x1="0" y1="0" x2="0" y2="1">
                <stop stopColor="var(--chart-main)" stopOpacity=".3" />
                <stop offset="1" stopColor="var(--chart-main)" stopOpacity=".02" />
              </linearGradient>
            </defs>
            <path d={curve + "V100H" + points[0].x + "Z"} fill="url(#trend-fill)" />
            <path d={curve} fill="none" stroke="url(#trend-line)" strokeLinecap="round" strokeWidth="2.5" vectorEffect="non-scaling-stroke" />
          </svg>
          <div className="trend-targets" onMouseLeave={() => setHover(null)}>
            {buckets.map((b, i) => {
              const label = intervalLabel(b, week);
              const visible = i === hover;
              return <button type="button" key={b.start} onMouseEnter={() => setHover(i)} onFocus={() => setHover(i)}
                onBlur={() => setHover(null)} aria-label={label + "，" + b.total + " 条事件，查看日志"}
                onClick={() => onDrill({ since: b.start, until: b.end })}
                tabIndex={i === (hover ?? buckets.length - 1) ? 0 : -1}
                onKeyDown={(event) => {
                  if (event.key === "ArrowRight" || event.key === "ArrowLeft") {
                    event.preventDefault();
                    const next = event.key === "ArrowRight" ? event.currentTarget.nextElementSibling : event.currentTarget.previousElementSibling;
                    if (next instanceof HTMLButtonElement) next.focus();
                  } else if (event.key === "Escape") setHover(null);
                }}>
                {(visible || b.total === peak || i === buckets.length - 1) &&
                  <span className={"data-point" + (visible ? " is-active" : "")} style={{ top: points[i].y + "%" }} />}
                {visible && <span role="tooltip" className={"trend-tip " + (i < buckets.length / 2 ? "to-right" : "to-left")}>
                  <span>{label}</span>
                  <strong>{n(b.total)} 条事件</strong>
                  <span>阻断 {b.blocked} · 监测 {b.monitored} · 脱敏 {b.redacted}</span>
                </span>}
              </button>;
            })}
          </div>
        </> : <div className="chart-empty"><ChartNoAxesCombined aria-hidden />这段时间没有安全事件</div>}
        <div className="axis-x">
          {ticks.map((fraction) => <span key={fraction}>{formatAxis(fraction === 1 ? data.end : buckets[Math.floor(fraction * buckets.length)].start)}</span>)}
        </div>
      </div>
    </section>
  );
}

const colors = ["var(--chart-main)", "var(--tone-info)", "var(--tone-warning)", "var(--tone-danger)", "var(--chart-other)"];

export function ThreatBreakdown({ data, onDrill }: ChartProps) {
  const [selected, setSelected] = useState<number | null>(null);
  const { threats, totals } = data;
  const parts = threats.length > 5
    ? [...threats.slice(0, 4), { threat_type: "", count: threats.slice(4).reduce((n, t) => n + t.count, 0) }]
    : threats;
  const rowDrill = (threat_type: string) => {
    if (threat_type) onDrill({ since: data.start, until: data.end, threat_type });
  };
  const active = selected !== null ? parts[selected] : null;
  const percent = (count: number) => totals.total ? count / totals.total * 100 : 0;
  return (
    <section className="surface-panel threat-panel">
      <div className="panel-heading"><h2><ChartPie aria-hidden />风险分布</h2><span className="unit">{threats.length} 种类型</span></div>
      <div className="breakdown">
        <div className="donut" aria-hidden onMouseLeave={() => setSelected(null)}>
          <svg viewBox="0 0 120 120">
            <circle cx="60" cy="60" r="40" stroke="var(--text-muted)" opacity=".52" pathLength="120"
              strokeWidth="3" strokeDasharray=".22 1.78" fill="none" />
            <circle cx="60" cy="60" r="51" stroke="var(--divider)" strokeWidth="12" fill="none" />
            {parts.map((item, i) => {
              const share = percent(item.count);
              const offset = parts.slice(0, i).reduce((sum, row) => sum + percent(row.count), 0);
              const size = share - (parts.length > 1 ? Math.min(1, share / 4) : 0);
              return <circle key={item.threat_type} cx="60" cy="60" r="51" fill="none" stroke={colors[i]}
                onMouseEnter={() => setSelected(i)}
                onClick={() => rowDrill(item.threat_type)} className={item.threat_type ? "ring-slice" : undefined}
                strokeWidth={selected === i ? 15 : 12} opacity={active && selected !== i ? .35 : 1}
                pathLength="100" strokeDasharray={size + " " + (100 - size)} strokeDashoffset={-offset} />;
            })}
          </svg>
          <div><b>{active ? Math.round(percent(active.count)) + "%" : n(totals.total)}</b><small>{active ? "占比" : "事件总数"}</small></div>
        </div>
        <div className="legend" onMouseLeave={() => setSelected(null)}>
          {parts.length === 0 && <p>暂无风险记录</p>}
          {parts.map((row, i) => (
            <button type="button" key={row.threat_type} disabled={!row.threat_type}
              onFocus={() => setSelected(i)} onBlur={() => setSelected(null)} onMouseEnter={() => setSelected(i)}
              onClick={() => rowDrill(row.threat_type)}>
              <i style={{ backgroundColor: colors[i] }} /><span title={row.threat_type}>{threatLabel(row.threat_type) || "其他"}</span>
              <b>{n(row.count)}</b>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}
