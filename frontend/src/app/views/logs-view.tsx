"use client";

import { useMemo, useState } from "react";
import { ArrowDown, Download, Plus, RefreshCcw, Search, Trash2, X } from "lucide-react";
import { LogList, type CopyText } from "../components/intercept-log-card";
import { GlassSelect } from "../components/glass-select";
import { asNumber, buttonClass, inputBase, reasonLabel } from "../components/ui-kit";
import { detailText } from "../api-client";
import { ACTIONS, actionInfo, requestId, threatLabel } from "../monitoring";
import { formatBeijingTime } from "../time-utils";
import type { useLogs } from "../hooks/use-logs";
import type { InterceptLog } from "../types";

const risks = [
  { value: "all", label: "全部风险" }, { value: "high", label: "高危" },
  { value: "medium", label: "中危" }, { value: "low", label: "低危" },
];

export function LogsView({
  clearLocalLogs, copyText, downloadLogs, feed, preview, seedLogs, setSelectedLog,
}: {
  clearLocalLogs: () => void;
  copyText: CopyText;
  downloadLogs: (logs: InterceptLog[]) => void;
  feed: ReturnType<typeof useLogs>;
  preview: boolean;
  seedLogs: () => void;
  setSelectedLog: (log: InterceptLog) => void;
}) {
  const { logs, localLogs, query, setQuery, loadLogs, logsError, logsLoading, hasMore, loadMore } = feed;
  const [search, setSearch] = useState("");
  const [risk, setRisk] = useState("all");
  const [threat, setThreat] = useState("all");
  const [action, setAction] = useState("all");
  const scoped = Object.keys(query).length > 0;
  const threats = useMemo(() => [
    { value: "all", label: "全部类型" },
    ...Array.from(new Set(logs.map((log) => log.threat_type))).map((value) => ({ value, label: threatLabel(value) })),
  ], [logs]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return logs.filter((log) => {
      const score = asNumber(log.details.risk_score, NaN);
      if (risk !== "all" && (log.details.risk_score == null || !Number.isFinite(score)
        || risk !== (score >= 0.9 ? "high" : score >= 0.75 ? "medium" : "low"))) return false;
      if (threat !== "all" && log.threat_type !== threat) return false;
      if (action !== "all" && log.action_taken !== action) return false;
      return !q || [
        log.threat_type, threatLabel(log.threat_type), log.action_taken, actionInfo(log.action_taken).label,
        log.original_prompt, requestId(log), reasonLabel(detailText(log.details.reason), detailText(log.details.category)),
        detailText(log.details.matched_rules),
      ].join(" ").toLowerCase().includes(q);
    });
  }, [logs, risk, action, threat, search]);
  const reset = () => { setSearch(""); setThreat("all"); setRisk("all"); setAction("all"); };
  const filters = !!search || threat !== "all" || action !== "all" || risk !== "all";
  return (
    <div className="log-screen">
      {scoped && <div className="notice scope-notice">
        <span>{preview ? "演示数据" : "网关记录"} · {query.since && query.until &&
          formatBeijingTime(query.since) + " 至 " + formatBeijingTime(query.until) + "（北京）"}
          {query.action && " · " + actionInfo(query.action).label}
          {query.threat_type && " · " + threatLabel(query.threat_type)}
          {query.request_id && "请求 ID " + query.request_id}
        </span>
        <button type="button" className="text-action" onClick={() => { setQuery({}); reset(); }}><X aria-hidden />取消限定</button>
      </div>}
      <section className="surface-panel">
        <div className="log-filters">
          <label><Search aria-hidden /><input aria-label="搜索已加载日志" placeholder="搜索请求 ID、风险类型、输入"
            className={inputBase} value={search} onChange={(event) => setSearch(event.target.value)} /></label>
          <GlassSelect value={action} onChange={setAction} ariaLabel="处置筛选" options={[
            { value: "all", label: "全部处置" }, ...ACTIONS.map(({ label, value }) => ({ label, value })),
            { value: "Allowed", label: "已放行" },
          ]} />
          <GlassSelect value={risk} onChange={setRisk} options={risks} ariaLabel="风险等级筛选" />
          <GlassSelect value={threat} onChange={setThreat} options={threats} ariaLabel="威胁类型筛选" />
        </div>
        <div className="log-toolbar">
          <span className="tnum">已加载 {logs.length} 条 · 匹配 {filtered.length} 条{preview && " · 仅本地演示"}</span>
          {filters && <button type="button" className="text-action" onClick={reset}>清除筛选</button>}
          <div>
            {!preview && <button type="button" className={buttonClass()} disabled={logsLoading} onClick={() => void loadLogs()}>
              <RefreshCcw className={logsLoading ? "animate-spin" : ""} aria-hidden />刷新
            </button>}
            <button type="button" className={buttonClass()} disabled={!filtered.length} onClick={() => downloadLogs(filtered)}>
              <Download aria-hidden />导出
            </button>
          </div>
        </div>
        {logsError && <p className="notice is-error" role="alert">日志加载失败 · {logsError}</p>}
        <LogList logs={filtered} busy={logsLoading} copyText={copyText} onSelect={setSelectedLog}
          empty={filters ? "已加载的日志中没有匹配项" : logsError ? "暂时无法显示网关记录" : "暂无安全事件"} />
        {hasMore && <div className="load-more"><button className={buttonClass()} type="button" disabled={logsLoading}
          onClick={() => void loadMore()}><ArrowDown aria-hidden />加载更多日志</button></div>}
      </section>
      {!preview && !scoped && <section className="log-local">
        <span>本地验证 · {localLogs.length} 条，仅存于当前浏览器</span>
        <button type="button" className={buttonClass("ghost")} onClick={seedLogs}><Plus aria-hidden />验证样例</button>
        <button type="button" className={buttonClass("ghost")} disabled={!localLogs.length} onClick={clearLocalLogs}>
          <Trash2 aria-hidden />清空本地日志
        </button>
      </section>}
    </div>
  );
}
