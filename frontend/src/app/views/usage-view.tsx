"use client";

import { useState } from "react";
import { AlertTriangle, ArrowUpRight, BarChart3, Download, FileSpreadsheet } from "lucide-react";
import { RecordsState, Refresh } from "../components/admin-controls";
import { buttonClass } from "../components/ui-kit";
import type { AdminConnection } from "../hooks/use-admin-resource";
import { downloadUsageCsv, useUsage } from "../hooks/use-usage";
import { formatTokens, formatUsd, USAGE_RANGES, usageQuery, usageWindow, type UsageRangeKey } from "../usage";
import type { Toast, UsageAggregate } from "../types";

function rangeDays(key: UsageRangeKey) {
  return USAGE_RANGES.find((item) => item.key === key)?.days ?? 7;
}

function Cost({ row }: { row: UsageAggregate }) {
  const unpriced = row.unpriced_requests > 0;
  return <span title={unpriced ? `${row.unpriced_requests} 次未定价请求，金额未知` : undefined}>
    {formatUsd(row.estimated_cost_usd)}
    {unpriced && row.estimated_cost_usd !== null && <small className="usage-unpriced"> +{row.unpriced_requests} 未定价</small>}
  </span>;
}

export function UsageView({ connection, refreshSeconds, addToast, onConfigureBudgets }: {
  connection: AdminConnection;
  refreshSeconds: number;
  addToast: (message: string, type?: Toast["type"]) => void;
  onConfigureBudgets: () => void;
}) {
  const [rangeKey, setRangeKey] = useState<UsageRangeKey>("7d");
  const [window, setWindow] = useState(() => usageWindow(7));
  const [exporting, setExporting] = useState(false);
  const query = usageQuery(window);
  const { summary, busy, error, load } = useUsage(connection, query, refreshSeconds);

  const changeRange = (key: UsageRangeKey) => {
    setRangeKey(key);
    setWindow(usageWindow(rangeDays(key)));
  };
  const exportCsv = async () => {
    if (exporting) return;
    setExporting(true);
    try {
      const filename = await downloadUsageCsv(connection, query);
      addToast("已导出 " + filename, "success");
    } catch (cause) {
      addToast(cause instanceof Error ? cause.message : "导出失败", "error");
    } finally {
      setExporting(false);
    }
  };
  const totals = summary?.totals;
  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <div className="segment" role="group" aria-label="统计时间窗口">
          {USAGE_RANGES.map((item) => (
            <button type="button" key={item.key} aria-pressed={item.key === rangeKey} onClick={() => changeRange(item.key)}>
              {item.label}
            </button>
          ))}
        </div>
        <div className="tools-cluster">
          <button type="button" className={buttonClass()} disabled={!connection || busy || exporting} onClick={() => void exportCsv()}>
            <Download aria-hidden />{exporting ? "正在导出…" : "导出 CSV"}
          </button>
          <button type="button" className={buttonClass("primary")} onClick={onConfigureBudgets}>
            <ArrowUpRight aria-hidden />配置预算
          </button>
        </div>
      </div>

      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><BarChart3 aria-hidden /></div>
          <div>
            <h2>用量与成本</h2>
            <p>按模型、密钥与组织查看当前租户的 token 用量和预估成本。金额按 <code>SHADOW_AGENT_MODEL_PRICING</code> 估算；未定价模型记为未知，不会按 0 计费。</p>
          </div>
        </div>
        <div className="manage-filters">
          <span className="manage-count">窗口 · {window.since.slice(0, 16).replace("T", " ")} → {window.until.slice(0, 16).replace("T", " ")} UTC</span>
          <Refresh busy={busy} onClick={() => void load()} />
        </div>
        {error && summary && <p role="alert" className="notice is-error">刷新失败 · {error}。正在显示上次结果。</p>}
        {!summary && <RecordsState error={error} busy={busy} empty="当前窗口没有用量记录" retry={() => void load()} />}
        {summary && totals && <>
          {totals.unpriced_requests > 0 && <div className="notice usage-warning" role="status">
            <AlertTriangle aria-hidden />
            <span>有 {totals.unpriced_requests} 次请求使用了未配置单价的模型：预估金额未知（不会按 0 计入），这些请求仍受 Token 预算约束。</span>
          </div>}
          <div className="usage-stats">
            <div><small>请求数</small><strong>{formatTokens(totals.requests)}</strong></div>
            <div><small>总 Token</small><strong>{formatTokens(totals.total_tokens)}</strong>
              <span>输入 {formatTokens(totals.prompt_tokens)} · 输出 {formatTokens(totals.completion_tokens)}</span></div>
            <div><small>预估成本</small><strong>{formatUsd(totals.estimated_cost_usd)}</strong>
              <span>{totals.unpriced_requests ? `含 ${totals.unpriced_requests} 次未定价请求` : "全部请求已定价"}</span></div>
            <div><small>未定价请求</small><strong>{formatTokens(totals.unpriced_requests)}</strong>
              <span>{totals.unpriced_requests ? "金额未知" : "无"}</span></div>
          </div>

          <div className="usage-section">
            <h3>按模型</h3>
            {!summary.by_model.length ? <RecordsState busy={false} empty="当前窗口没有模型用量" retry={() => void load()} /> :
              <div className="usage-table-wrap">
                <table className="usage-table">
                  <thead><tr><th>模型</th><th>请求数</th><th>输入 Token</th><th>输出 Token</th><th>总 Token</th><th>预估成本</th><th>未定价请求</th></tr></thead>
                  <tbody>{summary.by_model.map((row) => <tr key={row.model || "(empty)"}>
                    <td><code>{row.model || "—"}</code></td>
                    <td>{formatTokens(row.requests)}</td>
                    <td>{formatTokens(row.prompt_tokens)}</td>
                    <td>{formatTokens(row.completion_tokens)}</td>
                    <td>{formatTokens(row.total_tokens)}</td>
                    <td><Cost row={row} /></td>
                    <td>{formatTokens(row.unpriced_requests)}</td>
                  </tr>)}</tbody>
                </table>
              </div>}
          </div>

          <div className="usage-section">
            <h3>按密钥</h3>
            {!summary.by_key.length ? <RecordsState busy={false} empty="当前窗口没有密钥用量" retry={() => void load()} /> :
              <div className="usage-table-wrap">
                <table className="usage-table">
                  <thead><tr><th>密钥</th><th>请求数</th><th>总 Token</th><th>预估成本</th><th>未定价请求</th></tr></thead>
                  <tbody>{summary.by_key.map((row, index) => <tr key={(row.api_key_id ?? "null") + "-" + index}>
                    <td>{row.api_key_id === null ? <span>平台流量（未绑定托管密钥）</span> :
                      <><code>{row.key_prefix || "—"}</code><small className="usage-id">#{row.api_key_id}</small></>}</td>
                    <td>{formatTokens(row.requests)}</td>
                    <td>{formatTokens(row.total_tokens)}</td>
                    <td><Cost row={row} /></td>
                    <td>{formatTokens(row.unpriced_requests)}</td>
                  </tr>)}</tbody>
                </table>
              </div>}
          </div>

          <div className="usage-section">
            <h3>按组织</h3>
            {!summary.by_org.length ? <RecordsState busy={false} empty="当前窗口没有组织用量" retry={() => void load()} /> :
              <div className="usage-table-wrap">
                <table className="usage-table">
                  <thead><tr><th>组织</th><th>请求数</th><th>总 Token</th><th>预估成本</th><th>未定价请求</th></tr></thead>
                  <tbody>{summary.by_org.map((row, index) => <tr key={(row.org_id ?? "null") + "-" + index}>
                    <td>{row.org_id === null ? "平台流量" : "组织 #" + row.org_id}</td>
                    <td>{formatTokens(row.requests)}</td>
                    <td>{formatTokens(row.total_tokens)}</td>
                    <td><Cost row={row} /></td>
                    <td>{formatTokens(row.unpriced_requests)}</td>
                  </tr>)}</tbody>
                </table>
              </div>}
          </div>
        </>}
      </section>
      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><FileSpreadsheet aria-hidden /></div>
          <div><h2>CSV 导出</h2><p>导出当前时间窗口内的逐条用量记录（最多 50,000 行，超出会截断并在响应头标记）；字段包含请求、组织、密钥前缀、模型、token 与预估成本，未定价成本留空。</p></div>
        </div>
      </section>
    </div>
  );
}
