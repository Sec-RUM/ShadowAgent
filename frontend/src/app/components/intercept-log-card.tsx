"use client";

import { useState } from "react";
import { Check, ChevronRight, Copy, Database, Play, X } from "lucide-react";
import { actionInfo, requestId, threatLabel } from "../monitoring";
import { buildTimeTooltip, formatBeijingTime } from "../time-utils";
import type { ApprovalItem, InterceptLog } from "../types";
import { detailText } from "../api-client";
import { buttonClass, reasonLabel, riskLabel } from "./ui-kit";
import { Dialog } from "./dialog";

export type CopyText = (text: string, message: string) => Promise<boolean>;

function RiskScore({ log }: { log: InterceptLog }) {
  const raw = log.details.risk_score;
  const score = Number(raw);
  if (raw == null || raw === "" || !Number.isFinite(score)) return <span className="log-risk">—</span>;
  const tone = score >= 0.9 ? "danger" : score >= 0.75 ? "warning" : "success";
  return <span className={"log-risk tnum risk-" + tone}><b>{score.toFixed(2)}</b>{riskLabel(score)}</span>;
}

function Action({ value }: { value: string }) {
  const { label, tone } = actionInfo(value);
  return <span className={"chip chip-" + tone}>{label}</span>;
}

export function LogList({
  logs, busy, onSelect, copyText, compact = false, empty,
}: {
  logs: InterceptLog[];
  busy: boolean;
  onSelect: (log: InterceptLog) => void;
  copyText: CopyText;
  compact?: boolean;
  empty?: React.ReactNode;
}) {
  return (
    <div className={"event-list" + (compact ? " compact-events" : "")} aria-busy={busy}>
      <div className="event-grid event-labels" aria-hidden>
        <span>事件 / 输入摘要</span><span>风险评分</span><span>处置</span><span>时间 · 北京</span><span />
      </div>
      {busy && !logs.length ? Array.from({ length: compact ? 4 : 6 }, (_, i) => (
        <div className="event-grid event-placeholder" key={i} aria-hidden>
          <span className="skeleton" /><span className="skeleton" /><span className="skeleton" /><span className="skeleton" /><span />
        </div>
      )) : logs.length === 0 ? (
        <div className="state-message"><Database aria-hidden />{empty ?? "暂无安全事件"}</div>
      ) : logs.map((log) => {
        const id = requestId(log);
        const time = formatBeijingTime(log.timestamp);
        return (
          <div className="event-row" key={log.id}>
            <button type="button" className="event-grid" onClick={() => onSelect(log)}>
              <span className="event-summary">
                <span className="event-name"><strong title={log.threat_type}>{threatLabel(log.threat_type)}</strong>
                  {log.id < 0 && <small>本地</small>}
                  {!compact && id && <code>{id}</code>}
                </span>
                <span className="event-excerpt">{log.original_prompt || "未记录输入"}</span>
              </span>
              <RiskScore log={log} />
              <span className="event-action"><Action value={log.action_taken} /></span>
              <time dateTime={log.timestamp} title={buildTimeTooltip(log.timestamp)}>
                {time.length >= 19 ? <>{time.slice(5, 10)} <span>{time.slice(11)}</span></> : time}
              </time>
              <span className="event-chevron"><ChevronRight aria-hidden /></span>
            </button>
            {!compact && id && <button type="button" className="icon-control event-copy" title="复制请求 ID"
              aria-label={"复制请求 ID " + id} onClick={() => void copyText(id, "请求 ID 已复制")}><Copy aria-hidden /></button>}
          </div>
        );
      })}
    </div>
  );
}

export function LogDetail({ log, copyText, onClose, onReplay, onReview, approval }: {
  log: InterceptLog;
  copyText: CopyText;
  onClose: () => void;
  onReplay: (id: string) => Promise<string | undefined>;
  onReview: (item: ApprovalItem) => void;
  approval?: ApprovalItem;
}) {
  const id = requestId(log);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [copied, setCopied] = useState<boolean | null>(null);
  const reason = reasonLabel(detailText(log.details.reason ?? log.details.block_reason ?? ""), detailText(log.details.category));
  return (
    <Dialog label="日志详情" className="inspect-dialog" onClose={onClose}>
      <header className="dialog-header">
        <div><h2>日志详情</h2><time title={buildTimeTooltip(log.timestamp)}>{formatBeijingTime(log.timestamp)} · 北京时间</time></div>
        <button type="button" className="icon-control" onClick={onClose} aria-label="关闭日志详情"><X aria-hidden /></button>
      </header>
      <div className="dialog-body">
        <div className="record-title"><h3>{threatLabel(log.threat_type)}</h3><Action value={log.action_taken} /></div>
        <dl className="record-fields">
          <div><dt>请求 ID</dt><dd><code>{id || "—"}</code>
            {id && <button type="button" aria-label="复制请求 ID" className="icon-control" onClick={async () => {
              setCopied(await copyText(id, "请求 ID 已复制"));
            }}>{copied ? <Check aria-hidden /> : <Copy aria-hidden />}</button>}
            {copied === false && <span role="alert">复制失败，请手动复制</span>}
          </dd></div>
          <div><dt>事件来源</dt><dd>{log.id < 0 ? "浏览器本地验证" : "网关审计"}</dd></div>
          <div><dt>风险评分</dt><dd><RiskScore log={log} /></dd></div>
          <div><dt>命中层</dt><dd>{detailText(log.details.layer)}</dd></div>
          <div><dt>原因</dt><dd>{reason || "未记录"}</dd></div>
        </dl>
        <h4>输入记录</h4>
        <pre>{log.original_prompt || "未记录"}</pre>
        <details><summary>事件详情 JSON</summary><pre>{JSON.stringify(log.details, null, 2)}</pre></details>
        {result && <p className="notice" role="status">{result}</p>}
      </div>
      <footer className="dialog-actions">
        {id && log.id > 0 && <button type="button" className={buttonClass()} disabled={busy} onClick={async () => {
          setBusy(true);
          try { setResult((await onReplay(id)) ?? "未获取回放结果"); } finally { setBusy(false); }
        }}><Play aria-hidden />{busy ? "回放中…" : "回放检测"}</button>}
        {approval && log.id > 0 && <button type="button" className={buttonClass("primary")} onClick={() => onReview(approval)}>查看审批</button>}
        <button type="button" onClick={onClose} className={buttonClass("secondary")}>关闭</button>
      </footer>
    </Dialog>
  );
}
