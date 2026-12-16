"use client";

import { useEffect, useState } from "react";
import { ArrowDown, Check, ChevronRight, ClipboardCheck, RefreshCcw, X } from "lucide-react";
import { Dialog } from "../components/dialog";
import { buttonClass, inputBase, reasonLabel } from "../components/ui-kit";
import { useAdminResource, type AdminConnection } from "../hooks/use-admin-resource";
import type { Operations } from "../hooks/use-operations";
import { approvalState, threatLabel, validApprovals, type ApprovalPage, type ReviewStatus } from "../monitoring";
import { buildTimeTooltip, formatBeijingTime, parseDateValue } from "../time-utils";
import type { ApprovalItem } from "../types";

function useExpiryClock(rows: ApprovalItem[]) {
  const [now, setNow] = useState(Date.now);
  const next = Math.min(...rows.map((row) => parseDateValue(row.expires_at)?.getTime() ?? Infinity)
    .filter((time) => time > now));
  useEffect(() => {
    if (!Number.isFinite(next)) return;
    const delay = Math.max(0, Math.min(next - Date.now() + 10, 2_147_483_647));
    const timer = window.setTimeout(() => setNow(Date.now()), delay);
    return () => window.clearTimeout(timer);
  }, [next, now]);
  return now;
}

export function ApprovalDetail({ row, operations, onClose, openLog }: {
  row: ApprovalItem;
  operations: Operations;
  onClose: () => void;
  openLog: (requestId: string) => void;
}) {
  const now = useExpiryClock([row]);
  const [comment, setComment] = useState("");
  const [decision, setDecision] = useState<ReviewStatus | null>(null);
  const [failed, setFailed] = useState(false);
  const state = approvalState(row, now);
  const execution = row.kind === "tool_execution";
  const busy = operations.reviewing !== null;
  const confirm = async () => {
    if (!decision || busy || !approvalState(row, Date.now()).actionable) return;
    setFailed(false);
    const reviewed = await operations.reviewApproval(row.id, decision, comment);
    if (reviewed) onClose();
    else setFailed(true);
  };
  return (
    <Dialog label="审批详情" className="inspect-dialog" onClose={onClose} locked={busy}>
      <header className="dialog-header">
        <div><h2>审批详情</h2><time>{formatBeijingTime(row.created_at)} · 北京时间</time></div>
        <button type="button" className="icon-control" onClick={onClose} disabled={busy} aria-label="关闭审批详情"><X aria-hidden /></button>
      </header>
      <div className="dialog-body">
        <div className="record-title"><h3>{row.tool_name || threatLabel(row.threat_type)}</h3>
          <span className={"chip chip-" + state.tone}>{state.label}</span>
        </div>
        <p className="notice">{execution
          ? "这是工具执行申请。通过后，原调用方仍需在有效期内用相同参数申请一次性授权。控制台不会执行工具。"
          : "这是已拦截请求的审核记录。审批结果会写入审计记录，原请求不会自动重试。"}</p>
        <dl className="record-fields">
          <div><dt>申请编号</dt><dd><code>{row.request_id}</code></dd></div>
          <div><dt>审批原因</dt><dd>{reasonLabel(row.reason) || "未记录"}</dd></div>
          {row.expires_at && <div><dt>有效期至</dt><dd>{formatBeijingTime(row.expires_at)}（北京）</dd></div>}
          {row.consumed_at && <div><dt>授权使用</dt><dd>{formatBeijingTime(row.consumed_at)}（北京）</dd></div>}
          {row.reviewed_by && <div><dt>审核人</dt><dd>{row.reviewed_by}</dd></div>}
          {row.review_comment && <div><dt>审批意见</dt><dd>{row.review_comment}</dd></div>}
        </dl>
        <h4>{execution ? "申请参数（审计副本）" : "输入记录"}</h4>
        <pre>{row.original_prompt || "未记录"}</pre>
        {state.actionable && <label className="review-comment">审批意见（选填）
          <textarea className={inputBase} maxLength={4000} rows={2} value={comment} disabled={busy}
            onChange={(event) => setComment(event.target.value)} placeholder="记录判断依据，便于后续复查" /></label>}
        {failed && <p className="notice is-error" role="alert">未能确认审批结果。请检查连接，刷新队列后重试。</p>}
      </div>
      <footer className="dialog-actions">
        {!execution && !decision && <button type="button" className={buttonClass("ghost")} onClick={() => openLog(row.request_id)}>关联日志</button>}
        {state.actionable && (decision ? <>
          <button type="button" className={buttonClass()} disabled={busy} onClick={() => setDecision(null)}>返回</button>
          <button type="button" className={buttonClass(decision === "approved" ? "primary" : "danger")}
            disabled={busy} onClick={() => void confirm()}>
            {busy ? "提交中…" : decision === "approved" ? "确认通过" : "确认拒绝"}
          </button>
        </> : <>
          <button type="button" className={buttonClass("danger")} onClick={() => setDecision("rejected")}><X aria-hidden />拒绝</button>
          <button type="button" className={buttonClass("primary")} onClick={() => setDecision("approved")}><Check aria-hidden />审批通过</button>
        </>)}
        {!state.actionable && <button type="button" className={buttonClass()} onClick={onClose}>关闭</button>}
      </footer>
    </Dialog>
  );
}

export function ApprovalRows({ rows, onSelect, compact = false }: {
  rows: ApprovalItem[];
  onSelect: (row: ApprovalItem) => void;
  compact?: boolean;
}) {
  const now = useExpiryClock(rows);
  return <div className={"approval-rows" + (compact ? " compact-approvals" : "")}>
    {rows.map((row) => {
      const state = approvalState(row, now);
      return (
        <button type="button" key={row.id} onClick={() => onSelect(row)}>
          <div><strong>{row.tool_name || threatLabel(row.threat_type)}</strong>
            <span>{row.kind === "tool_execution" ? "工具执行" : "拦截审核"} · {formatBeijingTime(row.created_at).slice(5, 16)}</span></div>
          {!compact && <code>{row.request_id}</code>}
          <span className={"chip chip-" + state.tone} title={row.expires_at ? buildTimeTooltip(row.expires_at) + " 到期" : undefined}>{state.label}</span>
          <ChevronRight aria-hidden />
        </button>
      );
    })}
  </div>;
}

export function ApprovalsView({ connection, operations, onSelect }: {
  connection: AdminConnection;
  operations: Operations;
  onSelect: (row: ApprovalItem) => void;
}) {
  const [history, setHistory] = useState(false);
  const loadPending = operations.queue.load;
  useEffect(() => {
    if (history) return;
    const timer = window.setTimeout(() => void loadPending(), 0);
    return () => window.clearTimeout(timer);
  }, [history, loadPending]);
  const all = useAdminResource<ApprovalPage>(
    connection, "/api/v1/approvals?limit=50", validApprovals, 0, history, operations.revision
  );
  const { data, busy, error, load } = history ? all : operations.queue;
  return (
    <section className="surface-panel queue-panel">
      <div className="panel-heading">
        <div className="segment">
          <button type="button" aria-pressed={!history} onClick={() => setHistory(false)}>待审批</button>
          <button type="button" aria-pressed={history} onClick={() => setHistory(true)}>全部记录</button>
        </div>
        <button type="button" disabled={busy} className={buttonClass()} onClick={() => void load()}>
          <RefreshCcw className={busy ? "animate-spin" : ""} aria-hidden />刷新
        </button>
      </div>
      <p className="queue-hint">{data && "共 " + (data.total ?? data.items.length) + " 条 · "}
        {history ? "包含已处理和已过期的申请，时间按北京时间显示。" : "仅显示仍可处理的申请。请核对申请内容和有效期后再决定。"}</p>
      {error && <p className="notice is-error" role="alert">审批队列加载失败 · {error}</p>}
      {data?.items.length ? <ApprovalRows rows={data.items} onSelect={onSelect} /> : !error && (
        <div className="state-message"><ClipboardCheck aria-hidden />{busy ? "正在加载审批记录…" : history ? "暂无审批记录" : "暂无待审批申请"}</div>
      )}
      {data?.next_cursor && <div className="load-more">
        <button type="button" disabled={busy} className={buttonClass()} onClick={() => void load(
          "&cursor=" + encodeURIComponent(data.next_cursor ?? ""), (prev, page) => ({ ...page, items: [...prev.items, ...page.items] })
        )}><ArrowDown aria-hidden />加载更多申请</button>
      </div>}
    </section>
  );
}
