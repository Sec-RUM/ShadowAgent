"use client";

import { useState } from "react";
import { ChevronRight, Plus, Trash2, Wallet } from "lucide-react";
import { Editor, RecordsState, Refresh, Scope, SearchField } from "../components/admin-controls";
import { Switch } from "../components/page-widgets";
import { buttonClass, inputBase } from "../components/ui-kit";
import { useAdminResource, type AdminConnection } from "../hooks/use-admin-resource";
import { useBudgets } from "../hooks/use-budgets";
import { useKeys } from "../hooks/use-keys";
import {
  budgetDraftDefaults,
  budgetDraftFrom,
  budgetPayload,
  budgetPeriods,
  budgetScopeLabel,
  budgetState,
  budgetUsagePercent,
  validBudgetRow,
} from "../budgets";
import { formatTokens, formatUsd } from "../usage";
import type { BudgetDraft, BudgetPolicyItem, Toast } from "../types";

type Operation = { kind: "edit"; row?: BudgetPolicyItem } | { kind: "delete"; row: BudgetPolicyItem };
type OrgOption = { id: number; name: string; slug?: string };

function validOrgs(value: unknown) {
  const page = value as { items?: unknown } | null;
  return Array.isArray(page?.items) && (page.items as Array<Record<string, unknown>>).every((row) =>
    Number.isSafeInteger(row?.id) && typeof row?.name === "string");
}

function meterTone(percent: number | null, soft: number, exceeded: boolean) {
  if (exceeded || (percent !== null && percent >= 100)) return "danger";
  if (percent !== null && percent >= soft) return "warning";
  return "accent";
}

function UsageMeter({ label, text, percent, tone }: {
  label: string;
  text: string;
  percent: number | null;
  tone: "accent" | "warning" | "danger";
}) {
  const width = percent === null ? 0 : Math.min(100, Math.max(0, percent));
  return <div className="budget-meter">
    <div className="budget-meter-head"><span>{label}</span><strong>{text}</strong></div>
    <div className="budget-meter-track" role="progressbar" aria-label={label} aria-valuemin={0} aria-valuemax={100}
      aria-valuenow={Math.round(width)}>
      <span className={"budget-meter-fill is-" + tone} style={{ width: width + "%" }} />
    </div>
  </div>;
}

export function BudgetsView({ connection, refreshSeconds, addToast }: {
  connection: AdminConnection;
  refreshSeconds: number;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const model = useBudgets(connection, refreshSeconds);
  const { list, rows, change, canManagePlatform } = model;
  const keys = useKeys(connection, 0);
  const orgs = useAdminResource<{ items: OrgOption[] }>(connection, "/api/v1/orgs", validOrgs, 0);
  const [operation, setOperation] = useState<Operation | null>(null);
  const [draft, setDraft] = useState<BudgetDraft>(budgetDraftDefaults);
  const [search, setSearch] = useState("");

  const term = search.trim().toLowerCase();
  const visible = rows.filter((row) =>
    [row.name, row.model ?? "", budgetScopeLabel(row), budgetPeriods[row.period] ?? row.period].join(" ").toLowerCase().includes(term));
  const editing = operation?.kind === "edit" ? operation.row : undefined;
  const orgOptions = orgs.data?.items ?? [];

  const open = (next: Operation) => {
    change.clearError();
    setDraft(next.kind === "edit" && next.row ? budgetDraftFrom(next.row) : budgetDraftDefaults);
    setOperation(next);
  };
  const update = (partial: Partial<BudgetDraft>) => {
    change.clearError();
    setDraft((previous) => ({ ...previous, ...partial }));
  };
  const submit = async () => {
    if (!operation) return;
    if (operation.kind === "delete") {
      const removed = await change.submit<{ deleted: boolean; id: number }>(
        "DELETE", "/api/v1/budgets/" + operation.row.id, undefined,
        (reply) => reply.deleted === true && reply.id === operation.row.id,
      );
      if (!removed) return;
      addToast("预算已删除", "success");
    } else {
      const result = budgetPayload(draft, editing ? "update" : "create");
      if (!result.payload) {
        addToast(result.error ?? "请检查预算表单", "error");
        return;
      }
      const id = editing?.id;
      const saved = await change.submit<{ item: BudgetPolicyItem }>(
        editing ? "PATCH" : "POST",
        editing ? "/api/v1/budgets/" + editing.id : "/api/v1/budgets",
        result.payload,
        (reply) => validBudgetRow(reply.item) && (!id || reply.item.id === id),
      );
      if (!saved) return;
      addToast(editing ? "预算已更新" : "预算已创建", "success");
    }
    setOperation(null);
    await list.load();
  };

  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <span className="manage-count">达到硬阈值时模型请求返回 402（dimension=budget），不消耗上游。</span>
        <button type="button" className={buttonClass("primary")} disabled={!connection} onClick={() => open({ kind: "edit" })}>
          <Plus aria-hidden />新建预算
        </button>
      </div>
      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><Wallet aria-hidden /></div>
          <div>
            <h2>预算与配额</h2>
            <p>按组织、API Key 或模型限制每日 / 每月 token 与预估金额；软阈值告警每个周期仅触发一次，硬阈值拒绝请求并写入审计与指标。组织管理员可管理本组织预算，平台共享预算只读。</p>
          </div>
        </div>
        <div className="manage-filters">
          <SearchField value={search} onChange={setSearch} placeholder="搜索名称、作用域或模型" />
          <span className="manage-count">已加载 {rows.length} 条</span>
          <Refresh busy={list.busy} onClick={() => void list.load()} />
        </div>
        {list.error && !!rows.length && <p role="alert" className="notice is-error">刷新失败 · {list.error}。正在显示上次结果。</p>}
        {!visible.length && <RecordsState error={list.error} busy={list.busy}
          empty={search ? "没有匹配的预算" : "还没有预算，点击新建预算为租户或模型设置成本上限。"} retry={() => void list.load()} />}
        {visible.map((row) => {
          const state = budgetState(row);
          const tokenPercent = budgetUsagePercent(row.status, "tokens");
          const costPercent = budgetUsagePercent(row.status, "cost_usd");
          return <div className="budget-row" key={row.id}>
            <div className="budget-identity">
              <div className="row-identity">
                <span className="row-emblem"><Wallet aria-hidden /></span>
                <div>
                  <h3>{row.name}<small>{budgetPeriods[row.period] ?? row.period}</small></h3>
                  <p>{budgetScopeLabel(row)} · 软阈值 {row.soft_threshold_percent}%</p>
                  <Scope org={row.org_id} editable={row.can_manage} />
                </div>
              </div>
              <span className={"chip chip-" + (state.tone === "neutral" ? "neutral" : state.tone)}>{state.label}</span>
            </div>
            <div className="budget-meters">
              {row.token_limit !== null && <UsageMeter
                label="Token 用量"
                text={`${formatTokens(row.status.tokens_used)} / ${formatTokens(row.token_limit)} · ${tokenPercent === null ? "—" : tokenPercent.toFixed(1) + "%"}`}
                percent={tokenPercent}
                tone={meterTone(tokenPercent, row.soft_threshold_percent, row.status.hard_limit_exceeded)}
              />}
              {row.cost_limit_usd !== null && <UsageMeter
                label="金额用量"
                text={`${row.status.cost_usd_used === null ? "未定价" : formatUsd(row.status.cost_usd_used)} / ${formatUsd(row.cost_limit_usd)} · ${costPercent === null ? "金额未知" : costPercent.toFixed(1) + "%"}`}
                percent={costPercent}
                tone={meterTone(costPercent, row.soft_threshold_percent, row.status.hard_limit_exceeded)}
              />}
              {row.status.unpriced_requests > 0 && <small className="usage-unpriced">含 {row.status.unpriced_requests} 次未定价请求（金额未知，仅按 Token 计量）</small>}
            </div>
            <div className="row-actions">
              {row.can_manage ? <>
                <button type="button" className="text-action" aria-label={"编辑 " + row.name}
                  onClick={() => open({ kind: "edit", row })}>编辑<ChevronRight aria-hidden /></button>
                <button type="button" className="icon-control danger-action" aria-label={"删除 " + row.name}
                  onClick={() => open({ kind: "delete", row })}><Trash2 aria-hidden /></button>
              </> : <span className="read-only">只读</span>}
            </div>
          </div>;
        })}
      </section>

      {operation?.kind === "edit" && <Editor
        title={editing ? "编辑预算" : "新建预算"}
        save={editing ? "保存预算" : "创建预算"}
        busy={change.busy} error={change.error} onClose={() => setOperation(null)} onSubmit={submit}>
        <label>预算名称<input data-initial-focus className={inputBase} required maxLength={128}
          placeholder="例如 生产环境每日上限" value={draft.name}
          onChange={(event) => update({ name: event.target.value })} /></label>
        {editing ? (
          <div className="key-identity">
            <Wallet aria-hidden />
            <strong>{editing.name}</strong>
            <small>{budgetScopeLabel(editing)} · 作用域创建后不可修改，如需调整请新建预算。</small>
          </div>
        ) : <>
          {canManagePlatform && <label>所属组织
            <select className={inputBase} value={draft.org_id} onChange={(event) => update({ org_id: event.target.value })}>
              <option value="">平台全局（所有组织）</option>
              {orgOptions.map((org) => <option key={org.id} value={String(org.id)}>{org.name} · #{org.id}</option>)}
            </select>
            {orgs.error && <small>组织列表加载失败，将按平台全局创建：{orgs.error}</small>}
          </label>}
          {!canManagePlatform && <p className="notice">作用域固定为本组织；平台共享预算在该页面只读。</p>}
          <div className="edit-pair">
            <label>API Key
              <select className={inputBase} value={draft.api_key_id} onChange={(event) => update({ api_key_id: event.target.value })}>
                <option value="">不限密钥</option>
                {keys.items.map((key) => <option key={key.id} value={String(key.id)}>{key.name} · {key.key_prefix}</option>)}
              </select>
            </label>
            <label>模型
              <input className={inputBase} maxLength={120} placeholder="留空 = 所有模型"
                value={draft.model} onChange={(event) => update({ model: event.target.value })} />
            </label>
          </div>
        </>}
        <div className="edit-pair">
          <label>统计周期
            <select className={inputBase} value={draft.period}
              onChange={(event) => update({ period: event.target.value as BudgetDraft["period"] })}>
              {Object.entries(budgetPeriods).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <label>软阈值（%）
            <input className={inputBase} type="number" min={1} max={100} step={1} required
              value={draft.soft_threshold_percent} onChange={(event) => update({ soft_threshold_percent: event.target.value })} />
          </label>
        </div>
        <div className="edit-pair">
          <label>Token 上限（留空不限制）
            <input className={inputBase} type="number" min={1} step={1} placeholder="例如 500000"
              value={draft.token_limit} onChange={(event) => update({ token_limit: event.target.value })} />
          </label>
          <label>金额上限 USD（留空不限制）
            <input className={inputBase} type="number" min={0.000001} step="any" placeholder="例如 25"
              value={draft.cost_limit_usd} onChange={(event) => update({ cost_limit_usd: event.target.value })} />
          </label>
        </div>
        <p className="notice">至少设置一项上限。未配置单价的模型只记 NULL 金额，不会触发金额阈值，仍受 Token 上限约束。</p>
        <div className="edit-toggle">启用预算<Switch label="启用预算" checked={draft.enabled} onChange={(enabled) => update({ enabled })} /></div>
      </Editor>}

      {operation?.kind === "delete" && <Editor title="删除预算" destructive save="确认删除预算"
        intro={"确定删除「" + operation.row.name + "」？删除后该预算立即停止生效。"}
        busy={change.busy} error={change.error} onClose={() => setOperation(null)} onSubmit={submit} />}
    </div>
  );
}
