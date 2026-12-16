"use client";

import { useState } from "react";
import { ChevronRight, FileKey2, LockKeyhole, Plus, RotateCcw, ShieldCheck, Trash2, Wrench } from "lucide-react";
import type { usePolicies } from "../hooks/use-policies";
import { useAdminMutation } from "../hooks/use-admin-mutation";
import { Editor, RecordsState, Refresh, Scope, SearchField } from "../components/admin-controls";
import { Switch } from "../components/page-widgets";
import { buttonClass, inputBase } from "../components/ui-kit";
import type { BackendPolicy, BackendToolPolicy, Toast } from "../types";

type Tab = "policies" | "tool-policies";
type Row = BackendPolicy | BackendToolPolicy;
type Edit = {
  action: "create" | "update" | "delete" | "reset";
  row?: Row;
  name: string;
  description: string;
  pattern: string;
  scope: string;
  severity: string;
  enabled: boolean;
  permission: "deny" | "approve" | "allow";
};

const levels: Record<string, string> = { high: "高风险", medium: "中风险", low: "低风险" };
const permissionLabels = { deny: "禁止调用", approve: "需审批", allow: "允许调用" };
const nameOf = (row: Row) => "tool_name" in row ? row.tool_name : row.name;
const access = (row: BackendToolPolicy) => !row.allowed ? "deny" : row.requires_admin_approval ? "approve" : "allow";

function draft(action: Edit["action"], row?: Row): Edit {
  const policy = row && "name" in row ? row : null;
  return {
    action, row, name: row ? nameOf(row) : "", description: row?.description ?? "",
    pattern: policy?.blacklist_keyword ?? "", scope: policy?.scope ?? "Prompt",
    enabled: policy?.enabled ?? true, severity: policy?.severity ?? "medium",
    permission: row && "tool_name" in row ? access(row) : "deny",
  };
}

export function PoliciesView({ model, addToast }: {
  model: ReturnType<typeof usePolicies>;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const [tab, setTab] = useState<Tab>("policies");
  const [search, setSearch] = useState("");
  const [edit, setEdit] = useState<Edit | null>(null);
  const change = useAdminMutation(model.connection);
  const isTool = tab === "tool-policies";
  const { busy, error, load } = isTool ? model.permissions : model.rules;
  const all: Row[] = isTool ? model.tools : model.policies;
  const needle = search.trim().toLowerCase();
  const rows = all.filter((row) => [nameOf(row), row.description].join(" ").toLowerCase().includes(needle));
  const noun = isTool ? "工具策略" : "审计策略";
  const title = edit && { create: "新增", update: "编辑", delete: "删除", reset: "重置" }[edit.action] + noun;
  const destructive = edit?.action === "delete" || edit?.action === "reset";
  const builtin = edit?.row?.system_managed && edit.action === "update";
  const open = (action: Edit["action"], row?: Row) => {
    change.clearError();
    setEdit(draft(action, row));
  };
  const update = (patch: Partial<Edit>) => setEdit((current) => current && { ...current, ...patch });
  const selectTab = (key: Tab) => { setTab(key); setSearch(""); };
  const submit = async () => {
    if (!edit) return;
    const endpoint = "/api/v1/" + tab;
    const { action, row } = edit;
    const path = action === "reset" ? endpoint + "/reset" : action === "create" ? endpoint : endpoint + "/" + row?.id;
    const body = isTool ? {
      tool_name: edit.name.trim(), description: edit.description.trim(),
      allowed: edit.permission !== "deny", requires_admin_approval: edit.permission === "approve",
    } : {
      name: edit.name.trim(), description: edit.description.trim(), blacklist_keyword: edit.pattern.trim(),
      severity: edit.severity, scope: edit.scope.trim() || "Prompt", enabled: edit.enabled,
    };
    const result = await change.submit<{ item?: Row; items?: Row[]; deleted?: boolean }>(
      action === "delete" ? "DELETE" : action === "update" ? "PUT" : "POST", path,
      destructive ? undefined : body,
      (data) => action === "reset" ? Array.isArray(data.items) :
        action === "delete" ? data.deleted === true : Number.isSafeInteger(data.item?.id),
    );
    if (!result) return;
    setEdit(null);
    addToast(noun + (action === "delete" ? "已删除" : action === "reset" ? "已重置" : "已保存"), "success");
    await load();
  };

  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <div className="segment">
          <button type="button" aria-pressed={!isTool} onClick={() => selectTab("policies")}>审计策略 {model.policies.length}</button>
          <button type="button" aria-pressed={isTool} onClick={() => selectTab("tool-policies")}>工具权限 {model.tools.length}</button>
        </div>
        <button type="button" className={buttonClass("primary")} onClick={() => open("create")}>
          <Plus aria-hidden />新增{noun}
        </button>
      </div>
      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol">{isTool ? <Wrench aria-hidden /> : <ShieldCheck aria-hidden />}</div>
          <div><h2>{isTool ? "工具访问控制" : "指令审计"}</h2>
            <p>{isTool ? "同名工具优先采用本组织的策略。标记为需审批的工具，还需在调用端接入执行前授权。" :
              "检查请求中的文本。仅提交正在编辑的策略，保存后对后续请求生效。"}</p></div>
        </div>
        <div className="manage-filters">
          <SearchField value={search} onChange={setSearch} placeholder="搜索名称或描述" />
          <span className="manage-count">{rows.length} 条记录</span>
          <Refresh busy={busy} onClick={() => void load()} />
        </div>
        {error && !!rows.length && <p className="notice is-error" role="alert">更新失败 · {error}。当前显示上次结果。</p>}
        {!rows.length && <RecordsState busy={busy} error={error} empty={search ? "没有匹配的策略" : "尚未配置策略"} retry={() => void load()} />}
        {rows.map((row) => {
          const tool = "tool_name" in row;
          // Seeded tool definitions are restored by the gateway on read.
          const editable = !!row.can_manage && (!tool || !row.system_managed);
          const override = tool && row.org_id === null && row.can_manage === false &&
            !model.tools.some((other) => other.org_id != null && other.tool_name === row.tool_name);
          const tone = tool ? { deny: "danger", approve: "warning", allow: "success" }[access(row)] : row.enabled ? "success" : "neutral";
          return <div className="manage-row policy-row" key={row.id}>
            <div className="row-identity">
              <span className="row-emblem">{tool ? <Wrench aria-hidden /> : <FileKey2 aria-hidden />}</span>
              <div><h3>{nameOf(row)}{row.system_managed && <small>内置</small>}</h3>
                <p>{row.description || "暂无说明"}</p></div>
            </div>
            <div className="row-meta">
              <Scope org={row.org_id} editable={editable} />
              {!tool && <small>{row.scope} · {levels[row.severity] ?? row.severity}</small>}
            </div>
            <span className={"chip chip-" + tone}>{tool ? permissionLabels[access(row)] : row.enabled ? "已启用" : "已停用"}</span>
            <div className="row-actions">
              {editable && <button type="button" className="text-action" onClick={() => open("update", row)} aria-label={"编辑 " + nameOf(row)}>编辑<ChevronRight aria-hidden /></button>}
              {!editable && !override && <span className="read-only" title="只读策略"><LockKeyhole aria-hidden /></span>}
              {override && <button type="button" className="text-action" onClick={() => open("create", row)}>为组织配置</button>}
              {editable && !row.system_managed && <button type="button" className="icon-control danger-action" aria-label={"删除 " + nameOf(row)}
                onClick={() => open("delete", row)}><Trash2 aria-hidden /></button>}
            </div>
          </div>;
        })}
      </section>
      <div className="manage-foot">
        <span>{isTool ? "删除组织策略后，该工具将重新遵循平台配置。" : "平台共享的策略由平台管理员维护。"}</span>
        <button type="button" className={buttonClass("ghost")} onClick={() => open("reset")}><RotateCcw aria-hidden />重置{noun}</button>
      </div>
      {edit && <Editor title={title ?? noun} save={destructive ? "确认" + title : "保存策略"} destructive={destructive}
        busy={change.busy} error={change.error} onClose={() => setEdit(null)} onSubmit={submit}
        intro={edit.action === "reset" ? "确定删除当前管理范围内所有自定义" + noun + "？此操作无法撤销。内置策略会保留。" :
          edit.action === "delete" ? "确定删除「" + edit.name + "」？删除后立即生效，无法撤销。" :
          edit.action === "create" && edit.row ? "此操作会新建一条本组织的同名工具策略，平台配置保持不变。" : undefined}>
        {!destructive && <>
          <label>{isTool ? "工具名称" : "策略名称"}<input data-initial-focus className={inputBase} required maxLength={128}
            pattern={isTool ? "[A-Za-z0-9_.:\\-]+" : ".*\\S.*"} readOnly={!!builtin}
            value={edit.name} onChange={(e) => update({ name: e.target.value })} /></label>
          {!isTool && <label>匹配表达式<input className={inputBase + " font-mono"} required maxLength={512} readOnly={!!builtin}
            value={edit.pattern} onChange={(e) => update({ pattern: e.target.value })} />
            <small>使用 Python 正则表达式，忽略大小写。保存时由网关校验。</small></label>}
          <label>说明<textarea className={inputBase} rows={2} maxLength={4000} readOnly={!!builtin}
            value={edit.description} onChange={(e) => update({ description: e.target.value })} /></label>
          {isTool ? <label>使用权限<select className={inputBase} value={edit.permission}
            onChange={(e) => update({ permission: e.target.value as Edit["permission"] })}>
            {Object.entries(permissionLabels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select></label> : <>
            <div className="edit-pair">
              <label>风险等级<select className={inputBase} value={edit.severity} disabled={!!builtin}
                onChange={(e) => update({ severity: e.target.value })}>
                {Object.entries(levels).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
              </select></label>
              <label>范围<input className={inputBase} value={edit.scope} maxLength={64} readOnly={!!builtin}
                onChange={(e) => update({ scope: e.target.value })} /></label>
            </div>
            <div className="edit-toggle">启用策略<Switch label="启用策略" checked={edit.enabled} onChange={(enabled) => update({ enabled })} /></div>
          </>}
        </>}
      </Editor>}
    </div>
  );
}
