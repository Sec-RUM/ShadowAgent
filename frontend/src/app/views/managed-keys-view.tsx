"use client";

import { useState, type Dispatch, type SetStateAction } from "react";
import { ArrowDown, Check, ChevronRight, Copy, KeyRound, Plus, RefreshCcw, ShieldCheck, X } from "lucide-react";
import { Editor, RecordsState, Refresh, SearchField } from "../components/admin-controls";
import { Dialog } from "../components/dialog";
import type { CopyText } from "../components/intercept-log-card";
import { buttonClass, inputBase } from "../components/ui-kit";
import { useAdminMutation } from "../hooks/use-admin-mutation";
import type { useKeys } from "../hooks/use-keys";
import { MANAGED_KEY_ROLE_OPTIONS, describeSource, isAdminRole, managedKeyRoleLabel, managedKeyStatus } from "../app-meta";
import { Switch } from "../components/page-widgets";
import { buildTimeTooltip, formatBeijingTime, formatRelativeTime } from "../time-utils";
import type { AppSettings, ManagedApiKeyItem, Toast } from "../types";

const titles = {
  create: "签发新密钥", rotate: "轮换密钥", revoke: "停用密钥", activate: "恢复密钥", delete: "删除密钥",
};
type Action = keyof typeof titles;
type Operation = { action: "create" } | { action: Exclude<Action, "create">; item: ManagedApiKeyItem };
type Issue = { api_key: string; item: ManagedApiKeyItem };

export function ManagedKeysView({ model, settings, setSettings, copyText, hasConsoleToken, addToast }: {
  model: ReturnType<typeof useKeys>;
  settings: AppSettings;
  setSettings: Dispatch<SetStateAction<AppSettings>>;
  copyText: CopyText;
  hasConsoleToken: boolean;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const { items, busy, error, load, canManage } = model;
  const change = useAdminMutation(model.connection);
  const [operation, setOperation] = useState<Operation | null>(null);
  const [issued, setIssued] = useState<Issue | null>(null);
  const [copied, setCopied] = useState<boolean | null>(null);
  const [name, setName] = useState("");
  const [role, setRole] = useState("client");
  const [description, setDescription] = useState("");
  const [days, setDays] = useState("30");
  const [keepExpiry, setKeepExpiry] = useState(false);
  const [status, setStatus] = useState("");
  const [search, setSearch] = useState("");
  const selected = operation && "item" in operation ? operation.item : null;
  const term = search.trim().toLowerCase();
  const rows = items.filter((row) => (!status || managedKeyStatus(row).label === status)
    && [row.name, row.description, row.key_prefix, row.role, managedKeyRoleLabel(row.role)].join(" ").toLowerCase().includes(term));
  const used = (row: ManagedApiKeyItem) => (isAdminRole(row.role) ? settings.adminApiKey : settings.clientApiKey)
    .startsWith(row.key_prefix + ".");
  const open = (next: Operation) => {
    change.clearError(); setName(""); setDescription(""); setDays("30"); setRole("client");
    setKeepExpiry(next.action === "rotate" && managedKeyStatus({ ...next.item, is_active: true }).label !== "已过期");
    setOperation(next);
  };
  const submit = async () => {
    if (!operation || !canManage) return;
    const { action } = operation;
    const issuing = action === "create" || action === "rotate";
    const base = "/api/v1/api-keys";
    const path = action === "create" ? base : base + "/" + selected?.id + (action === "delete" ? "" : "/" + action);
    const expires_in_days = days ? Number(days) : undefined;
    const body = action === "create" ? { name: name.trim(), description: description.trim(), role, expires_in_days }
      : action === "rotate" ? (keepExpiry ? {} : { expires_in_days, clear_expiration: !days }) : undefined;
    const reply = await change.submit<Partial<Issue> & { deleted?: { id: number } }>(
      action === "delete" ? "DELETE" : "POST", path, body,
      (data) => {
        if (action === "delete") return data.deleted?.id === selected?.id;
        if (!data.item || (selected && data.item.id !== selected.id)) return false;
        if (issuing) return !!data.api_key && data.api_key.startsWith(data.item.key_prefix + ".");
        return data.item.is_active === (action === "activate");
      }
    );
    if (!reply) return;
    if (selected && used(selected) && action !== "activate") {
      const field = isAdminRole(selected.role) ? "adminApiKey" : "clientApiKey";
      setSettings((previous) => ({ ...previous, [field]: "" }));
    }
    setOperation(null);
    if (issuing && reply.item && reply.api_key) {
      setCopied(null);
      setIssued({ item: reply.item, api_key: reply.api_key });
    } else {
      addToast(titles[action] + "成功", "success");
    }
    await load();
  };

  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <div className="segment">
          {["", "生效中", "已停用", "已过期"].map((key) => (
            <button type="button" key={key} aria-pressed={key === status} onClick={() => setStatus(key)}>
              {key || "全部"} {key ? items.filter((row) => managedKeyStatus(row).label === key).length : items.length}
            </button>
          ))}
        </div>
        <button type="button" className={buttonClass("primary")} disabled={!canManage} onClick={() => open({ action: "create" })}>
          <Plus aria-hidden />签发新密钥
        </button>
      </div>
      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><KeyRound aria-hidden /></div>
          <div><h2>托管密钥</h2>
            <p>{!busy && !canManage && !error ? "当前组织角色仅有查看权限。请联系组织管理员签发密钥。" :
              "为每个应用签发独立密钥，按用途分配角色和有效期。明文仅在签发或轮换后显示一次。"}</p>
          </div>
        </div>
        <div className="manage-filters">
          <SearchField value={search} onChange={setSearch} placeholder="搜索名称、前缀或角色" />
          <span className="manage-count">已加载 {items.length} 条</span>
          <Refresh busy={busy} onClick={() => void load()} />
        </div>
        {error && !!rows.length && <p role="alert" className="notice is-error">刷新失败 · {error}。正在显示上次结果。</p>}
        {!rows.length && <RecordsState error={error} busy={busy} empty={items.length ? "没有匹配的密钥" : "还没有密钥，点击签发新密钥开始接入。"} retry={() => void load()} />}
        {!!rows.length && <div className="manage-row key-row column-labels" aria-hidden>
          <span>名称与角色</span><span>密钥前缀</span><span>有效期至 · 北京</span><span>最后使用</span><span>状态</span><span>操作</span>
        </div>}
        {rows.map((row) => {
          const state = managedKeyStatus(row);
          return <div className="manage-row key-row" key={row.id}>
            <div className="row-identity">
              <span className="row-emblem">{isAdminRole(row.role) ? <ShieldCheck aria-hidden /> : <KeyRound aria-hidden />}</span>
              <div><h3 title={row.description || row.name}>{row.name}</h3>
                <p>{managedKeyRoleLabel(row.role)}{used(row) && " · 已填入设置"}</p></div>
            </div>
            <button type="button" className="key-prefix" title={"复制前缀 " + row.key_prefix}
              aria-label={"复制密钥前缀 " + row.name} onClick={() => void copyText(row.key_prefix, "已复制密钥前缀")}>
              <code>{row.key_prefix}</code><Copy aria-hidden />
            </button>
            <div className="row-meta" title={row.expires_at ? buildTimeTooltip(row.expires_at) : undefined}>
              <span>{row.expires_at ? formatBeijingTime(row.expires_at).slice(0, 10) : "长期有效"}</span>
              <small>{row.expires_at ? formatBeijingTime(row.expires_at).slice(-8) : "未设到期日"}</small>
            </div>
            <div className="row-meta" title={row.last_used_at ? buildTimeTooltip(row.last_used_at) : undefined}>
              <span>{row.last_used_at ? formatRelativeTime(row.last_used_at) : "尚未使用"}</span>
              {row.last_used_at && <small>{describeSource(row.last_used_by).label}</small>}
            </div>
            <span title={state.hint} className={"chip " + state.chip}>{state.label}</span>
            <div className="row-actions">
              <button className="text-action" type="button" aria-label={"管理 " + row.name} onClick={() => open({ action: "rotate", item: row })} disabled={!canManage}>
                管理<ChevronRight aria-hidden />
              </button>
            </div>
          </div>;
        })}
        {model.hasMore && <div className="load-more">
          <button type="button" className={buttonClass()} onClick={() => void model.more()} disabled={busy}><ArrowDown aria-hidden />加载更多密钥</button>
        </div>}
      </section>
      {operation && <Editor title={operation.action === "rotate" ? "管理密钥" : titles[operation.action]}
        save={operation.action === "create" ? "签发并显示明文" : "确认" + titles[operation.action]}
        destructive={operation.action === "delete" || operation.action === "revoke"}
        busy={change.busy} error={change.error} onClose={() => setOperation(null)} onSubmit={submit}>
        {operation.action === "create" && <>
          <label>密钥名称<input data-initial-focus className={inputBase} placeholder="例如 订单服务 · 测试环境" required maxLength={128}
            value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label>角色<select className={inputBase} value={role} onChange={(e) => setRole(e.target.value)}>
            {MANAGED_KEY_ROLE_OPTIONS.map((option) => <option key={option.value} value={option.value}>
              {managedKeyRoleLabel(option.value)} · {option.label}
            </option>)}
          </select><small>{MANAGED_KEY_ROLE_OPTIONS.find((option) => option.value === role)?.description}</small></label>
          <label>用途说明（选填）<textarea className={inputBase} rows={2} maxLength={4000} value={description} onChange={(e) => setDescription(e.target.value)} /></label>
        </>}
        {selected && <>
          <div className="key-identity">
            <KeyRound aria-hidden /><strong>{selected.name}</strong><code>{selected.key_prefix}</code>
            <small>{selected.description || "无用途说明"} · 创建于 {formatBeijingTime(selected.created_at)}</small>
          </div>
          <div className="segment">
            {(["rotate", selected.is_active ? "revoke" : "activate", "delete"] as const).map((action) => (
              <button type="button" key={action} aria-pressed={operation.action === action}
                onClick={() => open({ action, item: selected })}>{titles[action]}</button>
            ))}
          </div>
          <p className="notice">{operation.action === "rotate" ? "确认后旧密钥立即失效，新密钥会立即启用。请及时更新调用方。"
            : operation.action === "revoke" ? "停用后所有使用此密钥的请求将被拒绝。有效期内可以恢复。"
              : operation.action === "delete" ? "此操作无法撤销。密钥将立即失效并从列表中删除。" : "恢复后，持有原密钥的调用方即可重新访问网关。"}</p>
        </>}
        {operation.action === "rotate" && selected && managedKeyStatus({ ...selected, is_active: true }).label !== "已过期" &&
          <div className="edit-toggle">
            {selected.expires_at ? "沿用当前到期日 · " + formatBeijingTime(selected.expires_at) : "保持长期有效"}
            <Switch checked={keepExpiry} onChange={setKeepExpiry} label="沿用当前有效期" />
          </div>}
        {(operation.action === "create" || (operation.action === "rotate" && !keepExpiry)) &&
          <label>有效天数<input type="number" className={inputBase} placeholder="留空表示长期有效" min={1} max={3650} step={1} value={days}
            onChange={(e) => setDays(e.target.value)} /><small>可选 1 至 3650 天，留空表示长期有效。</small></label>}
      </Editor>}
      {issued && <Dialog label="密钥已签发" className="edit-dialog" onClose={() => setIssued(null)}>
        <header className="dialog-header">
          <h2>密钥已签发</h2>
          <button type="button" aria-label="清除最新明文密钥展示" className="icon-control" onClick={() => setIssued(null)}><X aria-hidden /></button>
        </header>
        <div className="edit-fields">
          <p className="edit-intro">请立即保存「{issued.item.name}」的密钥。关闭窗口后无法再次查看明文。</p>
          <code className="issued-value">{issued.api_key}</code>
          <button type="button" className={buttonClass("primary")} onClick={async () => setCopied(await copyText(issued.api_key, "已复制密钥"))}>
            {copied ? <Check aria-hidden /> : <Copy aria-hidden />}{copied ? "已复制" : "复制明文密钥"}
          </button>
          {copied === false && <p className="notice is-error" role="alert">复制失败，请选中上方明文手动复制。</p>}
          {hasConsoleToken && <small>控制台当前使用登录会话。调用方应在自己的服务端妥善保存此密钥。</small>}
        </div>
        <footer className="dialog-actions">
          {!hasConsoleToken && <button type="button" className={buttonClass()} onClick={() => {
            const field = isAdminRole(issued.item.role) ? "adminApiKey" : "clientApiKey";
            setSettings((previous) => ({ ...previous, [field]: issued.api_key }));
            setIssued(null);
            addToast("已填入当前会话设置，退出登录时清除", "success");
          }}><RefreshCcw aria-hidden />填入会话设置</button>}
          <button type="button" className={buttonClass("primary")} onClick={() => setIssued(null)}>完成</button>
        </footer>
      </Dialog>}
    </div>
  );
}
