"use client";

import { useState } from "react";
import { ArrowRightLeft, Building2, ChevronRight, Fingerprint, Plus, RefreshCcw, UserPlus, UsersRound } from "lucide-react";
import { Editor, RecordsState, Refresh, SearchField } from "../components/admin-controls";
import { Switch } from "../components/page-widgets";
import { buttonClass, inputBase } from "../components/ui-kit";
import { MANAGED_KEY_ROLE_OPTIONS, managedKeyRoleLabel } from "../app-meta";
import type { AdminConnection } from "../hooks/use-admin-resource";
import { useOrgs, type OrgContext } from "../hooks/use-orgs";
import { formatBeijingTime } from "../time-utils";
import type { OrgListItem, OrgMemberItem, SsoConfigItem, Toast } from "../types";

const roles: Record<string, string> = { member: "成员", admin: "管理员", owner: "所有者" };
const labels = {
  create: "创建组织", add: "添加成员", update: "修改角色", remove: "移除成员",
  sso: "配置单点登录", disconnect: "移除单点登录配置",
};
type Operation = { kind: "create" | "add" | "sso" | "disconnect" } | { kind: "update" | "remove"; member: OrgMemberItem };

function providerForm(row?: SsoConfigItem | null) {
  return {
    provider_name: row?.provider_name ?? "", client_id: row?.client_id ?? "", client_secret: "",
    issuer_url: row?.issuer_url ?? "", scopes: row?.scopes ?? "openid email profile",
    default_role: row?.default_role ?? "client", jit_enabled: row?.jit_enabled ?? true, enabled: row?.enabled ?? true,
  };
}

export function OrgsView({ connection, context, consoleUserId, switching, switchOrg, addToast }: {
  connection: AdminConnection;
  context: OrgContext;
  consoleUserId?: string;
  switching: boolean;
  switchOrg: (id: number) => void;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const { list, orgs, current, setSelection, owner, editable, members, provider, change, path } =
    useOrgs(connection, context, !!consoleUserId);
  const [operation, setOperation] = useState<Operation | null>(null);
  const [search, setSearch] = useState("");
  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("member");
  const [sso, setSso] = useState(providerForm());
  const [tab, setTab] = useState<"members" | "sso">("members");
  const configured = provider.data?.item;
  const all = members.data?.items ?? [];
  const visible = all.filter((row) => (row.name + " " + row.email).toLowerCase().includes(search.trim().toLowerCase()));
  const close = () => { setOperation(null); setSso(providerForm()); };
  const open = (next: Operation) => {
    change.clearError();
    setName(""); setSlug(""); setEmail("");
    setRole("member" in next ? next.member.org_role : "member");
    setSso(providerForm(configured));
    setOperation(next);
  };
  const submit = async () => {
    if (!operation) return;
    const { kind } = operation;
    if (kind === "create") {
      const reply = await change.submit<{ item: OrgListItem }>("POST", "/api/v1/orgs",
        { name: name.trim(), slug: slug.trim() }, (res) => Number.isSafeInteger(res.item?.id) && !!res.item?.slug);
      if (!reply) return;
      close();
      addToast("已创建「" + reply.item.name + "」", "success");
      if (consoleUserId) switchOrg(reply.item.id);
      else { await list.load(); setSelection(reply.item.id); }
      return;
    }
    if (!current) return;
    if (kind === "sso" || kind === "disconnect") {
      const reply = await change.submit<{ item?: SsoConfigItem; deleted?: boolean; org_id?: number }>(
        kind === "sso" ? "PUT" : "DELETE", path + "/sso", kind === "sso" ? sso : undefined,
        (res) => kind === "sso" ? res.item?.org_id === current.id : !!res.deleted && res.org_id === current.id);
      if (!reply) return;
      close();
      addToast(kind === "sso" ? "单点登录配置已保存" : "已移除单点登录配置", "success");
      await provider.load();
      return;
    }
    const id = "member" in operation ? operation.member.user_id : undefined;
    const reply = await change.submit<{ item?: OrgMemberItem; deleted?: boolean; user_id?: number }>(
      kind === "remove" ? "DELETE" : kind === "update" ? "PATCH" : "POST", path + "/members" + (id ? "/" + id : ""),
      kind === "remove" ? undefined : kind === "update" ? { role } : { role, email: email.trim() },
      (res) => kind === "remove" ? !!res.deleted && res.user_id === id
        : res.item?.org_role === role && (!id || res.item.user_id === id));
    if (!reply) return;
    close();
    addToast("组织成员已更新", "success");
    await members.load();
  };
  const remove = operation?.kind === "remove" || operation?.kind === "disconnect";
  const busy = switching || change.busy;
  return (
    <div className="manage-screen">
      <section className="surface-panel">
        <div className="org-heading">
          <div className="manage-intro">
            <div className="admin-symbol"><Building2 aria-hidden /></div>
            <div><h2>{current?.name || "组织空间"}</h2>
              <p>{current ? current.slug + " · " + (roles[current.role] || "平台管理") + (current.is_default ? " · 默认组织" : "") : "选择组织，管理成员与单点登录。"}</p>
            </div>
          </div>
          <div className="tools-cluster">
            {orgs.length > 1 && <label className="org-switch">
              <ArrowRightLeft aria-hidden />
              <select className={inputBase} aria-label="管理组织" value={current?.id ?? ""} disabled={busy}
                onChange={(e) => {
                  const id = Number(e.target.value);
                  setSearch("");
                  if (consoleUserId) switchOrg(id);
                  else setSelection(id);
                }}>
                {!current && <option value="" disabled>切换组织</option>}
                {orgs.map((org) => <option key={org.id} value={org.id}>{org.name}</option>)}
              </select>
            </label>}
            {owner && <button type="button" className={buttonClass()} disabled={busy} onClick={() => open({ kind: "create" })}>
              <Plus aria-hidden />创建组织
            </button>}
            <Refresh busy={list.busy} onClick={() => void list.load()} />
          </div>
        </div>
        {list.error && <p className="notice is-error" role="alert">{list.error}</p>}
        {!current && !list.error && <RecordsState busy={list.busy} empty="当前身份没有可管理的组织" retry={() => void list.load()} />}
      </section>
      {current && <>
        <div className="manage-toolbar">
          <div className="segment">
            <button type="button" aria-pressed={tab === "members"} onClick={() => setTab("members")}>组织成员 {all.length}</button>
            <button type="button" aria-pressed={tab === "sso"} onClick={() => setTab("sso")}>单点登录</button>
          </div>
          {tab === "members" && editable &&
            <button type="button" className={buttonClass("primary")} disabled={busy} onClick={() => open({ kind: "add" })}>
              <UserPlus aria-hidden />添加成员
            </button>}
        </div>
        {tab === "members" ? <section className="surface-panel">
          <div className="manage-intro">
            <div className="admin-symbol"><UsersRound aria-hidden /></div>
            <div><h2>成员与角色</h2><p>平台角色决定可以访问哪些功能，组织角色决定在当前组织的管理权限。</p></div>
          </div>
          <div className="manage-filters">
            <SearchField value={search} onChange={setSearch} placeholder="搜索姓名或邮箱" />
            <span className="manage-count">{visible.length} 位成员</span>
            <Refresh busy={members.busy} onClick={() => void members.load()} />
          </div>
          {!visible.length && <RecordsState busy={members.busy} error={members.error}
            empty={search ? "没有匹配的成员" : "当前组织还没有成员"} retry={() => void members.load()} />}
          {members.error && !!visible.length && <p role="alert" className="notice is-error">刷新失败 · {members.error}</p>}
          {visible.map((member) => {
            const self = String(member.user_id) === consoleUserId;
            return <div className="manage-row member-row" key={member.user_id}>
              <div className="row-identity">
                <span className="row-emblem">{member.name.slice(0, 1).toUpperCase()}</span>
                <div><h3>{member.name}{self && <small>你</small>}{!member.is_active && <small>已停用</small>}</h3><p>{member.email}</p></div>
              </div>
              <div className="row-meta">
                <span>平台 · {managedKeyRoleLabel(member.platform_role)}</span>
                <small>加入于 {formatBeijingTime(member.joined_at).slice(0, 10)}</small>
              </div>
              <span className={"chip chip-" + (member.org_role === "member" ? "neutral" : "success")}>{roles[member.org_role] || member.org_role}</span>
              <div className="row-actions">
                {editable && !self && (member.org_role !== "owner" || owner) &&
                  <button type="button" className="text-action" disabled={busy} aria-label={"管理成员 " + member.email}
                    onClick={() => open({ kind: "update", member })}>管理<ChevronRight aria-hidden /></button>}
              </div>
            </div>;
          })}
        </section> : <section className="surface-panel">
          <div className="manage-intro">
            <div className="admin-symbol"><Fingerprint aria-hidden /></div>
            <div><h2>OpenID Connect</h2>
              <p>{editable ? "成员可在登录页输入组织标识 " + current.slug + "，由组织的身份提供商完成认证。" : "仅组织所有者和管理员可查看单点登录配置。"}</p>
            </div>
          </div>
          {editable && (provider.error || provider.busy ? <RecordsState busy={provider.busy} error={provider.error}
            empty="" retry={() => void provider.load()} /> : <div className="org-provider">
            {configured && <dl>
              <div><dt>提供商</dt><dd>{configured.provider_name} · {configured.enabled ? "已启用" : "未启用"}</dd></div>
              <div><dt>签发地址</dt><dd>{configured.issuer_url}</dd></div>
              <div><dt>首次登录</dt><dd>{configured.jit_enabled ? "自动创建账号 · " + managedKeyRoleLabel(configured.default_role) : "仅限已有账号"}</dd></div>
            </dl>}
            <div className="tools-cluster">
              <button type="button" className={buttonClass("primary")} disabled={busy} onClick={() => open({ kind: "sso" })}>
                {configured ? "编辑配置" : "配置单点登录"}
              </button>
              {configured && <button type="button" className={buttonClass()} disabled={busy} onClick={() => open({ kind: "disconnect" })}>移除配置</button>}
              <button className="icon-control" type="button" aria-label="刷新配置" onClick={() => void provider.load()}><RefreshCcw aria-hidden /></button>
            </div>
          </div>)}
        </section>}
      </>}

      {operation && <Editor title={labels[operation.kind]} busy={change.busy} error={change.error} onClose={close}
        destructive={remove} save={remove ? "确认移除" : operation.kind === "sso" || operation.kind === "update" ? "保存更改" : "确认" + labels[operation.kind]} onSubmit={submit}>
        {operation.kind === "create" && <>
          <label>组织名称<input data-initial-focus className={inputBase} required maxLength={128} value={name} onChange={(e) => setName(e.target.value)} /></label>
          <label>组织标识<input className={inputBase} required minLength={3} maxLength={64} value={slug}
            pattern="[a-z0-9][a-z0-9\-]{1,62}[a-z0-9]" placeholder="example-team" onChange={(e) => setSlug(e.target.value.toLowerCase())} />
            <small>使用 3 到 64 个小写字母、数字或中划线，首尾须为字母或数字。</small>
          </label>
          {consoleUserId && <p className="notice">创建后将切换到新组织，当前对话与测试表单会清空。</p>}
        </>}
        {operation.kind === "add" && <label>账号邮箱<input data-initial-focus type="email" className={inputBase} required maxLength={255}
          value={email} onChange={(e) => setEmail(e.target.value)} /><small>该邮箱需要已注册控制台账号。</small></label>}
        {"member" in operation && <p className="edit-intro">{operation.member.email} · {current?.name}</p>}
        {(operation.kind === "add" || operation.kind === "update") && <label>组织角色
          <select className={inputBase} value={role} onChange={(e) => setRole(e.target.value)}>
            {Object.entries(roles).map(([id, label]) => (id !== "owner" || owner) && <option key={id} value={id}>{label}</option>)}
          </select>
          <small>{role === "owner" ? "可管理所有者权限和组织生命周期。" : role === "admin" ? "可管理成员和单点登录配置。" : "仅作为本组织成员加入。"}</small>
        </label>}
        {operation.kind === "update" && <button type="button" className="text-action danger-action"
          onClick={() => open({ kind: "remove", member: operation.member })}>从组织移除</button>}
        {operation.kind === "remove" && <p className="notice">此账号将失去对本组织的访问权限，其他组织的成员资格保留。</p>}
        {operation.kind === "sso" && <>
          <label>提供商名称<input data-initial-focus className={inputBase} required maxLength={128} value={sso.provider_name}
            onChange={(e) => setSso({ ...sso, provider_name: e.target.value })} /></label>
          <label>签发地址（Issuer URL）<input type="url" className={inputBase} required maxLength={512} value={sso.issuer_url} placeholder="https://id.example.org"
            onChange={(e) => setSso({ ...sso, issuer_url: e.target.value })} /></label>
          <label>Client ID<input className={inputBase} required maxLength={255} value={sso.client_id}
            onChange={(e) => setSso({ ...sso, client_id: e.target.value })} /></label>
          <label>Client Secret<input type="password" autoComplete="new-password" className={inputBase} required={!configured}
            maxLength={512} value={sso.client_secret} placeholder={configured ? "留空保留已存密钥" : "输入客户端密钥"}
            onChange={(e) => setSso({ ...sso, client_secret: e.target.value })} /></label>
          <label>Scopes<input className={inputBase} required maxLength={255} value={sso.scopes} onChange={(e) => setSso({ ...sso, scopes: e.target.value })} /></label>
          <div className="edit-toggle">首次登录自动创建账号<Switch checked={sso.jit_enabled} label="首次登录自动创建账号" onChange={(jit_enabled) => setSso({ ...sso, jit_enabled })} /></div>
          {sso.jit_enabled && <label>新账号平台角色<select className={inputBase} value={sso.default_role}
            onChange={(e) => setSso({ ...sso, default_role: e.target.value })}>
            {MANAGED_KEY_ROLE_OPTIONS.map(({ value, label }) => <option key={value} value={value}>{label}</option>)}
          </select><small>此角色将应用于通过该提供商首次创建的所有账号。</small></label>}
          <div className="edit-toggle">启用单点登录<Switch checked={sso.enabled} label="启用单点登录" onChange={(enabled) => setSso({ ...sso, enabled })} /></div>
        </>}
        {operation.kind === "disconnect" && <p className="notice">将删除「{current?.name}」的单点登录配置和已存密钥。请先确认管理员有其他登录方式。</p>}
      </Editor>}
    </div>
  );
}
