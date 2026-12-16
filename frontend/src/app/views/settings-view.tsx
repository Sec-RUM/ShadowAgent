"use client";

import { useState, type ReactNode } from "react";
import { Bell, Check, ChevronRight, Eye, EyeOff, HardDrive, Link2, LogOut, Palette, RefreshCw, RotateCcw } from "lucide-react";
import { Editor } from "../components/admin-controls";
import { Switch } from "../components/page-widgets";
import { buttonClass, inputBase } from "../components/ui-kit";
import { DEFAULT_SETTINGS, THEME_OPTIONS, managedKeyRoleLabel, normalizeApiBase, sanitizeSettingsForStorage } from "../app-meta";
import type { useAdminKey } from "../hooks/use-console-session";
import type { AppSettings, HealthState, SessionUser, ViewKey } from "../types";

type Panel = "connect" | "endpoint" | "reset" | "clear" | null;
type Props = {
  settings: AppSettings;
  save: (next: AppSettings, notify?: boolean) => void;
  user: SessionUser;
  hasAdminAccess: boolean;
  hasConsoleToken: boolean;
  adminKey: ReturnType<typeof useAdminKey>;
  health: HealthState;
  checkHealth: () => Promise<void>;
  logout: () => void;
  navigate: (view: ViewKey) => void;
  localLogs: number;
  history: number;
  clearLocalData: () => void;
};

function Choice({ title, hint, children }: { title: string; hint: string; children: ReactNode }) {
  return <div className="pref-line">
    <div><h3>{title}</h3><p>{hint}</p></div>{children}
  </div>;
}

function SecretField({ value, label, onChange }: { value: string; label: string; onChange: (key: string) => void }) {
  const [revealed, setRevealed] = useState(false);
  return <div className="secret-field">
    <label>{label}
      <input type={revealed ? "text" : "password"} className={inputBase} autoComplete="off" value={value} spellCheck={false}
        onChange={(event) => onChange(event.target.value)} />
    </label>
    <button type="button" className="icon-control" aria-label={(revealed ? "隐藏" : "显示") + label}
      onClick={() => setRevealed(!revealed)}>{revealed ? <EyeOff aria-hidden /> : <Eye aria-hidden />}</button>
  </div>;
}

export function SettingsView({ settings, save, health, checkHealth, user, hasAdminAccess, hasConsoleToken,
  adminKey, logout, navigate, localLogs, history, clearLocalData }: Props) {
  const [panel, setPanel] = useState<Panel>(null);
  const [draft, setDraft] = useState(settings);
  const [warning, setWarning] = useState("");
  const [permissionMessage, setPermissionMessage] = useState("");
  const [requesting, setRequesting] = useState(false);
  const [interval, setIntervalText] = useState(String(settings.refreshInterval));
  const patch = (part: Partial<AppSettings>) => save({ ...settings, ...part });
  const start = (next: Panel) => {
    setDraft(next === "reset" ? DEFAULT_SETTINGS : settings);
    setWarning(""); setPanel(next);
  };
  const close = () => { setPanel(null); setWarning(""); setDraft(DEFAULT_SETTINGS); };
  const nextBase = normalizeApiBase(draft.apiBase);
  const changed = nextBase !== normalizeApiBase(settings.apiBase);
  const commit = () => {
    if (panel === "clear") { clearLocalData(); return; }
    if (!nextBase) {
      setWarning("请输入完整的 HTTP(S) 网关根地址或同源路径。请移除凭据、查询参数和末尾的 /api/v1。");
      return;
    }
    if (panel === "connect" && changed) { setPanel("endpoint"); setWarning(""); return; }
    if (changed) logout();
    const next = panel === "reset" ? DEFAULT_SETTINGS : {
      ...settings, apiBase: nextBase, adminApiKey: draft.adminApiKey, clientApiKey: draft.clientApiKey,
    };
    if (panel === "reset") setIntervalText(String(DEFAULT_SETTINGS.refreshInterval));
    save(changed ? sanitizeSettingsForStorage(next) : next, true);
    close();
  };
  const notifications = async (enabled: boolean) => {
    setPermissionMessage("");
    if (!enabled) { patch({ desktopNotifications: false }); return; }
    if (!("Notification" in window)) {
      setPermissionMessage("当前浏览器不支持桌面通知。请使用 HTTPS 或本机地址访问。");
      return;
    }
    setRequesting(true);
    try {
      const permission = await Notification.requestPermission();
      if (permission === "granted") patch({ desktopNotifications: true });
      else setPermissionMessage("浏览器尚未允许通知。可以在站点权限中更改。");
    } catch { setPermissionMessage("无法开启桌面通知，请检查浏览器权限。"); }
    finally { setRequesting(false); }
  };
  const connected = health.status === "online";
  const labels = { connect: "编辑网关连接", endpoint: "切换网关", clear: "清除本地数据", reset: "恢复默认设置" };
  const actions = { connect: changed ? "继续" : "保存连接", endpoint: "切换并退出", clear: "清除并退出", reset: changed ? "恢复并退出" : "恢复默认设置" };
  return (
    <div className="manage-screen preferences">
      <div className="pref-column">
        <section className="surface-panel pref-card">
          <h2><Palette aria-hidden />外观</h2>
          <div className="appearance">
            {THEME_OPTIONS.map(({ id, label, icon: Icon }) =>
              <button type="button" key={id} aria-pressed={settings.themeMode === id} onClick={() => patch({ themeMode: id })}>
                <div aria-hidden className={"appearance-sample " + id}><div /><div /><div /><div /><div /></div>
                <span><Icon aria-hidden />{id === "system" ? "跟随系统" : label}
                  {settings.themeMode === id && <Check aria-hidden />}</span>
              </button>)}
          </div>
          <Choice title="紧凑布局" hint="减少导航和列表的行间距，在一屏里查看更多内容。">
            <Switch label="紧凑布局" checked={settings.compactMode} onChange={(compactMode) => patch({ compactMode })} />
          </Choice>
        </section>
        <section className="surface-panel pref-card">
          <h2><Bell aria-hidden />刷新与通知</h2>
          <Choice title="自动刷新" hint="定期刷新事件、审批和密钥列表。翻页时暂停刷新，保留阅读位置。">
            <Switch label="自动刷新" checked={settings.autoRefresh} onChange={(autoRefresh) => patch({ autoRefresh })} />
          </Choice>
          {settings.autoRefresh && <Choice title="刷新间隔" hint="10 到 3600 秒">
            <input aria-label="刷新间隔（秒）" type="number" min={10} max={3600} step={1} className={inputBase}
              value={interval} onChange={(event) => setIntervalText(event.target.value)}
              onKeyDown={(event) => { if (event.key === "Enter") event.currentTarget.blur(); }}
              onBlur={(event) => {
                const value = event.target.valueAsNumber;
                if (!event.target.validity.valid || !Number.isSafeInteger(value)) setIntervalText(String(settings.refreshInterval));
                else { patch({ refreshInterval: value }); setIntervalText(String(value)); }
              }} />
          </Choice>}
          <Choice title="新审批桌面提醒" hint={hasAdminAccess
            ? "标签页在后台时检查新申请。仅提醒有待办，通知不含请求内容。"
            : "连接管理员账号或验证管理密钥后可接收提醒。"}>
            <Switch label="新审批桌面提醒" checked={settings.desktopNotifications} disabled={requesting || (!hasAdminAccess && !settings.desktopNotifications)}
              onChange={(value) => void notifications(value)} />
          </Choice>
          {permissionMessage && <p role="status" className="notice">{permissionMessage}</p>}
        </section>
        <section className="surface-panel pref-card">
          <h2><HardDrive aria-hidden />本机数据</h2>
          <Choice title="恢复默认设置" hint="重置外观、刷新方式和连接配置，保留本机验证记录。">
            <button type="button" className={buttonClass()} onClick={() => start("reset")}><RotateCcw aria-hidden />恢复默认</button>
          </Choice>
          <Choice title="清除本地数据" hint={"本地日志 " + localLogs + " 条 · 验证历史 " + history + " 次。服务器数据不受影响。"}>
            <button type="button" className={buttonClass("danger")} onClick={() => start("clear")}>清除数据</button>
          </Choice>
        </section>
      </div>
      <div className="pref-column">
        <section className="surface-panel pref-card account-card">
          <div className="profile-avatar">{user.name.slice(0, 1).toUpperCase()}</div>
          <h2>{user.name}</h2>
          <p>{user.email}</p>
          <span className="chip chip-neutral">{hasConsoleToken ? managedKeyRoleLabel(user.role) :
            adminKey.adminKeyVerified ? "管理密钥会话" : "本地会话"}</span>
          <button type="button" className={buttonClass()} onClick={logout}><LogOut aria-hidden />退出登录</button>
        </section>
        <section className="surface-panel pref-card endpoint-card">
          <h2><Link2 aria-hidden />网关连接</h2>
          <div className="endpoint-info">
            <span><i className="status-dot" data-health={health.status} />{connected ? "在线 · " : ""}{health.message}</span>
            <code>{settings.apiBase}</code>
          </div>
          <p>{hasConsoleToken ? "请求使用当前登录会话，退出后需重新登录。" :
            adminKey.adminKeyError || (adminKey.verifying ? "正在验证管理密钥…" :
              adminKey.adminKeyVerified ? "管理密钥验证通过" : "本地会话可使用手动配置的 API 密钥。")}</p>
          {adminKey.adminKeyError && <button className="text-action" type="button" onClick={() => void adminKey.verifyKey()}>重新验证</button>}
          <div className="tools-cluster">
            <button type="button" className={buttonClass("primary")} onClick={() => start("connect")}>编辑连接</button>
            <button type="button" disabled={health.status === "checking"} className={buttonClass()} onClick={() => void checkHealth()}>
              <RefreshCw aria-hidden className={health.status === "checking" ? "animate-spin" : ""} />检测网关
            </button>
          </div>
          {hasAdminAccess && <button className="text-action" type="button" onClick={() => navigate("keys")}>管理应用密钥<ChevronRight aria-hidden /></button>}
        </section>
      </div>
      {panel && <Editor title={labels[panel]} save={actions[panel]} destructive={panel === "clear"} busy={false} error={warning}
        onClose={close} onSubmit={commit}>
        {panel === "connect" && <>
          <label>网关地址<input className={inputBase} required data-initial-focus value={draft.apiBase} placeholder="http://127.0.0.1:8000"
            onChange={(e) => { setWarning(""); setDraft({ ...draft, apiBase: e.target.value }); }} />
            <small>填写浏览器可访问的服务根地址。更换地址会退出当前会话。</small>
          </label>
          {!hasConsoleToken && !changed && <>
            <SecretField label="管理员 API Key" value={draft.adminApiKey} onChange={(adminApiKey) => setDraft({ ...draft, adminApiKey })} />
            <SecretField label="客户端 API Key" value={draft.clientApiKey} onChange={(clientApiKey) => setDraft({ ...draft, clientApiKey })} />
            <p className="notice">请先核对网关地址。保存后会向该地址验证管理密钥。密钥仅保存在本页内存中。</p>
          </>}
        </>}
        {panel === "endpoint" && <p className="edit-intro">即将切换到 {nextBase}。旧会话及密钥会清除，请确认新网关可信，再重新登录。</p>}
        {panel === "reset" && <p className="edit-intro">将恢复默认设置并清除临时密钥。{changed && "网关将切换到 " + DEFAULT_SETTINGS.apiBase + "，当前会话会退出。"}</p>}
        {panel === "clear" && <p className="edit-intro">将退出控制台并移除本机保存的偏好、日志和验证历史。此操作无法撤销。</p>}
      </Editor>}
    </div>
  );
}
