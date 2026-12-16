"use client";

import { useEffect, useState, type ReactNode } from "react";
import { Activity, Building2, ChevronDown, LogOut, Menu, Monitor, Search, X } from "lucide-react";
import { motion } from "framer-motion";
import type { ViewItem } from "../navigation";
import type { HealthState, OrgInfo, SessionUser, ViewKey } from "../types";
import { Dialog } from "./dialog";
import { CommandMenu } from "./command-menu";
import { ThemeButton, Wordmark } from "./brand";

type ShellProps = {
  items: ViewItem[];
  current: ViewItem;
  user: SessionUser;
  hasAdminAccess: boolean;
  preview: boolean;
  health: HealthState;
  endpoint: string;
  org: { orgs: OrgInfo[]; activeOrgId: number | null; activeOrgRole: string | null };
  orgBusy: boolean;
  switchOrg: (id: number) => void;
  theme: "light" | "dark";
  toggleTheme: () => void;
  pending: number | null;
  navigate: (key: ViewKey) => void;
  checkHealth: () => void;
  openDashboard: () => void;
  logout: () => void;
  compact: boolean;
  children: ReactNode;
};

const statusLabel = { online: "网关在线", offline: "网关离线", checking: "检测中", unknown: "网关未检测" };

export function ConsoleShell(props: ShellProps) {
  const { current, user, items, org, pending, preview, health, hasAdminAccess } = props;
  const [overlay, setOverlay] = useState<"navigation" | "command" | null>(null);
  const close = () => setOverlay(null);
  const go = (key: ViewKey) => {
    close();
    props.navigate(key);
  };

  useEffect(() => {
    const keydown = (event: KeyboardEvent) => {
      if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "k" || event.isComposing) return;
      if (document.querySelector("dialog[open]:not(.command-dialog), .soc-shell")) return;
      event.preventDefault();
      if (!event.repeat) setOverlay((open) => open === "command" ? null : "command");
    };
    window.addEventListener("keydown", keydown);
    return () => window.removeEventListener("keydown", keydown);
  }, []);

  const sidebar = (mobile: boolean) => (
    <>
      <div className="rail-top">
        <button type="button" aria-label="ShadowAgent 首页" onClick={() => go(items[0].id)}><Wordmark /></button>
        {mobile && <button type="button" className="icon-control" aria-label="关闭导航" onClick={close}><X aria-hidden /></button>}
      </div>
      {org.orgs.length > 0 && (
        <div className="rail-org">
          <Building2 aria-hidden />
          {org.orgs.length === 1 ? <span title={org.orgs[0].name}>{org.orgs[0].name}</span> : (
            <>
              <select aria-label="切换当前组织" value={org.activeOrgId ?? org.orgs[0].id} disabled={props.orgBusy}
                onChange={(event) => props.switchOrg(Number(event.target.value))}>
                {org.orgs.map((entry) => <option key={entry.id} value={entry.id}>{entry.name} · {entry.role}</option>)}
              </select>
              <ChevronDown aria-hidden />
            </>
          )}
        </div>
      )}
      <nav className="rail-links" aria-label="应用导航">
        {items.map((item, index) => (
          <div key={item.id}>
            {items[index - 1]?.group !== item.group && <div className="rail-heading">{item.group}</div>}
            <button type="button" onClick={() => go(item.id)} aria-current={current.id === item.id ? "page" : undefined}>
              {current.id === item.id && <motion.span aria-hidden layoutId={mobile ? "drawer-active" : "rail-active"}
                transition={{ duration: 0.21, ease: [0.22, 1, 0.36, 1] }} className="rail-active" />}
              <item.icon aria-hidden />
              <span>{item.label}</span>
              {item.id === "approvals" && !!pending && <small aria-hidden>{pending}</small>}
            </button>
          </div>
        ))}
      </nav>
      <div className="rail-bottom">
        <button type="button" className="rail-status" onClick={props.checkHealth} title={"检测网关 · " + props.endpoint}>
          <span data-health={health.status} className="status-dot" />
          {statusLabel[health.status]}
          <Activity aria-hidden />
        </button>
        <div className="rail-person">
          <span className="avatar" aria-hidden>{(user.name || user.email || "?").slice(0, 1)}</span>
          <div title={user.email}><strong>{user.name || user.email}</strong>
            <small>{preview ? "本地演示" : org.activeOrgRole || user.role}</small></div>
          <button type="button" onClick={props.logout} className="icon-control" title="退出登录" aria-label="退出登录"><LogOut aria-hidden /></button>
        </div>
      </div>
    </>
  );

  return (
    <div className={"workspace" + (props.compact ? " is-compact" : "")}>
      <a href="#workspace-content" className="skip-link" onClick={(event) => {
        event.preventDefault();
        document.getElementById("workspace-content")?.focus();
      }}>跳到主要内容</a>
      <aside className="console-rail desktop-rail">{sidebar(false)}</aside>
      <main className="workspace-main" data-view={current.id}>
        <header className="workspace-top">
          <button type="button" className="icon-control mobile-nav" onClick={() => setOverlay("navigation")}
            aria-label="打开导航" aria-expanded={overlay === "navigation"}><Menu aria-hidden /></button>
          <div className="workspace-title">
            <h1>{current.title}</h1>
            {preview && <span className="chip chip-warning">演示</span>}
          </div>
          <div className="workspace-actions">
            <button type="button" className="command-trigger" onClick={() => setOverlay("command")} aria-label="快速跳转">
              <Search aria-hidden /><span>快速跳转</span><kbd>Ctrl K</kbd>
            </button>
            {hasAdminAccess && <button type="button" className="dashboard-trigger" onClick={props.openDashboard} aria-label="安全大屏" title="安全大屏">
              <Monitor aria-hidden /><span>安全大屏</span>
            </button>}
            <ThemeButton theme={props.theme} onToggle={props.toggleTheme} />
          </div>
        </header>
        <div id="workspace-content" tabIndex={-1} className="workspace-content">
          <div key={current.id + "-" + (org.activeOrgId ?? "local")} className="view-enter">{props.children}</div>
        </div>
      </main>
      {overlay === "navigation" && (
        <Dialog label="移动导航" className="nav-dialog" onClose={close}>
          <aside className="console-rail">{sidebar(true)}</aside>
        </Dialog>
      )}
      {overlay === "command" && <CommandMenu items={items} onSelect={go} onClose={close} />}
    </div>
  );
}
