import { ChevronDown, Download, Play } from "lucide-react";
import { ROLE_PERMISSION_MATRIX, ROLE_SHOWCASE_DEFINITIONS } from "../app-meta";
import { DEMO_SCENARIOS, type DemoScenarioId } from "../demo-scenarios";
import type { RoleShowcaseId } from "../types";
import { buttonClass } from "./ui-kit";
import { Switch } from "./page-widgets";

export function ValidationDrawer({
  readiness, role, setRole, roleStatus, selected, onLoad, launch, download, enabled, allowed, keys,
  alerts, replays, autoRefresh, setAutoRefresh,
}: {
  readiness: { score: number; label: string };
  role: RoleShowcaseId;
  setRole: (value: RoleShowcaseId) => void;
  roleStatus: Record<RoleShowcaseId, { enabled: boolean; source: string }>;
  selected: DemoScenarioId;
  onLoad: (id: DemoScenarioId) => void;
  launch: () => void;
  download: () => void;
  enabled: string;
  allowed: string;
  keys: { total: number; active: number; paused: number; expired: number };
  alerts: number;
  replays: number;
  autoRefresh: boolean;
  setAutoRefresh: (value: boolean) => void;
}) {
  const definition = ROLE_SHOWCASE_DEFINITIONS.find((item) => item.id === role)!;
  return (
    <details className="surface-panel validation-drawer">
      <summary>接入与验证工具<span>验证准备度 {readiness.score}%</span><ChevronDown aria-hidden /></summary>
      <div>
        <div className="validation-stats">
          <span>已启用策略 {enabled}</span><span>允许工具 {allowed}</span>
          <span title={"停用 " + keys.paused + " · 过期 " + keys.expired}>生效密钥 {keys.active}/{keys.total}</span>
          <span>已加载告警 {alerts} · 回放 {replays}</span>
          <span>自动刷新 <Switch label="切换自动刷新" checked={autoRefresh} onChange={setAutoRefresh} /></span>
        </div>
        <div className="validation-columns">
          <section>
            <h3>验证场景</h3>
            <p>{readiness.label}。选择场景后可在网关测试页检查请求。</p>
            {DEMO_SCENARIOS.map((item) => <button type="button" key={item.id} onClick={() => onLoad(item.id)}
              className="scenario-link" aria-pressed={selected === item.id}>
              <strong>{item.label}</strong><span>{item.summary}</span>
            </button>)}
            <button type="button" className={buttonClass()} onClick={launch}><Play aria-hidden />打开默认验证场景</button>
          </section>
          <section>
            <h3>角色权限</h3>
            <div className="segment">
              {ROLE_SHOWCASE_DEFINITIONS.map((item) => <button type="button" key={item.id} aria-pressed={role === item.id}
                onClick={() => setRole(item.id)}>{item.id}</button>)}
            </div>
            <p>{definition.description}</p>
            <p>{roleStatus[role].source} · {definition.authHint}</p>
            <dl>{ROLE_PERMISSION_MATRIX.map((row) => <div key={row.capability}>
              <dt>{row.capability}</dt><dd>{row[role] ? "允许" : "受限"}</dd>
            </div>)}</dl>
            <button type="button" className={buttonClass()} onClick={download}><Download aria-hidden />导出演示证据包</button>
          </section>
        </div>
      </div>
    </details>
  );
}
