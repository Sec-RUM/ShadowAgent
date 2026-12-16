"use client";

import { useState, type FormEvent } from "react";
import { ArrowDownToLine, ArrowUpRight, Check, ChevronRight, CircleDashed, Copy, FileJson2, History, ListChecks, Loader2, Play, RotateCcw, ShieldAlert, ShieldCheck, Square, X } from "lucide-react";
import { DEMO_SCENARIOS, type DemoScenario, type DemoScenarioId, type ValidationRunRecord, type ValidationSuiteItem } from "../demo-scenarios";
import type { GatewayFormState, GatewayResult } from "../gateway-types";
import { Switch } from "../components/page-widgets";
import { buttonClass, categoryLabel, formatTime, inputBase } from "../components/ui-kit";
import type { CopyText } from "../components/intercept-log-card";

type Props = {
  selectedScenario: DemoScenario;
  gatewayForm: GatewayFormState;
  onFormChange: (form: GatewayFormState) => void;
  gatewayLoading: boolean;
  gatewayResult: GatewayResult | null;
  toolOptions: string[];
  modelOptions: string[];
  defaultModel: string;
  mode?: string;
  connected: boolean;
  cancelGateway: () => void;
  cancelValidation: () => void;
  validationRunning: boolean;
  validationResults: ValidationSuiteItem[];
  validationHistory: ValidationRunRecord[];
  validationSummary: ValidationRunRecord["summary"];
  onSubmitTest: (event: FormEvent<HTMLFormElement>) => void;
  onLoadScenario: (id: DemoScenarioId) => void;
  onRunValidationSuite: () => void;
  onResetGatewayForm: () => void;
  navigateTo: (view: "settings") => void;
  onDownloadEvidenceBundle: () => void;
  onDownloadValidationResults: () => void;
  onRestoreValidationRun: (run: ValidationRunRecord) => void;
  copyText: CopyText;
};

const checks: Record<string, string> = {
  prompt_blacklist: "指令规则", external_blacklist: "上下文规则", semantic_prompt: "指令语义",
  semantic_external: "上下文语义", permission_control: "工具权限", behavior_risk: "行为风险",
  custom_rules: "自定义规则",
};

function Verdict({ result, busy, copyText }: { result: GatewayResult | null; busy: boolean; copyText: CopyText }) {
  const analysis = result?.analysis;
  const raw = result?.detail ? JSON.stringify(analysis && analysis !== result.detail
    ? { analysis, response: result.detail } : result.detail, null, 2) : "";
  const Icon = result?.ok ? ShieldCheck : ShieldAlert;
  return (
    <section className="surface-panel lab-result" aria-label="测试结果" aria-busy={busy}>
      <div className="panel-heading"><h2>测试结果</h2>
        {result?.elapsedMs != null && <span className="manage-count">{result.elapsedMs.toLocaleString()} ms</span>}
      </div>
      {!result ? <div className="lab-empty" role="status">
        <div>{busy ? <Loader2 aria-hidden className="animate-spin" /> : <ListChecks aria-hidden />}</div>
        <h3>{busy ? "正在处理请求…" : "等待运行"}</h3>
        <p>{busy ? "可以随时停止等待。" : "选择场景或填写自己的输入，在这里逐项查看检查结果。"}</p>
      </div> : <>
        <div role="status" className={"lab-verdict " + (result.ok ? "is-pass" : "is-alert")}>
          <Icon aria-hidden /><h3>{result.title}</h3>
          {analysis && <span>风险分 {analysis.risk_score.toFixed(2)}</span>}
          <p>{result.message}</p>
        </div>
        {result.requestId && <button className="lab-trace text-action" onClick={() => copyText(result.requestId || "", "请求 ID 已复制")}>
          <code>{result.requestId}</code><Copy aria-hidden /></button>}
        {analysis && <ul className="lab-checks">
          {Object.entries(analysis.checks).map(([name, row]) => <li key={name}>
            <span>{checks[name] || name}</span>
            {row.allowed ? <span className="is-pass"><Check aria-hidden />通过</span>
              : <span className="is-alert"><X aria-hidden />{categoryLabel(String(row.category ?? "")) || "拦截"}</span>}
          </li>)}
        </ul>}
        {raw && <details className="lab-raw">
          <summary><FileJson2 aria-hidden />原始结果<ChevronRight aria-hidden /></summary>
          <button type="button" className="text-action" onClick={() => copyText(raw, "原始结果已复制")}><Copy aria-hidden />复制 JSON</button>
          <pre>{raw}</pre>
        </details>}
      </>}
    </section>
  );
}

function SingleTest(props: Props) {
  const { selectedScenario: scene, gatewayForm: form, gatewayLoading: busy, connected, mode, onFormChange } = props;
  const update = (patch: Partial<GatewayFormState>) => onFormChange({ ...form, ...patch });
  const custom = (["prompt", "externalContext", "toolName", "parameters"] as const).some((field) => form[field] !== scene[field]);
  return <div className="lab-grid">
    <form className="surface-panel lab-form" onSubmit={props.onSubmitTest}>
      <div className="panel-heading">
        <h2>请求内容</h2>
        <button type="button" className="text-action" disabled={busy} onClick={props.onResetGatewayForm}><RotateCcw aria-hidden />清空</button>
      </div>
      <fieldset disabled={busy} className="edit-fields">
        <label>测试场景
          <select className={inputBase} value={custom ? "" : scene.id}
            onChange={(e) => props.onLoadScenario(e.target.value as DemoScenarioId)}>
            {custom && <option value="" disabled>自定义输入</option>}
            {DEMO_SCENARIOS.map((s) => <option value={s.id} key={s.id}>{s.label} · 预期{s.expectedOutcome === "allowed" ? "通过" : "拦截"}</option>)}
          </select>
        </label>
        <label>用户指令<textarea value={form.prompt} className={inputBase} rows={3} placeholder="输入要检查的内容"
          onChange={(e) => update({ prompt: e.target.value })} /></label>
        <label>外部上下文<textarea value={form.externalContext} className={inputBase} rows={3} placeholder="可选，粘贴检索片段或工具返回值"
          onChange={(e) => update({ externalContext: e.target.value })} /></label>
        <label>工具名称<input className={inputBase} list="known-tools" value={form.toolName} placeholder="可选，选择或输入名称"
          onChange={(e) => update({ toolName: e.target.value })} /></label>
        <datalist id="known-tools">{props.toolOptions.map((name) => <option key={name} value={name} />)}</datalist>
        <label>工具参数 · JSON<textarea className={inputBase + " font-mono"} value={form.parameters} rows={4} placeholder="{}" spellCheck={false}
          onChange={(e) => update({ parameters: e.target.value })} /></label>
        {connected ? <>
          <div className="edit-toggle">
            <div>预检通过后调用模型<p className="edit-intro">{mode === "simulated" ? "当前网关使用模拟响应。" :
              mode === "unconfigured" ? "网关暂未配置模型。" : "开启后会发送输入给模型，可能产生费用。"}</p></div>
            <Switch label="预检通过后调用模型" checked={form.callModel} onChange={(callModel) => update({ callModel })} />
          </div>
          {form.callModel && <>
            <label>模型<input className={inputBase} list="known-models" value={form.model} placeholder={props.defaultModel}
              onChange={(e) => update({ model: e.target.value })} /></label>
            <datalist id="known-models">{props.modelOptions.map((name) => <option key={name} value={name} />)}</datalist>
            <div className="edit-toggle">流式接收<Switch label="流式接收" checked={form.stream} onChange={(stream) => update({ stream })} /></div>
          </> }
        </> : <button type="button" className="text-action" onClick={() => props.navigateTo("settings")}>配置网关凭据<ArrowUpRight aria-hidden /></button>}
      </fieldset>
      <div className="lab-submit">
        <span>测试台不会执行工具</span>
        {busy ? <button type="button" key="stop" className={buttonClass()} onClick={props.cancelGateway}><Square aria-hidden />停止等待</button> :
          <button type="submit" key="run" className={buttonClass("primary")}><Play aria-hidden />{connected && form.callModel ? "预检并调用" : "运行预检"}</button>}
      </div>
    </form>
    <Verdict result={props.gatewayResult} busy={busy} copyText={props.copyText} />
  </div>;
}

const statusLabels = { idle: "待运行", running: "执行中", passed: "符合预期", failed: "需复查" };

function Suite({ props, open }: { props: Props; open: (id: DemoScenarioId) => void }) {
  const { validationSummary: counts, validationRunning: running, validationHistory: history } = props;
  return <>
    <section className="surface-panel">
      <div className="panel-heading">
        <h2>批量预检</h2>
        {running ? <button className={buttonClass()} onClick={props.cancelValidation}><Square aria-hidden />停止</button>
          : <button className={buttonClass("primary")} onClick={props.onRunValidationSuite}><Play aria-hidden />运行全部</button>}
      </div>
      <div className="suite-progress" role="status">
        <p>依次检查内置场景，不调用模型或执行工具。选择一行可查看输入。</p>
        <b>完成 {counts.executed} / {counts.total}　符合预期 {counts.passed}　需复查 {counts.failed}</b>
        <progress max={counts.total} value={counts.executed} aria-label="验证进度" />
      </div>
      {props.validationResults.map((item) => {
        const Icon = { idle: CircleDashed, running: Loader2, failed: X, passed: Check }[item.status];
        return <button type="button" disabled={running} key={item.id} className="manage-row suite-row" onClick={() => open(item.id)}>
          <div className="row-identity"><span className="row-emblem"><Icon aria-hidden className={item.status === "running" ? "animate-spin" : ""} /></span>
            <div><h3>{item.label}</h3><p>{item.note}</p></div>
          </div>
          <span>预期{item.expectedOutcome === "allowed" ? "通过" : "拦截"}</span>
          <span className={item.status === "passed" ? "is-pass" : item.status === "failed" ? "is-alert" : ""}>{statusLabels[item.status]}</span>
          <ChevronRight aria-hidden />
        </button>;
      })}
    </section>
    <div className="manage-toolbar">
      <div className="tools-cluster">
        <button className={buttonClass()} disabled={running || (!history.length && !counts.executed)} onClick={props.onDownloadValidationResults}><ArrowDownToLine aria-hidden />导出验证结果</button>
        <button className={buttonClass("ghost")} disabled={running} onClick={props.onDownloadEvidenceBundle}>导出证据包</button>
      </div>
    </div>
    {!!history.length && <section className="surface-panel">
      <div className="panel-heading"><h2>本机验证历史</h2><History aria-hidden /></div>
      {history.map((run) => <div className="manage-row suite-history" key={run.id}>
        <div className="row-meta">{formatTime(run.createdAt)}<small>{run.mode === "backend" ? "网关预检" : "本地示例"} · {run.summary.passed} / {run.summary.total} 符合预期</small></div>
        <button type="button" className={buttonClass()} disabled={running} onClick={() => props.onRestoreValidationRun(run)}>查看结果</button>
      </div>)}
    </section>}
  </>;
}

export function GatewayView(props: Props) {
  const [batch, setBatch] = useState(props.validationRunning);
  return <div className="manage-screen gateway-lab">
    <div className="manage-toolbar">
      <div className="segment" role="group" aria-label="测试方式">
        <button aria-pressed={!batch} disabled={props.validationRunning} onClick={() => setBatch(false)}>单次测试</button>
        <button aria-pressed={batch} disabled={props.gatewayLoading} onClick={() => setBatch(true)}>批量验证</button>
      </div>
      <span className="manage-count">{props.connected ? "网关预检" : "浏览器本地示例"}</span>
    </div>
    {batch ? <Suite props={props} open={(id) => { props.onLoadScenario(id); setBatch(false); }} /> : <SingleTest {...props} />}
  </div>;
}
