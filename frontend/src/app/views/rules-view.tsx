"use client";

import { useState } from "react";
import { ChevronRight, Download, FlaskConical, Plus, Regex, ScanText, ShieldCheck, Trash2, Upload } from "lucide-react";
import { Editor, RecordsState, Refresh, Scope, SearchField } from "../components/admin-controls";
import { Switch } from "../components/page-widgets";
import { buttonClass, inputBase } from "../components/ui-kit";
import { downloadJsonFile } from "../download";
import { useRules } from "../hooks/use-rules";
import type { AdminConnection } from "../hooks/use-admin-resource";
import { actions, draftDefaults, kinds, parseRuleImport, ruleDraft, targets, validRuleRow, validTestResult } from "../rules";
import type { CustomRuleDraft, CustomRuleItem, RuleTestResult, Toast } from "../types";

type Operation = { kind: "edit"; row?: CustomRuleItem } | { kind: "delete"; row: CustomRuleItem }
  | { kind: "import"; rules: CustomRuleDraft[]; filename: string };
type ImportResult = { created: number; updated: number; skipped: string[] };
const modes: Record<string, string> = { off: "已关闭", monitor: "监测", block: "阻断", redact: "脱敏" };
const tones = { alert: "warning", block: "danger", redact: "info" };

export function RulesView({ connection, addToast }: {
  connection: AdminConnection;
  addToast: (message: string, type?: Toast["type"]) => void;
}) {
  const { endpoint, list, rows, status, change, reload } = useRules(connection);
  const [operation, setOperation] = useState<Operation | null>(null);
  const [draft, setDraft] = useState(draftDefaults);
  const [sample, setSample] = useState("");
  const [result, setResult] = useState<RuleTestResult | null>(null);
  const [search, setSearch] = useState("");
  const [report, setReport] = useState<ImportResult | null>(null);
  const [testing, setTesting] = useState(false);
  const term = search.trim().toLowerCase();
  const visible = rows.filter((row) => [row.name, row.pattern, row.description, targets[row.target]].join(" ").toLowerCase().includes(term));
  const editable = rows.filter((row) => row.can_manage);
  const open = (next: Operation) => {
    setDraft(next.kind === "edit" && next.row ? ruleDraft(next.row) : draftDefaults);
    setSample(""); setResult(null); change.clearError(); setOperation(next);
  };
  const update = (partial: Partial<CustomRuleDraft>) => {
    setResult(null);
    change.clearError();
    setDraft((prev) => ({ ...prev, ...partial }));
  };

  const test = async () => {
    setResult(null);
    setTesting(true);
    const reply = await change.submit<RuleTestResult>("POST", endpoint + "/test",
      { draft: { ...draft, name: draft.name.trim() || "草稿" }, sample_text: sample }, validTestResult);
    setResult(reply);
    setTesting(false);
  };
  const chooseFile = async (file: File) => {
    try {
      if (file.size > 8 * 1024 * 1024) throw new Error("文件过大，请选择 8 MB 以内的 JSON 文件");
      const rules = parseRuleImport(await file.text());
      open({ kind: "import", rules, filename: file.name });
    } catch (error) {
      addToast(error instanceof Error ? error.message : "无法读取文件", "error");
    }
  };
  const submit = async () => {
    if (!operation) return;
    if (operation.kind === "import") {
      const summary = await change.submit<ImportResult>("POST", endpoint + "/import",
        { mode: "merge", rules: operation.rules }, (value) =>
          Number.isSafeInteger(value.created) && Number.isSafeInteger(value.updated)
          && Array.isArray(value.skipped) && value.skipped.every((item) => typeof item === "string")
          && value.created + value.updated + value.skipped.length === operation.rules.length);
      if (!summary) return;
      setReport(summary);
    } else if (operation.kind === "delete") {
      const removed = await change.submit<{ deleted: boolean; id: number }>(
        "DELETE", endpoint + "/" + operation.row.id, undefined, (reply) => reply.deleted && reply.id === operation.row.id);
      if (!removed) return;
      addToast("规则已删除", "success");
    } else {
      const id = operation.row?.id;
      const saved = await change.submit<{ item: CustomRuleItem }>(id ? "PUT" : "POST", id ? endpoint + "/" + id : endpoint,
        draft, (reply) => validRuleRow(reply.item) && (!id || reply.item.id === id));
      if (!saved) return;
      addToast("规则已保存", "success");
    }
    setOperation(null);
    await list.load();
  };
  const dlp = status.data;
  const disabled = list.busy || !!list.error || !connection;
  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <div className="tools-cluster">
          <button type="button" className={buttonClass()} disabled={disabled || !editable.length}
            title="导出已加载的可管理规则"
            onClick={() => downloadJsonFile("shadow-agent-rules.json", { version: 1, exported_rules: editable.map(ruleDraft) })}>
            <Download aria-hidden />导出 {editable.length || ""}
          </button>
          <label className={buttonClass() + " import-picker"}>
            <Upload aria-hidden />导入
            <input type="file" accept=".json,application/json" className="sr-only" disabled={disabled}
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                if (file) void chooseFile(file);
              }} />
          </label>
        </div>
        <button type="button" className={buttonClass("primary")} disabled={!connection} onClick={() => open({ kind: "edit" })}>
          <Plus aria-hidden />新建规则
        </button>
      </div>

      {report && <div className="notice scope-notice" role="status">
        <span>导入完成 · 新增 {report.created}，更新 {report.updated}，跳过 {report.skipped.length}
          {!!report.skipped.length && "（" + report.skipped.join("、") + "）"}</span>
        <button type="button" className="text-action" onClick={() => setReport(null)}>关闭</button>
      </div>}

      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><ScanText aria-hidden /></div>
          <div><h2>文本检测</h2><p>用关键词或正则表达式检查请求和模型输出。保存前可用样本文本试跑，导出只包含可管理的规则。</p></div>
        </div>
        <div className="manage-filters">
          <SearchField value={search} onChange={setSearch} placeholder="搜索名称、表达式或检查范围" />
          <span className="manage-count">{visible.length} 条记录</span>
          <Refresh busy={list.busy || status.busy} onClick={() => void reload()} />
        </div>
        {list.error && !!rows.length && <p role="alert" className="notice is-error">刷新失败 · {list.error}。正在显示上次结果。</p>}
        {!visible.length && <RecordsState error={list.error} busy={list.busy}
          empty={search ? "没有匹配的规则" : "还没有自定义规则，可以从一条关键词开始。"} retry={() => void reload()} />}
        {visible.map((row) => <div className="manage-row rule-row" key={row.id}>
          <div className="row-identity">
            <span className="row-emblem">{row.rule_type === "regex" ? <Regex aria-hidden /> : <ScanText aria-hidden />}</span>
            <div>
              <h3>{row.name}<small>{kinds[row.rule_type]}</small></h3>
              <p title={row.pattern}><code>{row.pattern}</code></p>
              {row.description && <p>{row.description}</p>}
            </div>
          </div>
          <div className="row-meta">
            <span>{targets[row.target]} · 风险 {row.risk_score.toFixed(2)}</span>
            <Scope org={row.org_id} editable={row.can_manage} />
          </div>
          <span className={"chip chip-" + (row.enabled ? tones[row.action] : "neutral")}>{row.enabled ? actions[row.action] : "已停用"}</span>
          <div className="row-actions">
            <button type="button" className="text-action" aria-label={(row.can_manage ? "编辑 " : "测试 ") + row.name}
              onClick={() => open({ kind: "edit", row })}>{row.can_manage ? "编辑" : "测试"}<ChevronRight aria-hidden /></button>
            {row.can_manage && <button type="button" className="icon-control danger-action" aria-label={"删除 " + row.name}
              onClick={() => open({ kind: "delete", row })}><Trash2 aria-hidden /></button>}
          </div>
        </div>)}
      </section>
      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><ShieldCheck aria-hidden /></div>
          <div><h2>输出防泄漏 · DLP</h2>
            <p>{status.error || (dlp ? "当前模式为" + (modes[dlp.mode] || dlp.mode) + "，由网关环境变量控制。仅测试匹配无法验证实际处置结果。" : "正在读取网关配置…")}</p>
          </div>
        </div>
        {dlp && <details className="dlp-details">
          <summary>{dlp.builtin_patterns.length} 类内置检测</summary>
          {dlp.builtin_patterns.map((row, index) => <div key={index}>
            <code>{row.type}</code><span>风险 {row.risk_score.toFixed(2)}</span>
          </div>)}
        </details>}
      </section>

      {operation?.kind === "edit" && <Editor title={!operation.row ? "新建规则" : operation.row.can_manage ? "编辑规则" : "测试共享规则"}
        busy={change.busy} error={change.error} save={testing ? "正在测试…" : "保存规则"}
        hideSubmit={!!operation.row && !operation.row.can_manage} onClose={() => setOperation(null)} onSubmit={submit}>
        <fieldset className="rule-fields" disabled={!!operation.row && !operation.row.can_manage}>
          <label>规则名称<input className={inputBase} value={draft.name} required data-initial-focus maxLength={128}
            onChange={(e) => update({ name: e.target.value })} /></label>
          <div className="edit-pair">
            <label>匹配方式<select className={inputBase} value={draft.rule_type} onChange={(e) => update({ rule_type: e.target.value as CustomRuleDraft["rule_type"] })}>
              {Object.entries(kinds).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select></label>
            <label>检查范围<select className={inputBase} value={draft.target}
              onChange={(e) => update({ target: e.target.value as CustomRuleDraft["target"],
                action: e.target.value === "prompt" && draft.action === "redact" ? "alert" : draft.action })}>
              {Object.entries(targets).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select></label>
          </div>
          <label>匹配内容<input className={inputBase + " font-mono"} value={draft.pattern} required maxLength={512}
            placeholder={draft.rule_type === "keyword" ? "例如 内部草稿" : "Python 正则表达式"}
            onChange={(e) => update({ pattern: e.target.value })} /></label>
          <div className="edit-pair">
            <label>命中动作<select className={inputBase} value={draft.action} onChange={(e) => update({ action: e.target.value as CustomRuleDraft["action"] })}>
              {Object.entries(actions).map(([value, label]) =>
                <option key={value} value={value} disabled={value === "redact" && draft.target === "prompt"}>{label}</option>)}
            </select></label>
            <label>风险评分<input className={inputBase} type="number" min={0} max={1} step="any" required value={Number.isNaN(draft.risk_score) ? "" : draft.risk_score}
              onChange={(e) => update({ risk_score: e.target.valueAsNumber })} /></label>
          </div>
          {draft.target !== "prompt" && dlp?.mode === "off" && <div className="notice">当前网关已关闭输出检测，响应侧的匹配不会生效。</div>}
          <label>说明（选填）<input className={inputBase} maxLength={4000} value={draft.description} onChange={(e) => update({ description: e.target.value })} /></label>
          <div className="edit-toggle">启用规则<Switch label="启用规则" checked={draft.enabled} onChange={(enabled) => update({ enabled })} /></div>
        </fieldset>
        <div className="rule-test">
          <label>样本文本<textarea className={inputBase} rows={2} maxLength={20000} value={sample} placeholder="仅发送到当前网关，建议使用虚构内容"
            onChange={(e) => { setSample(e.target.value); setResult(null); change.clearError(); }} /></label>
          <button type="button" className="text-action" disabled={!draft.pattern.trim() || !sample || change.busy} onClick={() => void test()}>
            <FlaskConical aria-hidden />{testing ? "测试中…" : "测试匹配"}
          </button>
          {result && <div className="match-result" role="status">
            <strong>{result.matched ? "命中 " + result.match_count + " 处" : "未命中"}</strong>
            {result.matches.slice(0, 5).map(({ matched_text, span }, index) =>
              <span key={index}><code>{matched_text || "空匹配"}</code> · {span.join("–")}</span>)}
            {result.match_count > 5 && <small>仅展示前 5 处</small>}
          </div>}
        </div>
      </Editor>}
      {operation?.kind === "delete" && <Editor title="删除规则" destructive save="确认删除规则"
        intro={"确定删除「" + operation.row.name + "」？删除后无法恢复。"} busy={change.busy}
        error={change.error} onClose={() => setOperation(null)} onSubmit={submit} />}
      {operation?.kind === "import" && <Editor title="合并规则" save="确认导入" busy={change.busy}
        error={change.error} onClose={() => setOperation(null)} onSubmit={submit}
        intro={operation.filename + " · " + operation.rules.length + " 条规则。可编辑的同名规则将被覆盖，其他规则保留。网关会跳过只读项和未通过校验的表达式。"}>
        <ul className="rule-import">
          {operation.rules.map((rule) => {
            const existing = rows.find((row) => row.name === rule.name);
            return <li key={rule.name}><span>{rule.name}</span>
              <strong>{!existing ? "新增" : existing.can_manage ? "覆盖" : "跳过"}</strong></li>;
          })}
        </ul>
      </Editor>}
    </div>
  );
}
