"use client";

import { useState, type FormEvent } from "react";
import { Download, ExternalLink, Tags } from "lucide-react";
import { RecordsState, Refresh } from "../components/admin-controls";
import { buttonClass, inputBase } from "../components/ui-kit";
import type { AdminConnection } from "../hooks/use-admin-resource";
import { downloadGreybandJsonl, useGreyband } from "../hooks/use-greyband";
import {
  formatRate,
  GREYBAND_LABEL_META,
  GREYBAND_LANGUAGES,
  GREYBAND_RANGES,
  greybandDays,
  greybandExportQuery,
  greybandFilterDefaults,
  greybandFilterError,
  greybandLabelMeta,
  greybandLanguageLabel,
  greybandQuery,
  greybandStatsQuery,
  greybandWindow,
  type GreybandFilters,
  type GreybandWindow,
} from "../greyband";
import { formatBeijingTime } from "../time-utils";
import type { GreybandCandidate, GreybandStats, Toast } from "../types";

type Verdict = "attack" | "benign" | "unsure";

function DistributionBars({ rows, empty }: {
  rows: Array<{ name: string; count: number }>;
  empty: string;
}) {
  const max = Math.max(1, ...rows.map((row) => row.count));
  if (!rows.length) return <p className="greyband-dist-empty">{empty}</p>;
  return <div className="greyband-bars">
    {rows.map((row) => <div className="greyband-bar-row" key={row.name}>
      <span title={row.name}>{row.name}</span>
      <div className="greyband-bar-track"><span style={{ width: Math.max(2, (row.count / max) * 100) + "%" }} /></div>
      <strong>{row.count}</strong>
    </div>)}
  </div>;
}

function StatsPanel({ stats, busy, error, onRetry }: {
  stats: GreybandStats | null;
  busy: boolean;
  error: string;
  onRetry: () => void;
}) {
  if (!stats) return <RecordsState busy={busy} error={error} empty="当前窗口暂无灰带观测数据" retry={onRetry} />;
  const labeledTotal = stats.labels.attack + stats.labels.benign + stats.labels.unsure;
  return <>
    {error && <p role="alert" className="notice is-error">统计刷新失败 · {error}。正在显示上次结果。</p>}
    <div className="greyband-stats-grid">
      <div className="greyband-stat">
        <small>灰带率</small>
        <strong>{formatRate(stats.grey_band_rate)}</strong>
        <span>{stats.monitored_events} Monitored / {stats.model_responses} 模型响应</span>
      </div>
      <div className="greyband-stat">
        <small>Monitored 占拦截事件</small>
        <strong>{formatRate(stats.monitored_share)}</strong>
        <span>{stats.monitored_events} / {stats.total_events} 条事件{stats.truncated && "（分布按最近 50,000 条采样）"}</span>
      </div>
      <div className="greyband-stat">
        <small>人工标注</small>
        <strong>{labeledTotal} / {stats.monitored_events}</strong>
        <span>攻击 {stats.labels.attack} · 良性 {stats.labels.benign} · 不确定 {stats.labels.unsure} · 未标注 {stats.labels.unlabeled}</span>
      </div>
      <div className="greyband-stat">
        <small>误报反馈回流</small>
        <strong>{stats.benign_feedback}</strong>
        <span>良性标注占比 {formatRate(stats.false_positive_rate)}（仅统计攻击/良性标注）</span>
      </div>
    </div>
    <div className="greyband-dist-grid">
      <div className="greyband-dist-card">
        <h3>分数分布</h3>
        <DistributionBars
          rows={stats.score_histogram.filter((row) => row.count > 0).map((row) => ({ name: row.bucket, count: row.count }))}
          empty="当前窗口没有 Monitored 事件"
        />
      </div>
      <div className="greyband-dist-card">
        <h3>语言分布</h3>
        <DistributionBars
          rows={stats.by_language.filter((row) => row.count > 0).map((row) => ({
            name: greybandLanguageLabel(row.language), count: row.count,
          }))}
          empty="当前窗口没有 Monitored 事件"
        />
        <p className="greyband-dist-note">共 {stats.monitored_events} 条事件</p>
      </div>
      <div className="greyband-dist-card">
        <h3>规则与层分布</h3>
        <DistributionBars
          rows={stats.by_rule.slice(0, 6).map((row) => ({ name: row.rule, count: row.count }))}
          empty="当前窗口没有 Monitored 事件"
        />
        {!!stats.by_layer.length && <p className="greyband-dist-note">
          层：{stats.by_layer.map((row) => row.layer + " × " + row.count).join(" · ")}
        </p>}
      </div>
    </div>
  </>;
}

function CandidateCard({ item, note, busy, onNoteChange, onLabel, onInspect }: {
  item: GreybandCandidate;
  note: string;
  busy: boolean;
  onNoteChange: (note: string) => void;
  onLabel: (verdict: Verdict, note: string) => void;
  onInspect: () => void;
}) {
  const meta = greybandLabelMeta(item.label ?? "unlabeled");
  return <article className="greyband-card">
    <header className="greyband-card-head">
      <div className="greyband-card-title">
        <span className="greyband-score" title="灰带风险分">{item.score.toFixed(3)}</span>
        <div>
          <h3>{item.threat_type || "Monitored"}<small>{greybandLanguageLabel(item.language)}</small></h3>
          <p>{item.layer || "unknown"} · {item.reason || "unknown"}</p>
        </div>
      </div>
      <div className="greyband-card-meta">
        <span className={"chip chip-" + (meta.tone === "neutral" ? "neutral" : meta.tone)}>{meta.label}</span>
        <time dateTime={item.timestamp}>{formatBeijingTime(item.timestamp)}</time>
      </div>
    </header>
    <p className="greyband-text">{item.text}</p>
    <div className="greyband-card-foot">
      <button type="button" className="text-action" onClick={onInspect}>
        查看拦截日志<ExternalLink aria-hidden />
      </button>
      <span className="greyband-request">
        请求 <code>{item.request_id || "—"}</code>
        {item.labeled_by && <small>标注人 {item.labeled_by}{item.labeled_at ? " · " + formatBeijingTime(item.labeled_at) : ""}</small>}
      </span>
    </div>
    <div className="greyband-label-row">
      <input className={inputBase} maxLength={2000} placeholder="备注（选填，随标注一起保存）"
        aria-label={"备注 · 事件 " + item.log_id} value={note}
        onChange={(event) => onNoteChange(event.target.value)} />
      <div className="greyband-label-buttons" role="group" aria-label={"标注事件 " + item.log_id}>
        {(["attack", "benign", "unsure"] as const).map((verdict) => (
          <button type="button" key={verdict} className={"label-btn is-" + verdict}
            aria-pressed={item.label === verdict} disabled={busy}
            onClick={() => onLabel(verdict, note)}>
            {GREYBAND_LABEL_META[verdict].label}
          </button>
        ))}
      </div>
    </div>
  </article>;
}

export function GreybandView({ connection, refreshSeconds, addToast, onInspect }: {
  connection: AdminConnection;
  refreshSeconds: number;
  addToast: (message: string, type?: Toast["type"]) => void;
  onInspect: (requestId: string) => void;
}) {
  const [draft, setDraft] = useState<GreybandFilters>(greybandFilterDefaults);
  const [applied, setApplied] = useState<{ filters: GreybandFilters; window: GreybandWindow }>(() => ({
    filters: greybandFilterDefaults,
    window: greybandWindow(greybandDays(greybandFilterDefaults.range)),
  }));
  const [exporting, setExporting] = useState<"labeled" | "queue" | "">("");
  const [notes, setNotes] = useState<Record<number, string>>({});
  const query = greybandQuery(applied.filters, applied.window);
  const statsQuery = greybandStatsQuery(applied.window);
  const model = useGreyband(connection, query, statsQuery, refreshSeconds);
  const { items } = model;

  const updateDraft = (partial: Partial<GreybandFilters>) => setDraft((previous) => ({ ...previous, ...partial }));
  const applyFilters = (event?: FormEvent) => {
    event?.preventDefault();
    const error = greybandFilterError(draft);
    if (error) {
      addToast(error, "error");
      return;
    }
    setApplied({ filters: { ...draft }, window: greybandWindow(greybandDays(draft.range)) });
  };
  const resetFilters = () => {
    setDraft(greybandFilterDefaults);
    setApplied({ filters: greybandFilterDefaults, window: greybandWindow(greybandDays(greybandFilterDefaults.range)) });
  };
  const exportJsonl = async (mode: "labeled" | "queue") => {
    if (exporting) return;
    setExporting(mode);
    try {
      const filename = await downloadGreybandJsonl(
        connection, greybandExportQuery(applied.filters, applied.window, mode),
      );
      addToast("已导出 " + filename, "success");
    } catch (cause) {
      addToast(cause instanceof Error ? cause.message : "导出失败", "error");
    } finally {
      setExporting("");
    }
  };
  const labelItem = async (item: GreybandCandidate, verdict: Verdict, note: string) => {
    const saved = await model.change.submit<{ item: { intercept_log_id: number; human_label: string } }>(
      "POST", "/api/v1/greyband/labels",
      { intercept_log_id: item.log_id, human_label: verdict, note: note.trim() },
      (reply) => reply?.item?.intercept_log_id === item.log_id && reply.item.human_label === verdict,
    );
    if (!saved) return;
    setNotes((previous) => {
      const next = { ...previous };
      delete next[item.log_id];
      return next;
    });
    addToast("已标注为「" + GREYBAND_LABEL_META[verdict].label + "」", "success");
    await Promise.all([model.queue.load(), model.stats.load()]);
  };
  const inspect = (item: GreybandCandidate) => {
    if (!item.request_id) {
      addToast("该事件缺少 request_id，无法跳转拦截日志", "error");
      return;
    }
    onInspect(item.request_id);
  };

  return (
    <div className="manage-screen">
      <div className="manage-toolbar">
        <span className="manage-count">人工标注 → 导出 JSONL → 合入语料 → 门禁消融与基准更新（SOP 见 docs/greyband-flywheel-sop.md）</span>
        <div className="tools-cluster">
          <button type="button" className={buttonClass()} disabled={!connection || !!exporting || model.queue.busy}
            onClick={() => void exportJsonl("labeled")}>
            <Download aria-hidden />{exporting === "labeled" ? "正在导出…" : "导出已标注 JSONL"}
          </button>
          <button type="button" className={buttonClass()} disabled={!connection || !!exporting || model.queue.busy}
            onClick={() => void exportJsonl("queue")}>
            <Download aria-hidden />{exporting === "queue" ? "正在导出…" : "导出未标注队列"}
          </button>
          <Refresh busy={model.queue.busy || model.stats.busy} onClick={() => void model.reload()} />
        </div>
      </div>

      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><Tags aria-hidden /></div>
          <div>
            <h2>灰带率与漂移观测</h2>
            <p>统计当前时间窗口内放行但标记为疑似的 Monitored 事件：灰带率、分数 / 语言 / 规则分布与人工标注（benign 即误报反馈）。灰带只做观测与语料回流，不会自动修改线上阈值。</p>
          </div>
        </div>
        <StatsPanel stats={model.stats.data} busy={model.stats.busy} error={model.stats.error}
          onRetry={() => void model.stats.load()} />
      </section>

      <section className="surface-panel">
        <div className="manage-intro">
          <div className="admin-symbol"><Tags aria-hidden /></div>
          <div>
            <h2>灰带标注队列</h2>
            <p>筛选线上 Monitored 事件并快捷标注为攻击 / 良性 / 不确定；导出 JSONL 与 CLI 导出使用同一序列化格式，可直接进入语料复核与门禁流程。</p>
          </div>
        </div>
        <form className="manage-filters greyband-filters" onSubmit={applyFilters}>
          <label>时间范围
            <select className={inputBase} value={draft.range}
              onChange={(event) => updateDraft({ range: event.target.value as GreybandFilters["range"] })}>
              {GREYBAND_RANGES.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
            </select>
          </label>
          <label>语言
            <select className={inputBase} value={draft.language}
              onChange={(event) => updateDraft({ language: event.target.value as GreybandFilters["language"] })}>
              {GREYBAND_LANGUAGES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
            </select>
          </label>
          <label>标注状态
            <select className={inputBase} value={draft.labeled}
              onChange={(event) => updateDraft({ labeled: event.target.value as GreybandFilters["labeled"] })}>
              <option value="">全部</option>
              <option value="false">未标注</option>
              <option value="true">已标注</option>
            </select>
          </label>
          <label>最低分
            <input className={inputBase} type="number" min={0} max={1} step={0.01} placeholder="0"
              value={draft.minScore} onChange={(event) => updateDraft({ minScore: event.target.value })} />
          </label>
          <label>最高分
            <input className={inputBase} type="number" min={0} max={1} step={0.01} placeholder="1"
              value={draft.maxScore} onChange={(event) => updateDraft({ maxScore: event.target.value })} />
          </label>
          <div className="greyband-filter-actions">
            <button type="submit" className={buttonClass("primary")}>应用筛选</button>
            <button type="button" className={buttonClass()} onClick={resetFilters}>重置</button>
          </div>
        </form>
        <div className="greyband-queue-meta">
          <span>已加载 {items.length} 条{model.hasMore ? "（还有更早记录）" : ""}</span>
        </div>
        {model.queue.error && !!items.length && <p role="alert" className="notice is-error">刷新失败 · {model.queue.error}。正在显示上次结果。</p>}
        {model.change.error && <p role="alert" className="notice is-error">标注失败 · {model.change.error}</p>}
        {!items.length && <RecordsState error={model.queue.error} busy={model.queue.busy}
          empty={model.hasMore ? "当前页没有匹配事件，可继续加载更早记录" : "当前筛选下没有灰带事件"}
          retry={() => void model.reload()} />}
        <div className="greyband-list">
          {items.map((item) => <CandidateCard key={item.log_id} item={item}
            note={notes[item.log_id] ?? item.note} busy={model.change.busy}
            onNoteChange={(value) => setNotes((previous) => ({ ...previous, [item.log_id]: value }))}
            onLabel={(verdict, note) => void labelItem(item, verdict, note)} onInspect={() => inspect(item)} />)}
        </div>
        {model.hasMore && <div className="load-more">
          <button type="button" className={buttonClass()} disabled={model.queue.busy}
            onClick={() => void model.loadMore()}>加载更多记录</button>
        </div>}
      </section>
    </div>
  );
}
