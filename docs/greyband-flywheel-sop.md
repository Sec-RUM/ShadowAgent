# 灰带数据飞轮 SOP（人工标注 → 语料 → 门禁 → 发布）

> 目标：让线上 `Monitored` 灰带事件经过**人工复核**进入语义检测语料，并通过可复跑的
> 语言/范围消融与基准门禁阻断回归。整个流程**永不自动修改线上阈值或权重**；
> 阈值始终由外部良性标定探针在训练时重新推导。

## 0. 边界与原则

- 灰带事件（`InterceptLog.action_taken="Monitored"`）是**观测信号**，不是自动训练数据；
  只有经过人工标注（`attack` / `benign` / `unsure`）与复核的文本才会进入语料。
- `benign` 标注是**误报投诉回流**：它进入统计口径 `benign_feedback` / `false_positive_rate`
  与语料的良性族，用于压低误报尾部。
- 所有导出文本按部署的 `SHADOW_AGENT_LOG_REDACT` 策略二次脱敏；未定价/未复核条目不得入库。
- 任何语料变更必须通过 `tools/corpus_gate.py`：**有回归即阻断**，基线快照与基准文档不会更新。

## 1. 控制台标注（无需 CLI）

1. 以管理员身份登录控制台 → 左侧「监控 → 灰带标注」。
2. 在「灰带率与漂移」面板查看当前时间窗口的：
   - 灰带率（`Monitored / 模型响应`）、`Monitored` 占拦截事件比例；
   - 人工标注分布（`attack` / `benign` / `unsure` / `unlabeled`）与误报率；
   - 分数分布（0.0–1.0 十档）、语言分布（zh/en/other）、规则/层分布。
3. 使用筛选（时间范围 24h/7d/30d、分数区间、语言、已标注/未标注）定位候选队列，
   点击「应用筛选」。筛选在服务端分页后过滤，若当前页为空可继续「加载更多」。
4. 对每条候选：
   - 点击「攻击 / 良性 / 不确定」快捷标注，可同时填写备注（同一事件再次标注会覆盖原标签并写审计）；
   - 点击「查看拦截日志」跳转到对应的拦截日志详情核对上下文。
5. 点击「导出已标注 JSONL」或「导出未标注队列」批量导出当前时间/分数/语言筛选结果
   （`application/x-ndjson`，与服务端 `GET /api/v1/greyband/export` 同源）。

权限与租户隔离复用管理员鉴权：平台管理员可见全部组织；组织管理员只可见/标注本组织与
平台共享（`org_id IS NULL`）的 `Monitored` 事件，跨租户事件返回 404。

## 2. CLI 导出（等价路径）

```powershell
cd backend
python tools/export_greyband_candidates.py --output greyband.jsonl --attack-texts-output attacks.txt
# 可选：--min-score 0.6 --language zh --include-unsure
```

CLI 与控制台导出共用 `app.greyband.build_export_record`，同一事件的 JSONL 字段完全一致。
`attacks.txt` 用于下一步预演；`unsure` 默认不导出。

## 3. 人工复核与合入语料

1. **复核**：检查 `greyband.jsonl` 的文本（确认已脱敏）、标签与备注；剔除重复、误标、隐私敏感内容。
2. **合入**：在 `backend/app/semantic_corpus.py` 的 `_RAW_SAMPLES` 中追加元组
   `("injection"|"benign", "greyband", "<text>")`
   （`attack` → `"injection"`，`benign` → `"benign"`，`unsure` 不入库）。
   保持标签与语种平衡，不要手工改阈值/权重/特征。
3. **合入前单变量预演**（只读，针对新增攻击文本做逐语言零回归断言）：

```powershell
python tools/ablate_language_coverage.py --extra attacks.txt
```

   有任一语言覆盖下降即退出码 1 —— 不要合入，调整样本后重试。

## 4. 合入门禁（自动消融 + 基准更新 + 回归阻断）

每次语料合入后运行：

```powershell
cd backend
python tools/corpus_gate.py            # 对比基线 → 通过才更新基线快照与基准文档
python tools/corpus_gate.py --check    # 只检查，不写任何文件（CI / 发布前复核）
```

门禁依次执行并汇总：

1. **语言覆盖矩阵**（`tools/ablate_language_coverage.py` 同源逻辑）：每个语种的
   语料注入命中数不得低于基线；
2. **字符 n-gram 范围消融**（`tools/ablate_ngram_scope.py` 同源逻辑）：v4（仅非普通词）
   的零误报召回不得低于基线，且不得低于 v3；
3. **基准指标**（与 `tools/bench_semantic.py` 同源）：留出集 `fused` / `ml` 的精确率、召回率
   不得下降；外部良性探针最高分不得上升、`above_threshold` 必须为 0、`fused_blocked`
   不得增加；已知未修误报台账不得增加；
4. **通过时**：写入 `docs/benchmarks/semantic-baseline.json` 并调用
   `tools/bench_semantic.py` 重新生成 `docs/benchmarks/injection-detection.md`；
5. **有回归时**：打印逐条 `REGRESSION:` 原因并以退出码 1 阻断，**不更新**基线与基准文档。

`--init-baseline` 仅在首次建立基线或经评审明确接受当前状态为全新基准时使用；
`--skip-benchmark-doc` 可用于只更新基线快照的调试场景。

## 5. 漂移观测与周期复核

- **控制台**：「灰带标注」页顶部统计面板（时间窗口内灰带率、分布、标注与误报率）。
- **API**：`GET /api/v1/greyband/stats?since=...&until=...`
  （返回 `grey_band_rate`、`monitored_share`、`labels`、`benign_feedback`、
  `false_positive_rate`、`score_histogram`、`by_language`、`by_layer`、`by_rule`）。
- **Prometheus `/metrics`**：
  - `shadow_agent_greyband_events_total{layer,language}` — `Monitored` 事件计数；
  - `shadow_agent_greyband_labels_total{label}` — 人工标注计数（`benign` 即误报回流）；
  - `shadow_agent_greyband_rate` — 进程生命周期内 `Monitored / 模型响应` 比值仪表；
  - `shadow_agent_greyband_score_bucket{le}` / `_sum` / `_count` — 灰带分数直方图。
- **复核节奏**：建议每周查看灰带率与 `benign` 标注趋势；每月运行一次
  `python tools/corpus_gate.py --check` 确认基线未漂移。基准文档中的数字以门禁/`bench_semantic.py`
  实时测量为准，不手工抄写。
- **升级触发条件**：当**同类漏检成批出现**（灰带或漏检在相同攻击族/语言聚集）且补语料出现
  明显负迁移（语言覆盖或精确率下降被门禁阻断）时，才进入路线图 B4 评估；否则保持现有
  词袋模型与阈值，不因单条样本调整。

## 6. 发布检查

```powershell
cd backend
python -m pytest tests/test_semantic.py tests/test_greyband.py tests/test_greyband_flywheel.py -q
python -m ruff check . && python -m mypy
# 全量门禁（按仓库要求）：pytest tests（SQLite + PostgreSQL 16）
```

合成提交需同时包含：语料变更、`semantic_model.json`（若重训）、
`docs/benchmarks/semantic-baseline.json`、`docs/benchmarks/injection-detection.md`、
`CHANGELOG.md` 记录；发布/回滚按版本一致性与 Git 历史执行。若门禁阻断或线上灰带率异常，
直接回滚对应提交即可恢复上一版语料/模型/基线/基准文档。
