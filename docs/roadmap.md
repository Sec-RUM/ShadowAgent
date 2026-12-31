# ShadowAgent 长期路线图

> 本文是 2026-12-31 完成 8 项改进后的下一阶段规划。它回答三个问题：
> **现在站在哪里、接下来按什么顺序做、做到什么程度算完成。**
> 关联文档：[后端手册](../backend/README.md)、[上线清单](./launch-checklist.md)、
> [注入检测基准](./benchmarks/injection-detection.md)、[合规指引](./compliance/)。

---

## 0. 一页结论

**方向判断**：ShadowAgent 已经具备「LLM 网关 + 运行时安全」的完整骨架，但形态仍偏
「单实例自托管工具」。下一步不是继续堆功能，而是沿着一条主线升级：

> **先把单实例工具做成可托管运营的生产网关（阶段 A），
> 再把安全边界从「模型请求」扩展到「Agent 运行时」（阶段 B），
> 最后走向平台化与生态（阶段 C）。**

| 阶段 | 主题 | 一句话目标 | 进入下一阶段的条件（Exit Criteria） |
| --- | --- | --- | --- |
| **A** | 生产化与运营闭环 | 可多实例部署、可备份恢复、可预算治理、可运营标注、可标准发布 | 双实例 HA 演练通过；PG 生产迁移/恢复演练通过；预算与灰带在控制台自助可用；发布流水线可发包 |
| **B** | Agent 安全纵深 | 覆盖 MCP、会话污点、工具执行、策略 DSL，形成差异化护城河 | MCP 网关与间接注入链路有可复现攻击集与拦截证据；策略可预演/回滚；检测升级满足证据门槛 |
| **C** | 平台化与生态 | 从自托管工具演进为多租户平台/商业产品与集成生态 | 企业身份与合规就绪、K8s 交付、生态适配与开放基准形成 |

**如果只做一件事**：阶段 A 的 **A1（多 worker/HA 状态外置）** + **A2（PostgreSQL 生产化）**。
它们是预算报表、灰带闭环、SaaS 商业化和 K8s 交付共同的地基；不先做这两项，后续每个功能都会
在「多实例不一致 / 启动期 DDL 竞争 / 进程内状态丢失」上返工。

**下一批建议直接开工的 8 个任务包**见 [第 10 节](#10-下一批可执行任务包建议直接作为提示词主题)。

---

## 1. 现状盘点

### 1.1 已经站住的地基

| 能力域 | 当前状态 | 证据/位置 |
| --- | --- | --- |
| 协议入口 | OpenAI Chat Completions、OpenAI Responses（流式/非流式/工具调用）、Anthropic Messages（流式/非流式/工具调用）、`/analyze`、`/tools/authorize` | `backend/app/routers/`、`tools/check_*_compat.py` |
| 安全管线 | 层一签名（强/弱档 + 分隔符折叠 + NFKC 多视图）→ 层二本地词袋 ML（v4，灰带三级判定）→ 工具策略/行为风险 → 响应 DLP（四模式 + 流式 hold-back）→ 审计 | `backend/app/security/`、`app/pipeline.py`、`app/dlp.py`、`app/streaming.py` |
| 租户与身份 | 组织/成员/角色隔离、OIDC SSO（PKCE + JIT）、控制台 JWT、托管 API Key（创建/轮换/吊销/过期/最后使用）、审批 | `app/controls/`、`app/tenancy.py`、`app/sso.py`、`app/routers/orgs.py` |
| 配额与成本 | 数据面按 Key/组织限流（Redis 可选共享）、`usage_records` 记账、`GET /api/v1/usage/summary` 聚合与 CSV 导出、未定价记 NULL；`budget_policies` 按组织/密钥/模型限制日/月 token 与金额（软阈值告警、硬阈值 402 + 审计/指标，检查顺序在安全检测之前） | `app/rate_limits.py`、`app/usage.py`、`app/budgets.py`、`app/routers/usage.py`、`app/routers/budgets.py` |
| 检测数据闭环 | `Monitored` 灰带事件 → 控制台灰带队列筛选 → 快捷标注 + 备注 → JSONL 导出（API + CLI 同源）→ `tools/corpus_gate.py` 语言/范围消融与基准门禁（回归阻断）；`GET /api/v1/greyband/stats` 与 `shadow_agent_greyband_*` 漂移指标；不改线上阈值/权重 | `app/greyband.py`、`app/routers/greyband.py`、`tools/export_greyband_candidates.py`、`tools/corpus_gate.py`、`frontend/src/app/views/greyband-view.tsx`、`docs/greyband-flywheel-sop.md` |
| 数据层 | SQLite 默认；PostgreSQL 16 一等支持（psycopg v3、URL 规范化、compose 叠加、CI 全量套件）；Alembic 迁移 | `backend/database.py`、`docker-compose.postgres.yml`、`alembic/` |
| 可观测性 | Prometheus `/metrics`（请求/延迟/限流/池/usage/远程兜底）、SSE 实时事件、Webhook 告警、管理审计 | `app/metrics.py`、`app/events.py`、`app/alerts.py` |
| 控制台 | 16 个视图：总览、运行状态、网关、日志、审批、灰带标注、策略、自定义规则、密钥中心、组织、用量与成本、预算与配额、设置、帮助、SOC 大屏等，双主题 + 移动布局 | `frontend/src/app/views/` |
| SDK | Python（同步/异步）与 TypeScript/Node（零运行时依赖，ESM+CJS，lint/typecheck/build/test） | `sdk/python/`、`sdk/typescript/` |
| 质量门禁 | 789 条后端测试（SQLite/PostgreSQL 16 共用套件，6 skipped）、Redis 共享状态 job、ruff、mypy（25 个核心模块）、前端构建/单测（137 条）、TS SDK（含 pack/安装/类型 smoke）、Python SDK 打包与安装 smoke、发布流水线守卫、依赖审计、镜像 smoke、手动 perf-gate | `.github/workflows/ci.yml`、`.github/workflows/release.yml`、`backend/pyproject.toml` |

### 1.2 结构性短板（路线图的出发点）

| 短板 | 现状/位置 | 影响 |
| --- | --- | --- |
| 单进程假设 | Dockerfile 以单 worker 启动；SSE 事件总线（`app/events.py`）与告警分发器（`app/alerts.py`）是进程内实现；控制台 JWT 每次请求回查 DB 校验用户/成员状态 | 多副本时事件只在单个实例可见、告警可能重复、每请求额外 DB 读放大 |
| 启动期 DDL | 容器先 `alembic upgrade head`，随后 `main.py` 导入时仍执行 `init_database()`（`create_all` + 轻量迁移） | 多 worker/多副本并发启动会竞争 DDL；生产迁移与运行时 schema 管理存在两套入口 |
| ~~预算只有「报表」~~（A3 已收口） | 已新增 `budget_policies`、请求管线预算检查（认证→限流→预算→安全→上游）、软/硬阈值、402 错误与审计/指标/Webhook、控制台预算页 | 已解决；剩余为上游账单对账（C 阶段） |
| ~~灰带只有 API/CLI~~（A4 已收口） | 控制台已有「灰带标注」队列/漂移面板/快捷标注/JSONL 导出/跳转日志；`corpus_gate.py` 自动跑语言与范围消融、更新基准并阻断回归；SOP 见 `docs/greyband-flywheel-sop.md` | 已解决 |
| ~~计费/成本无 UI~~（A3 已收口） | 控制台已有「用量与成本」（时间窗口、按模型/密钥/组织、未定价提示、CSV 导出）与「预算与配额」（预算配置 + 实时用量条） | 已解决 |
| ~~发布工程未收口~~（A5 已收口） | SDK 打包/安装 smoke、tag 触发发布流水线（PyPI/npm 受控发布、镜像 SBOM/cosign 签名、CHANGELOG 生成 Release 说明）、基础镜像摘要固定与 `docs/releasing.md` 已就绪 | 已解决；真实发包需配置受保护 environment 与凭据 |
| 质量门禁未全覆盖 | mypy 只覆盖 25 个核心模块；无覆盖率阈值；OpenAPI 无快照测试；两个兼容垫片 `security_engine.py` / `security_controls.py` 仍在 | 重构回归风险集中在未覆盖区域；垫片增加心智负担 |
| Agent 运行时盲区 | 只有 `/tools/authorize` + 审批 + 一次性执行绑定，没有真正的受控执行/沙箱；没有 MCP 代理；没有会话级污点追踪 | 间接注入（工具返回/RAG 文档驱动工具调用）只能按单请求检测，链路不可回溯 |
| 身份/合规缺口 | 只有 OIDC，无 SAML 2.0 / SCIM；RBAC 角色较粗（无只读审计员等）；无 SIEM 导出或 WORM 审计；合规文档有但缺认证推进 | 中大型企业与受监管客户的门槛 |
| 协议/模态覆盖 | 文本为主；无多模态 DLP；无 Realtime/Embeddings/Batch 等协议；无多上游路由/负载均衡 | 多模态 Agent 与多供应商场景无法完整纳管 |
| 检测升级的已知边界 | 嵌入层（基准路线图第 9 项）已评估但**明确暂不启动**；词袋模型对屈折变体/孤立句式存在结构性盲区；远程 LLM 兜底已实现但默认关闭（`app/remote_fallback.py`） | 需要以灰带数据作为「是否启动升级」的证据来源 |

---

## 2. 定位与北极星指标

### 2.1 产品定位

**LLM / Agent 流量的策略执行点（PDP + PEP）**：位于应用与模型供应商之间，做
「检测 → 策略决策 → 工具治理 → 响应脱敏 → 审计」的全链路控制；不绑定单一模型厂商，
不假设流量一定经过某个 SDK。

- 对开发者：OpenAI / Anthropic 原生兼容，改 `base_url` 即可接入；
- 对安全团队：策略、审批、审计、告警、灰带标注闭环；
- 对运维/财务：配额、预算、用量成本、可观测性；
- 对 Agent：工具调用治理、间接注入防护、MCP/会话级控制（阶段 B 的主战场）。

### 2.2 北极星与护栏指标

| 维度 | 指标 | 说明 | 当前基线 |
| --- | --- | --- | --- |
| 安全有效性 | 留出集 fused 精确率 / 召回 | 以公开基准文档为准，改动含检测逻辑必须同步更新 | 精确率 96.3% / 召回 78.8%；中文精确率 100% / 召回 94.1% |
| 安全护栏 | 已知硬阻断误报数 | 缺陷台账归零，新增必须登记或修复 | 以 `docs/benchmarks/injection-detection.md` 台账为准 |
| 数据飞轮 | 灰带样本标注 → 回归 → 发布周期 | 标注可在控制台完成；每次语料更新由 `tools/corpus_gate.py` 自动跑语言/范围消融与基准更新，回归即阻断 | 控制台标注 + `corpus_gate.py` 门禁（基线快照已提交） |
| 性能 | 网关检测开销 p95、`perf_gate` 判据 | 相对判据：无 5xx、阻断路径不显著劣化放行路径、池饥饿=0 | 以 `perf_gate.py` 为准；PG/多 worker 需重测连接池 |
| 可靠性 | 多实例行为一致性、备份恢复演练通过 | 限流/锁定/事件/告警跨实例生效；PG 可从备份恢复并核对 | 单实例基线 |
| 工程质量 | SQLite + PG + Redis 测试全绿、ruff/mypy/兼容闸门/镜像 smoke | 每批改动统一跑 | 755 passed、6 skipped（SQLite/PG16 双库）；ruff/mypy 通过 |
| 接入体验 | 镜像启动 → 首个受保护请求步骤数、SDK 安装方式 | SDK 元数据与打包/安装 smoke 已就绪（目标一条 `pip install shadowagent` / `npm install shadowagent`）；首次真实发布按 `docs/releasing.md` 配置受控环境 | 见 quickstart |

---

## 3. 规划原则

1. **安全默认（secure by default）**：新增能力默认收敛（如未知工具默认拒绝、远程兜底默认关闭），
   任何削弱必须显式开关 + 文档 + 测试。
2. **证据驱动**：检测逻辑、阈值、词表不凭直觉改动；每项检测变更配基准数字与回归测试；
   已否决方案保留证据，不反复争论。
3. **兼容优先**：OpenAI / Anthropic 线协议按厂商规范实现，错误信封与流式事件进 compat 闸门；
   破坏性变更走版本与弃用周期。
4. **单向门先做**：数据模型、多租户边界、身份模型、审计格式、迁移入口是单向门，优先做对；
   页面、集成、锦上添花的功能后做。
5. **可运营才算上线**：任何功能必须回答「怎么观测、怎么备份、怎么灰度、怎么回滚、怎么扩容」。
6. **不破坏零第三方 ML 依赖红线**：默认镜像不引入重模型；重方案只能作为可选 sidecar 或外置服务。

---

## 4. 阶段 A：生产化与运营闭环（近期优先）

> 目标：把当前能力收口成「可托管运营的生产网关」。这一阶段不追新协议、不换检测模型，
> 重点是把已有的多实例、数据库、预算、灰带、发布、质量六件事做扎实。

### A1. 多 worker / 高可用收口（P0，已完成 2026-12-31）

> **落地**：`app/shared_state.py`（统一 Redis 客户端）、`app/events.py`（Redis Pub/Sub 跨实例 SSE，
> 按 origin 去重）、`app/alerts.py`（共享队列 `BLPOP` + `SET NX EX` 幂等）、`app/readiness.py` + `/ready`、
> `database.startup_bootstrap_lock()`（PG advisory lock）、`SHADOW_AGENT_WORKERS` + `docker-compose.ha.yml`、
> `tools/ha_smoke.py`、CI `backend-ha-smoke` 与 `test_multi_instance.py`。
> 验收证据：双实例 + PG16 + Redis 演练全部通过（ready、共享登录锁定、共享限流、跨实例 SSE、告警恰好一次、
> 杀掉 B 后 A 正常）；`perf_gate` 在 PG + 2 worker 下 7 项判据全通过，基线数字写入 `backend/README.md`。
> JWT 校验保持每请求回查数据库（即时吊销跨实例一致），未引入短 TTL 缓存。

**为什么现在**：单实例是当前最大的部署限制；Redis 已支持限流与登录节流共享，但事件/告警仍为进程内。

**关键工作**
- 状态外置：SSE 事件总线改为可选的 Redis Pub/Sub（或 PG LISTEN/NOTIFY）广播，无共享后端时保持
  单实例内存实现（行为与现在一致）；告警分发加分布式锁或幂等键，避免多副本重复投递。
- 控制台 JWT 校验：当前每次请求回查 `ConsoleUser`/`OrganizationMembership` 保证停用即时生效，
  评估在保持「立即生效」前提下的短 TTL 缓存/版本号失效策略，降低每请求 DB 读。
- 运行模型：明确 `SHADOW_AGENT_WORKERS` 或 Gunicorn/Uvicorn 多 worker 启动方式；
  liveness/readiness 拆分（`/health` 保持兼容，新增 `/ready` 检查 DB/Redis 连通与迁移版本）。
- 压测与文档：PG + 多 worker 下复测连接池峰值（不要照抄 20+40），更新 `database._pool_kwargs` 指引与
  `docs/launch-checklist.md`。

**验收标准**
- 两实例 + Redis + PostgreSQL 场景：限流与登录锁定跨实例生效；同一事件在任一实例的 SSE 订阅者可见；
  告警只投递一次；杀掉一个实例无 5xx（负载均衡健康检查摘除）。
- 无 Redis 时回退内存模式，单实例测试与行为不变，`test_shared_state.py` 覆盖双后端。
- `perf_gate` 在 PG + 两 worker 下记录一组基线数字并写入文档。

### A2. 数据库生产化（P0，已完成 2026-12-31）

> **落地**：`SHADOW_AGENT_RUNTIME_DDL`（`auto` 下 PostgreSQL 仅校验 Alembic head、运行期零 DDL；
> `verify_database_schema()` fail-fast）、SQLite/PostgreSQL 迁移 `upgrade → check → downgrade base → upgrade`
> 回滚测试与 CI、`tools/pg_backup_restore.py`（backup/restore/verify/drill，支持 docker 客户端工具）、
> PostgreSQL CI job 的备份恢复演练、保留期清理按时间戳索引取批 + 索引/批量测试；
> `tests/test_db_production.py` 覆盖 verify 模式拒绝未迁移/落后库与 SQLite 自初始化。
> 验收证据：本地 PostgreSQL 16 容器上迁移回滚往返通过；`pg_backup_restore.py drill` 完成备份 → 创建隔离目标库 →
> 恢复 → 核对表集合/版本/行数/组织与策略业务键并输出 `PG RESTORE DRILL OK`；文档与 `launch-checklist` 更新。

**为什么现在**：PG 16 已通过全量测试，但运行时仍「启动即 create_all + 轻量迁移」；
多副本并发启动存在 DDL 竞争风险，备份恢复也仍是 SQLite 工具。

**关键工作**
- 收敛迁移入口：生产模式（显式开关或检测到 PG）只信任 Alembic，`init_database()` 的
  `create_all`/轻量迁移仅保留给开发/测试 SQLite；补齐迁移回滚测试（`downgrade` 路径至少覆盖关键版本）。
- 把 PostgreSQL 的启动顺序定为：`alembic upgrade head` → 启动服务；多 worker 只允许单个迁移执行者
  （容器入口已串行执行，需确保 `main.py` 不再二次 DDL）。
- 备份与恢复演练：编写 PG `pg_dump`/`pg_restore`（或 `pgBackRest` 最小方案）操作文档与演练脚本，
  覆盖「备份 → 隔离实例恢复 → 核对组织/策略/审计/用量 → 切换」。
- 连接池、慢查询、索引：提供 `pg_stat_statements` 观测建议；为审计/用量/拦截日志的保留期清理加批量删除与索引核对。
- Alembic 与模型一致性：`alembic check` 已在 SQLite/PG CI 中阻断，保持。

**验收标准**
- 全新 PostgreSQL 仅靠 `alembic upgrade head` 启动服务，不依赖 `create_all`；`alembic check` 无漂移。
- 迁移降级/回滚路径有测试；备份恢复演练有可复跑脚本或清单；`docs/launch-checklist.md` 更新。
- 多 worker 启动日志无 DDL 竞争错误。

### A3. 预算与配额治理（P0，已完成 2026-12-31）

> **落地**：`budget_policies` 表与 Alembic 迁移 `b4c5d6e7f8a9`（按组织 / API Key / 模型可选匹配，日/月周期，
> `token_limit` 与 `cost_limit_usd` 至少一项，`soft_threshold_percent` 默认 80），`usage_records` 增加
> `(org_id, created_at)` / `(api_key_id, created_at)` 复合索引；`app/budgets.py` 在请求管线固定顺序
> 认证 → 速率限流 → 预算检查 → 安全检测 → 上游中执行，硬阈值在安全检测前返回 HTTP 402
> （`error=budget_exceeded`、`dimension=budget`、`limit_dimension=tokens|cost_usd`、`Retry-After`；
> `/api/v1/messages` 走 Anthropic 错误信封），写 `AuditLog` + 指标；软阈值以
> `last_soft_alert_period` 原子条件更新认领，每预算每周期只生成一次 `AlertEvent` 与 Webhook
> `budget_threshold`（`alert_id=budget-soft:<id>:<period_key>` 幂等）；未定价模型金额记 NULL，只受 Token
> 上限约束；周期聚合经短 TTL 进程内缓存（`SHADOW_AGENT_BUDGET_CACHE_SECONDS`，默认 5s，`0` 关闭），
> `record_usage` 与预算 CRUD 失效本地缓存。新增 `/api/v1/budgets` CRUD（组织管理员强制本组织、平台共享行
> 只读、作用域不可变、写管理审计）与 `/api/v1/usage/export` CSV（同租户隔离、50,000 行上限、未定价留空）。
> 控制台新增「用量与成本」（时间窗口、按模型/密钥/组织、未定价提示、CSV 导出）与「预算与配额」（预算
> 配置、实时用量条、状态标签）视图；Prometheus 新增 `shadow_agent_budget_usage_ratio`、
> `shadow_agent_budget_rejected_total{dimension}`、`shadow_agent_budget_soft_alerts_total`。
> 验收证据：`tests/test_budgets.py` 12 条用例覆盖 CRUD/校验/审计、RBAC 与平台共享只读、租户隔离、
> 硬阈值 402（OpenAI/Responses/Anthropic 三种信封 + 先于安全检测 + 上游未调用）、金额阈值与未定价模型
> token-only、软阈值告警每周期一次 + Webhook 载荷、日/月周期切换、缓存失效、CSV 导出与指标；前端
> `budgets.test.ts` 18 条纯逻辑用例，`npm test`（128 条）/lint/build 通过；SQLite 与 PostgreSQL 16 全量
> 735 passed / 6 skipped，`alembic upgrade → check → downgrade base → upgrade → check` 双库通过，
> ruff/mypy（25 个核心模块）通过。最终一致边界已写入 `backend/README.md` 与 `docs/launch-checklist.md`：
> 用量在响应后记账且副本有 TTL 缓存，硬阈值可能被并发流量超额一次响应/TTL 窗口。

**为什么现在**：`usage_records` 已在记账，但没有预算与超限拒绝，成本治理只停留在事后查看。

**关键工作**
- 预算模型：按组织 / API Key / 模型配置周期（日/月）的 token 或金额上限、软阈值（告警）与硬阈值
  （拒绝）；超限返回明确错误码（与限流 429 区分，如 402/429 + `dimension=budget`）并写审计与指标。
- 检查顺序固化：认证 → 速率限流 → 预算检查 → 安全检测 → 上游转发；预算检查复用 usage 聚合，
  注意并发扣减与最终一致边界（先用 DB 聚合 + 短缓存，避免每次请求全表扫描）。
- 指标与告警：预算使用率 gauge、拒绝计数；超软阈值触发 Webhook 告警。
- 控制台：用量与成本页（按模型/密钥/组织、时间窗口、未定价请求提示）、预算配置页、CSV 导出。
- 计费语义：未配置单价继续记 NULL（不是 0）；预算按 token 与按金额两种维度可独立配置。

**验收标准**
- 单元 + 集成测试覆盖：软阈值告警、硬阈值拒绝、周期切换、多租户隔离、未定价模型只按 token 限额。
- 控制台可完成「看用量 → 设预算 → 触线告警/拒绝」全流程；无权限角色不可改预算。
- Prometheus 暴露预算使用与拒绝指标。

### A4. 灰带运营控制台 + 数据飞轮 SOP（P1，已完成 2026-12-31）

> **落地**：后端新增 `GET /api/v1/greyband/stats`（时间窗口内灰带率
> `monitored_events/model_responses`、`Monitored` 占拦截事件比例、标注分布与
> `benign_feedback`/`false_positive_rate` 误报回流、分数十档直方图、`by_language` /
> `by_layer` / `by_rule` 分布，租户可见性与 `/candidates` 一致）；候选行补充 `note` /
> `labeled_at`，JSONL 导出补充 `note` 且控制台与 CLI 共用 `build_export_record`；Prometheus
> 新增 `shadow_agent_greyband_events_total{layer,language}`、
> `shadow_agent_greyband_labels_total{label}`、`shadow_agent_greyband_rate` 与
> `shadow_agent_greyband_score_bucket/sum/count`，语义 monitor 与 DLP monitor 写入
> `Monitored` 事件、人工标注均接入计数。控制台新增「监控 → 灰带标注」视图：灰带率与分布面板，
> 时间/分数/语言/标注状态筛选队列，快捷 `attack`/`benign`/`unsure` 标注 + 备注，已标注/未标注
> 队列 JSONL 批量导出，以及跳转对应拦截日志（复用管理员鉴权与租户隔离）。数据飞轮新增
> `tools/corpus_gate.py` 与 `docs/benchmarks/semantic-baseline.json`：合入语料后自动运行语言覆盖
> 矩阵与字符 n-gram 范围消融（v3/v4）、对比留出集 `fused`/`ml` 精确率/召回率、探针天花板与误报
> 台账，任一回归打印 `REGRESSION:` 并以退出码 1 阻断且不更新基线/基准文档；通过时刷新基线并调用
> `tools/bench_semantic.py` 重生成 `docs/benchmarks/injection-detection.md`；操作清单与触发 B4
> 评估条件写入 `docs/greyband-flywheel-sop.md`。
> 验收证据：`tests/test_greyband.py` 新增统计窗口/分布/标注/误报率、租户隔离与指标用例（含真实
> monitor 模式请求写入计数）及 API/CLI JSONL 逐字段一致性断言；`tests/test_greyband_flywheel.py`
> 逐项验证 11 类回归阻断、提交基线对当前语料的等价性、`--check` 不写文件与 SOP 关键命令守护；前端
> `greyband.test.ts` 9 条纯逻辑用例，`npm test`（137 条）/lint/build 通过；全量 SQLite 与
> PostgreSQL 16 套件通过，ruff/mypy 通过。

**为什么现在**：灰带 API/CLI 已闭环，但只差「人」这一环；没有 UI 就没有持续的标注流量。

**关键工作**
- 控制台新增灰带队列页：筛选（时间/分数/语言/已标注）、快捷标注（attack/benign/unsure + 备注）、
  批量导出、跳到对应拦截日志；权限与租户隔离复用现有管理员鉴权。
- 数据飞轮 SOP：把「导出 → 人工复核 → 合入 `semantic_corpus.py` → 跑 `ablate_language_coverage.py --extra`
  → 跑 `ablate_ngram_scope.py` / `bench_semantic.py` → 更新基准文档 → 发布」写成操作清单与脚本入口。
- 漂移观测：按时间窗口统计灰带率、Monitored 分布（分数/语言/规则）、误报投诉回流；指标进 `/metrics`
  与基准文档周期复核。
- 已知未修漏检台账与灰带数据交叉：当同类漏检成批出现时触发第 B4 节评估。

**验收标准**
- 管理员无需 CLI 即可完成标注与导出；导出的 JSONL 与 CLI 一致。
- 每次语料合入自动跑语言/范围消融与基准更新，有回归则阻断。
- 控制台与 `/metrics` 可看到灰带率与分布。

### A5. 发布工程与供应链（P1，已完成 2026-12-31）

> **落地**：版本号单一来源扩展到 TypeScript SDK 与前端锁文件根条目（7 处，由
> `test_version_consistency.py` 与 `tools/release_notes.py` 双重守护）；`release_notes.py`
> 校验 CHANGELOG 结构/tag/版本号并从对应版本段生成 GitHub Release 说明；Python SDK 补齐
> PyPI 元数据与 `sdk/python/README.md`，`tools/sdk_pack_smoke.py` 校验 wheel/sdist 并在隔离
> venv（或 `--offline` 目标目录）安装后跑同步/异步客户端 smoke；TypeScript SDK 补齐 npm 元数据
> 与 `scripts/verify-pack.mjs`（`npm pack` → 临时消费项目安装 → ESM/CJS/types + HTTP smoke）。
> 新增 tag 触发的 `.github/workflows/release.yml`：`validate` 版本/tag/CHANGELOG 守卫 →
> Python/TS SDK 构建与安装 smoke → 受保护 environment + OIDC Trusted Publishing 的
> TestPyPI/PyPI 与 npm `NPM_TOKEN` + provenance 受控发布 → GHCR backend/frontend 镜像
> buildx SBOM/provenance attestation、syft SPDX SBOM、cosign keyless 签名/attestation/校验 →
> 由 CHANGELOG 生成说明并附带 SDK 包与 SBOM 的 GitHub Release；手动 `workflow_dispatch`
> 默认 `dry-run`，tag 目标可由 `RELEASE_PUBLISH_TARGET` 控制。CI 新增 `python-sdk-package`
> job，TypeScript job 增加 `pack:smoke` 与 `npm publish --dry-run`；基础镜像全部固定多架构摘要
> （`python:3.12-slim`、`node:22-alpine`、`postgres:16-alpine`、`redis:7-alpine`，覆盖
> Dockerfile、compose 与 CI service）；新增 `.github/release.yml` 分类模板与 `docs/releasing.md`
> （发版步骤、受控发布配置、cosign/SBOM 校验、`docker compose` 备份/一键升级/回滚）。
> 验收证据：`tests/test_release_engineering.py` 覆盖版本/CHANGELOG/tag 校验、Release 说明生成、
> SDK 元数据与导出、镜像摘要固定、CI/Release 流水线与升级文档守护；本地实跑 `python -m build`
> + `twine check --strict` + `tools/sdk_pack_smoke.py`（隔离 venv 与 `--offline` 双模式）通过，
> TS SDK `lint/typecheck/build/test`、`npm run pack:smoke` 与 `npm publish --dry-run` 通过；
> 全量 SQLite 套件、ruff/mypy 与前端检查通过。

**关键工作**
- SDK 发包：Python SDK 上 PyPI（先 TestPyPI / dry-run 校验）、TypeScript SDK 上 npm（含 exports/types 验证）；
  CI 增加 `pack`/`publish --dry-run` 校验与 tag 触发发布。
- 镜像与供应链：镜像 SBOM（如 `docker buildx` attestation / syft）、镜像签名（cosign）、固定基础镜像摘要；
  `dependency-audit` 保持阻断。
- 发布流程：沿用版本号单一来源规则（`test_version_consistency.py` 守护），补 GitHub Release 模板与
  CHANGELOG 自动校验；提供 `docker compose` 一键升级说明。
- 文档站化（可选）：把 `docs/` + 基准报告 + API 参考统一入口，减少 Markdown 间跳转成本。

**验收标准**
- 打 tag 可在流水线完成 SDK 构建/检查/（受控）发布与镜像签名；安装 `pip install`/`npm install` 的包可跑通 smoke。
- Release 说明由 CHANGELOG 生成且与版本号一致。

### A6. 质量门禁升级（P1）

**关键工作**
- mypy 扩大覆盖面：从 25 个核心模块逐步扩到 `app/` 全量与 `main.py`，对遗留模块用 `follow_imports=silent`
  或逐模块白名单渐进；每次新改模块必须纳入。
- 覆盖率：接入 `pytest-cov`，先记录基线再设只升不降的门槛（重点覆盖安全决策、认证、限流、计费路径）。
- 契约测试：OpenAPI schema 快照（`/openapi.json` 开启时的结构）与错误信封快照；新增端点必须更新快照。
- 兼容垫片退役：制定 `security_engine.py` / `security_controls.py` 两个 `sys.modules` 垫片的移除计划
  （先迁移外部/内部调用与测试 monkeypatch 目标，再发版声明弃用）。
- 前端 e2e：在现有浏览器 smoke 基础上补关键路径（登录 → 建 Key → 网关调用 → 日志查看 → 灰带标注）。

**验收标准**
- CI 中 mypy 覆盖 `app/`；覆盖率门槛生效且只升不降；OpenAPI 快照失败会阻断。
- 垫片移除有明确的迁移记录与最终删除提交。

---

## 5. 阶段 B：Agent 安全纵深（中期）

> 目标：从「模型请求的安全检查点」扩展为「Agent 运行时的安全控制面」。
> 这是 ShadowAgent 相对通用 LLM 网关的差异化护城河。

### B1. MCP 安全网关（P0，阶段 B 的入口）

**为什么现在**：Agent 生态正在向 MCP（Model Context Protocol）收敛；工具描述投毒、
工具返回结果注入、越权工具调用是现有 HTTP 网关覆盖不到的新攻击面。

**关键工作**
- MCP 代理：支持主流传输（stdio / Streamable HTTP / SSE），转发 JSON-RPC，
  记录 tools/resources/prompts 清单与调用链；支持按组织配置服务器 allowlist 与凭据注入。
- 内容安全：对工具描述（tool poisoning）、资源内容、`tools/call` 结果复用注入检测 + DLP；
  对 `tools/call` 参数复用现有工具策略/行为风险/审批与一次性执行绑定语义。
- 审计与回放：MCP 调用进入统一 intercept/audit 体系，request_id/session 可串联；
  提供恶意 MCP 工具箱作为回归用例（描述投毒、结果注入、参数外泄、越权读文件）。
- 控制台：MCP 服务器列表、健康状态、命中告警、策略开关。

**验收标准**
- 可用主流 MCP 客户端通过 ShadowAgent 代理连接示例服务器；恶意描述/结果/参数用例集全部按策略阻断或留痕。
- 与 OpenAI/Anthropic 入口共享同一套工具策略、审计、指标；测试与基准进入 CI。

### B2. 会话级上下文与间接注入污点追踪（P1）

**为什么现在**：单请求检测看不到「RAG 文档/工具返回 → 模型 → 工具调用」的间接注入链路。

**关键工作**
- 会话模型：引入可选 `session_id` / `trace_id`（请求头或请求体约定，不破坏 OpenAI/Anthropic 兼容），
  串联多轮消息、工具调用、工具结果与审批记录，落库或在审计中可关联。
- 污点传播：标记不可信来源（`external_context`、RAG 注入片段、工具返回、MCP 资源），
  当不可信文本出现在驱动后续工具调用的上下文中时提高风险权重或触发审批；延续「只判风险不误伤正常业务」的原则。
- 检测：长上下文夹带（context smuggling）、多轮渐进式越权、工具结果里的指令执行；
  新增对应的回放用例与基准集。
- 控制台：按会话查看时间线（请求 → 决策 → 工具 → 审批 → 响应脱敏）。

**验收标准**
- 构造「文档/工具结果中藏指令 → 诱导工具调用 → 外泄」的多轮攻击回放：能定位到污点来源并阻断/要求审批，
  审计给出证据链。
- 正常多轮业务不新增误报；延迟预算内。

### B3. 工具执行治理与沙箱（P1）

**为什么现在**：当前只做「是否允许调用」的授权与审批，真正执行仍在应用侧；高风险工具缺少受控执行环境。

**关键工作**
- 在授权/审批之外提供可选受控执行代理：工具白名单、参数 schema 校验、超时/资源限制、文件与网络隔离
  （容器或受限子进程），执行结果经 DLP 后返回。
- 审批体验：控制台审批列表展示完整上下文与风险证据；支持批量/多级审批与职责分离；
  执行令牌一次性消费的状态可视化（已有 `execution_binding` 基础）。
- 工具风险分级与默认策略模板（只读/写/执行/网络）。
- 审计：执行前后证据、退出码、截断输出摘要，全部关联 request_id。

**验收标准**
- 高风险工具默认不可直接执行；「授权 → 审批 → 一次性执行 → 结果脱敏 → 审计」E2E 通过；
  越权/重放令牌被拒；沙箱逃逸类负向测试有覆盖。

### B4. 检测能力升级（条件触发，P2，不预设必须替换）

**原则**：词袋模型继续作为默认零依赖引擎；只有满足触发条件才启动升级，且不破坏默认镜像的零重依赖红线。

**触发条件（证据门槛）**
- 灰带样本与线上投诉显示同类漏检成批出现（如特定语言屈折变体、孤立句式、特定领域行话）；
- 补语料/扩动词表出现明显负迁移（跨语言召回下降、误报上升），且已记录在案；
- 或远程 LLM 兜底的成本/延迟/隐私边界准备就绪，可作为灰带专用可选通道。

**可选路径**
- 离线/可选 sidecar：小型嵌入模型（如多语言 sentence embedding）作为独立服务或可选依赖，
  先做离线评估（留出集 + 外部探针 + 延迟/体积），满足「精确率不降、召回显著提升、延迟预算内」才允许接入；
- 远程 LLM 仲裁（已有默认关闭的 `app/remote_fallback.py`）：补成本计量、失败降级、数据外发边界与审计；
- 语料与基准：多语言、间接注入、工具参数注入、长上下文夹带样本版本化；灰带回流常态化。

**验收标准**
- 任何替换方案附完整消融数据、失败案例、延迟与依赖成本；默认行为保持零重依赖，可通过配置启用/关闭。

### B5. 策略引擎升级（P1）

**关键工作**
- 策略 DSL / YAML：把黑名单正则、工具策略、行为规则、DLP 规则、预算组合成可版本化策略包；
  组织级模板与 OWASP LLM Top 10 映射（注入、敏感信息泄露、过度代理等）。
- 治理流程：策略 dry-run / shadow 模式（只留痕不阻断）与历史回放对比；变更 diff、审批、回滚。
- 规则包市场雏形：内置模板 + 导入导出（签名校验）；租户可覆盖平台默认（延续现有 org_id 覆盖语义）。

**验收标准**
- 策略变更可预演、可回滚、有 diff；模板一键启用且测试覆盖；shadow 模式不改变真实决策只增审计。

### B6. 多模态与协议扩展（P2，按需求触发）

- 多模态 DLP：图片 OCR/元数据、PDF 文本提取、音频转写后的敏感信息与注入扫描（先做可选处理管道）。
- 协议：按真实客户需求扩展（如 OpenAI Realtime/Embeddings/Batch、Gemini 兼容等），每个协议必须进入
  `tools/check_*_compat.py` 闸门与错误信封测试。
- 上游路由：多上游/多模型路由（按租户/密钥/模型名）、故障切换与统一计费口径。

**验收标准**
- 每个新增协议有兼容闸门与回归；多模态检出有基准与误报评估；路由策略可观测、可回滚。

---

## 6. 阶段 C：平台化与生态（长期）

> 目标：把自托管工具升级为可规模化交付的平台与商业产品。以下项目均以阶段 A/B 的完成为前提。

### C1. 云托管控制面 / 多租户 SaaS（可选商业线）
- 控制面与数据面分离：集中策略分发、租户自助、跨区域数据驻留（region pinning）、用量计费与账单。
- 数据面可独立私有化部署，控制面可托管；审计与密钥隔离边界写进威胁模型。

### C2. 企业身份、权限与合规
- SAML 2.0、SCIM 自动开通/回收、团队与细粒度 RBAC（只读审计员、策略管理员、审批人、计费管理员）。
- 审计导出：SIEM 转发（Splunk/Elastic/Sentinel）、WORM/对象存储归档、批量导出与保留期策略。
- 合规：GDPR/等保文档已备；推进可审计的 SOC 2 / ISO 27001 就绪清单与第三方渗透测试复盘。

### C3. Kubernetes Operator / Helm 交付
- Helm Chart + Operator：高可用、HPA、PDB、NetworkPolicy、Secret Manager 集成、灰度/金丝雀发布，
  以及迁移 Job 的并发控制（与 A2 衔接）。

### C4. 生态与集成
- 框架/SDK 适配：LangChain、LlamaIndex、Vercel AI SDK、LiteLLM 等接入示例；
  更多语言 SDK（如 Go/Java）按需求评估。
- 协作与工单：Slack/飞书审批与告警卡片、Webhook 事件订阅、插件市场（检测器/连接器/策略包）。

### C5. 开放检测基准与社区
- 定期公开第三方 red-team 结果与基准更新；开源规则包；安全披露与致谢机制（已有 SECURITY.md）。

---

## 7. 跨阶段工作流

| 工作流 | 做法 | 产物/门禁 |
| --- | --- | --- |
| 检测数据飞轮 | 灰带采集 → 控制台标注 → 语料合入 → `ablate_language_coverage.py --extra` / `ablate_ngram_scope.py` → `bench_semantic.py` 更新基准 → 发布 | 基准文档数字实时化；回归自动阻断；灰带率/漏检台账复盘 |
| 可观测性 | 统一 `request_id`，逐步接入 OpenTelemetry trace（网关检测 → 上游 → 工具），结构化日志，Grafana 面板与 SLO 告警 | 新增能力必须带指标 + 告警 + 面板说明 |
| 安全左移 | 每个新入口/新执行面先写威胁模型片段（信任边界/资产/滥用），安全负向测试与功能测试同批提交 | PR 模板含安全影响与回滚说明 |
| 发布与兼容 | 语义化版本 + 兼容矩阵 + 弃用政策；compat 闸门在 CI 阻断；镜像与 SDK 发包走同一版本号 | `test_version_consistency.py`、`check_*_compat.py`、release workflow |
| 文档与基准 | 改动影响面同步 README / backend README / launch-checklist / CHANGELOG / 基准文档；否决方案写清证据 | 与代码同 PR 提交 |

---

## 8. 优先级与依赖

| 优先级 | 项 | 价值 | 前置依赖 | 主要风险 |
| --- | --- | --- | --- | --- |
| P0 | A1 多 worker / HA | 解除单实例上限，所有平台化的地基 | Redis（已有可选路径）、PG | 跨实例一致性、每请求 DB 校验开销 |
| P0 | A2 数据库生产化 | 安全扩容、迁移可控、可备份恢复 | A1 部分并行 | 生产旧库迁移兼容、回滚风险 |
| P0 | A3 预算与配额 | 成本治理、可售卖配额 | `usage_records`（已完成） | 并发扣减、性能（不能每请求全表聚合） |
| P1 | A4 灰带运营 UI + SOP | 让数据飞轮真正转起来 | 现有 greyband API、控制台鉴权 | 标注质量、隐私（文本脱敏口径） |
| P1 | A5 发布工程 | 外部可采用、供应链可信 | 版本号规范 | 发包凭据与回滚、镜像体积 |
| P1 | A6 质量门禁 | 降低重构风险，支撑后续大改 | 现有 ruff/mypy | 历史模块类型补齐工作量 |
| P0（阶段 B） | B1 MCP 安全网关 | 抓住 Agent 工具生态新攻击面，差异化最强 | A1/A2 稳定运行、工具策略/审批体系 | MCP 规范演进、传输兼容性、性能 |
| P1 | B2 会话污点追踪 | 间接注入从「单点」变「链路」 | B1 或统一 session/trace 模型 | 误报控制、存储与查询成本 |
| P1 | B3 工具执行沙箱 | 高风险工具真正受控 | 审批/执行绑定（已有） | 沙箱隔离/跨平台复杂度 |
| P1 | B5 策略 DSL 与模板 | 让安全团队自助治理 | 策略/规则模型收敛 | DSL 设计过度、向后兼容 |
| P2 | B4 检测升级 | 提升召回上限 | 灰带数据达到触发条件 | 依赖/延迟/隐私，**默认不启动** |
| P2 | B6 多模态/协议扩展 | 扩大覆盖面 | 需求验证 + 兼容闸门 | 范围蔓延、各供应商差异 |
| P2（阶段 C） | C1–C5 平台化/企业/生态 | 商业化与规模化 | 阶段 A/B 完成、真实客户反馈 | 过早投入、认证周期、运维成本 |

---

## 9. 明确不做与暂缓（附重启条件）

1. **不急于上嵌入模型 / 换检测架构**：按 `docs/benchmarks/injection-detection.md` 路线图第 9 项，
   必须出现「同类漏检成批出现且补语料出现明显负迁移」的实证信号、且方案满足延迟/依赖预算才启动；
   默认镜像保持零第三方 ML 依赖。
2. **不做无证据的词表/规则扩张**：历史上扩动词表、加正则多次被实测否决（误伤普通开发问句）；
   每次调整必须附基准数字与回归测试。
3. **不追求协议「全克隆」**：只按真实需求 + compat 闸门增量支持；不为未验证的协议提前堆兼容层。
4. **不在默认镜像引入重依赖**：向量模型、OCR、沙箱等一律可选扩展/独立服务/sidecar。
5. **暂不做自研计费与多区域 SaaS**：先有准确的 usage + 预算数据，再谈账单与区域化（属于 C 阶段）。
6. **不为了指标数字牺牲口径**：测试数量只作参考，以行为回归、基准、压测、门禁与可运营性为准。

---

## 10. 下一批可执行任务包（建议直接作为提示词主题）

沿用「一次一个任务包 → 验收通过再进下一个」的节奏；每个任务包建议都要求：
改动 + 测试 + 文档 + CHANGELOG + 全量门禁（ruff / mypy / pytest SQLite+PG+Redis / 兼容闸门 / 前端或 SDK 对应检查）。

| # | 任务主题 | 交付物 | 验收要点 |
| --- | --- | --- | --- |
| 1 | ~~**多 worker / HA 状态外置**（A1）~~ 已完成 2026-12-31 | SSE 事件广播共享后端（Redis/PG 可选，默认内存）、告警分布式去重/锁、`/ready`、worker 启动方式、PG 多 worker 压测记录 | 双实例演练：锁跨实例、事件跨实例、告警一次、摘实例无 5xx；无 Redis 回退不变 |
| 2 | ~~**PostgreSQL 生产化**（A2）~~ 已完成 2026-12-31 | 生产模式 Alembic-only 迁移入口、降级测试、PG 备份恢复演练脚本/文档、连接池复测指南 | 全新 PG 仅靠 Alembic 启动；`alembic check` 双库通过；恢复演练可复跑 |
| 3 | ~~**预算与配额治理**（A3）~~ 已完成 2026-12-31 | 预算模型/迁移、检查顺序接入、超限错误码与审计/指标/告警、用量成本 + 预算控制台页 | 软/硬阈值、周期切换、租户隔离、未定价模型测试；控制台全流程可用 |
| 4 | ~~**灰带运营控制台 + 飞轮 SOP**（A4）~~ 已完成 2026-12-31 | 灰带队列/标注页、导出、漂移指标、SOP 清单与脚本入口 | 无 CLI 完成标注导出；语料回流自动跑消融/基准门禁 |
| 5 | ~~**发布工程与供应链**（A5）~~ 已完成 2026-12-31 | PyPI/npm 打包发布 dry-run + tag 发布 workflow、镜像 SBOM/签名、Release 模板 | 包可安装 smoke 通过；镜像签名/SBOM 产出；版本一致性守护通过 |
| 6 | **质量门禁升级**（A6） | mypy 扩到 `app/` 全量、覆盖率门槛、OpenAPI/错误信封快照、垫片退役计划 | CI 新增门禁生效且稳定；新端点必须更新快照 |
| 7 | **MCP 安全网关 MVP**（B1） | MCP 代理（stdio/HTTP）+ tools/resources/prompts 审计 + 描述/结果注入扫描 + 复用工具策略/审批 + 恶意 MCP 用例集 | 恶意样本按策略阻断/留痕；统一审计指标；CI 用例集 |
| 8 | **会话级 trace / 间接注入污点追踪 MVP**（B2） | 可选 `session_id`/`trace_id` 串联、污点来源标记、间接注入回放用例、控制台会话时间线（可分期） | 多轮间接注入攻击可定位来源并阻断/审批；正常业务零新增误报；全量门禁通过 |

> 执行建议：先做 1、2（互为依赖，完成即达成阶段 A 的扩容地基），再做 3、4（直接产生运营价值），
> 随后 5、6 收口工程化，最后启动 7（阶段 B 入口）与 8。每项完成后回填本文件的完成状态与基准数据。

---

## 11. 治理与复盘

- **每批任务**：按「验收标准逐项验证 → 全量门禁 → CHANGELOG 记录 → 更新路线图勾选/数字」收尾；
  不通过不进下一项。
- **阶段评审**：对照第 0 节 Exit Criteria 评审是否可以进入下一阶段；未达条件时优先补短板而不是开新战线。
- **决策留痕**：重大架构/检测取舍写 ADR 或基准文档；被否决方案保留实测数据与结论，避免反复拉扯。
- **路线图维护**：所有已完成项在本文对应条目标注并链接到实现/基准；新想法进入第 8 节表并明确优先级与触发条件。

---

*本文件随项目演进更新；最近一次重大基线更新：2026-12-31（A1–A5 与 8 项改进落地，SQLite/PostgreSQL 16 双库全量测试通过）。*
