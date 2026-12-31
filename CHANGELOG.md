# Changelog

本项目所有值得记录的变更都写在这里。

格式参考 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

> **发版说明**
>
> `0.3.0` 是本项目**第一个打 tag 的版本**（此前 26 个提交没有 tag，完整历史见 `git log`）；
> `0.4.0` 是第二个，收口了「依赖公告清零 + 上游韧性」两条改动。
> 版本号已统一为**单一来源的七处同步**（`backend/main.py`、`sdk/python/pyproject.toml`、
> `sdk/python/shadowagent/__init__.py`、`sdk/typescript/package.json`、`frontend/package.json`，以及
> `frontend/package-lock.json` 的**顶层 version** 与 `packages[""].version`）——
> npm 不会回写锁文件版本，失配会让 `npm ci` 直接拒绝安装。
> ⚠️ 锁文件里**同名依赖**的 `version` 字段（例如 `yocto-queue` 也是 `0.1.0`）**不能动**，
> 用 `"name": "frontend"` 锚点定位顶层那一处。
> 七处是否一致由 `backend/tests/test_version_consistency.py` 与 `backend/tools/release_notes.py`
> 双重守护 —— 任一漂移即测试失败。
>
> **发版步骤**：改七处版本号 → 把 `## [Unreleased]` 段改名为 `## [x.y.z] - YYYY-MM-DD` 并补一个空的
> `[Unreleased]`（测试要求它始终存在）→ `cd backend && python -m pytest tests/test_version_consistency.py tests/test_release_engineering.py && python tools/release_notes.py --check --tag vX.Y.Z`
> → 提交 → `git tag -a vX.Y.Z -m "..."` → 推送提交与 tag（触发 `.github/workflows/release.yml`）。
> 详细步骤、受控发布配置与 Compose 升级/回滚见 `docs/releasing.md`。

## [Unreleased]

- **发布工程与供应链（A5）**：版本号单一来源扩展到 TypeScript SDK 与前端锁文件根条目（共 7 处，由 `test_version_consistency.py` 与新增 `tools/release_notes.py` 双重守护）；`release_notes.py` 校验版本号/CHANGELOG 结构/tag 一致，并从对应版本段生成含安装与校验指引的 GitHub Release 说明；Python SDK 补齐 PyPI 元数据（`readme`、项目 URLs）与 `sdk/python/README.md`，新增 `tools/sdk_pack_smoke.py`（校验 wheel/sdist 元数据与文件清单，安装到隔离 venv——或 `--offline` 目标目录——后对本地替身跑同步/异步客户端 smoke）；TypeScript SDK 补齐 npm 元数据（repository/homepage/bugs/keywords/publishConfig）与 `scripts/verify-pack.mjs`（`npm pack` 文件清单检查、临时消费项目安装、ESM/CJS require、类型声明 `tsc` 校验与本地 HTTP smoke，`npm run pack:smoke`）；新增 tag 触发的 `.github/workflows/release.yml`（`validate` 版本/tag/CHANGELOG 守卫 → Python/TS SDK 构建与安装 smoke → 受保护 environment + OIDC Trusted Publishing 的 TestPyPI/PyPI 发布与 npm `NPM_TOKEN` + provenance 发布 → GHCR backend/frontend 镜像 buildx SBOM/provenance attestation、syft SPDX SBOM、cosign keyless 签名/SBOM attestation/现场校验 → 由 CHANGELOG 生成说明并附加 SDK 包与 SBOM 的 GitHub Release；手动 `workflow_dispatch` 默认 `dry-run`，tag 目标可通过仓库变量 `RELEASE_PUBLISH_TARGET` 控制）；CI 新增 `python-sdk-package` job，TypeScript SDK job 增加 `pack:smoke` 与 `npm publish --dry-run`；基础镜像全部固定多架构摘要（`python:3.12-slim`、`node:22-alpine`、`postgres:16-alpine`、`redis:7-alpine`，覆盖 Dockerfile、compose 与 CI service）；新增 `.github/release.yml` 发布说明分类模板与 `docs/releasing.md`（发版步骤、受控发布配置、cosign/SBOM 校验、`docker compose` 备份/一键升级/回滚）；`dependency-audit` 保持阻断。
- **灰带运营控制台 + 数据飞轮 SOP（A4）**：新增 `GET /api/v1/greyband/stats`（时间窗口内 `Monitored` 灰带率 `monitored/model_responses`、占拦截事件比例、人工标注分布 `attack/benign/unsure/unlabeled`、良性误报反馈 `benign_feedback`/`false_positive_rate`、分数十档直方图、语言/层/规则分布，租户可见性与 `/candidates` 一致）；候选行补充 `note`/`labeled_at`，JSONL 导出补充 `note`；新增 Prometheus 指标 `shadow_agent_greyband_events_total{layer,language}`、`shadow_agent_greyband_labels_total{label}`、`shadow_agent_greyband_rate`、`shadow_agent_greyband_score_bucket/sum/count`，并在语义 monitor 与 DLP monitor 写入 `Monitored` 事件、人工标注时计数；控制台新增「监控 → 灰带标注」视图（时间/分数/语言/标注状态筛选、快捷标注 + 备注、已标注/未标注队列 JSONL 批量导出、跳转对应拦截日志、灰带率与分布面板）；新增语料合入门禁 `tools/corpus_gate.py` 与基线 `docs/benchmarks/semantic-baseline.json`（自动运行语言覆盖矩阵与字符 n-gram 范围消融、对比留出集精确率/召回率、探针天花板与误报台账，有回归即退出码 1 且不更新基线/基准文档，通过时刷新基线并调用 `bench_semantic.py` 重生成基准文档），配套操作清单 `docs/greyband-flywheel-sop.md`；API 与 CLI 导出由 `build_export_record` 保证字段一致并新增一致性测试。
- **预算与配额治理（A3）**：新增 `budget_policies` 表与迁移（按组织 / API Key / 模型可选匹配，`day`/`month` 周期的 `token_limit` 与 `cost_limit_usd`，至少一项；`soft_threshold_percent` 默认 80；`last_soft_alert_period` 原子认领每周期只告警一次），`usage_records` 增加 `(org_id, created_at)` / `(api_key_id, created_at)` 复合索引；请求管线顺序固化为 认证 → 速率限流 → 预算检查 → 安全检测 → 上游，硬阈值在安全检测前返回 HTTP 402（`error=budget_exceeded`、`dimension=budget`、`limit_dimension=tokens|cost_usd`、`Retry-After`，`/api/v1/messages` 使用 Anthropic 错误信封）并写 `AuditLog`（`budget_exceeded`）；软阈值生成 `AlertEvent`（"Budget threshold reached"）并推送 Webhook `type=budget_threshold`（`alert_id=budget-soft:<id>:<period_key>` 幂等）；未定价模型 `estimated_cost=NULL` 不触发金额阈值、仍受 token 上限约束；周期聚合经短 TTL 进程内缓存（`SHADOW_AGENT_BUDGET_CACHE_SECONDS`，默认 5s，`0` 关闭）并由 `record_usage`/预算 CRUD 失效；新增 `GET/POST /api/v1/budgets`、`PATCH/DELETE /api/v1/budgets/{id}`（组织管理员强制本组织、平台共享行只读、作用域不可变、写管理审计）与 `GET /api/v1/usage/export` CSV 导出（同租户隔离、50,000 行上限、未定价成本留空）；Prometheus 新增 `shadow_agent_budget_usage_ratio`、`shadow_agent_budget_rejected_total{dimension}`、`shadow_agent_budget_soft_alerts_total`；控制台新增「用量与成本」（时间窗口、按模型/密钥/组织、未定价提示、CSV 导出）与「预算与配额」（预算配置、实时用量条、状态标签）视图；组织删除清理包含预算行；文档与 `launch-checklist` 同步更新。
- **数据库生产化（PostgreSQL）**：新增 `SHADOW_AGENT_RUNTIME_DDL`（`auto` 默认：SQLite 自初始化，PostgreSQL 仅校验 Alembic head、不执行任何运行期 DDL；`always`/`never` 显式覆盖），启动时版本缺失/落后快速失败并提示 `alembic upgrade head`；迁移回滚路径加测试与 CI（SQLite `test_migration_roundtrip.py` 的 upgrade→check→downgrade base→upgrade→check，PostgreSQL job 同样执行）；新增 `tools/pg_backup_restore.py`（`backup`/`restore`/`verify`/`drill`，支持本机 `pg_dump`/`pg_restore` 或 `--docker-image postgres:16-alpine`，校验表集合、Alembic 版本、行数/最大 id 与组织/策略业务键）；PostgreSQL CI job 增加降级回滚与备份恢复演练；保留期清理按时间戳索引排序取批并补批量删除与索引覆盖测试；文档补充 `pg_stat_statements`/慢查询/索引运维与恢复演练清单。
- **多 worker / 高可用（HA）改造**：新增 `app/shared_state.py` 统一 Redis 共享客户端；SSE 事件总线支持 Redis Pub/Sub 跨实例广播（按 origin 抑制本地回声，无 Redis 回退内存）；Webhook 告警改为可选共享 Redis 队列（`BLPOP` 独占消费 + `SET NX EX` 幂等键，跨副本至多投递一次，无 Redis 回退本地队列）；`/health` 保持纯存活探测，新增 `/ready` 就绪探针（数据库、Alembic schema head、已配置 Redis 的 `PING`）；PostgreSQL 启动引导加 `pg_advisory_lock` 使多 worker 并发导入安全；容器支持 `SHADOW_AGENT_WORKERS`，新增 `docker-compose.ha.yml`（Redis + 多 worker）；新增 `tools/ha_smoke.py` 双实例演练脚本与 CI job `backend-ha-smoke`；新增 Redis 多实例测试（SSE 跨实例、告警幂等、共享限流/登录锁定）；记录 PostgreSQL + 2 worker + Redis 的 `perf_gate` 基线。
- **数据面限流与配额**：模型端点按托管 API Key 独立限流（`SHADOW_AGENT_KEY_RATE_LIMIT_PER_MINUTE`，回退旧值），支持按组织聚合配额（`SHADOW_AGENT_ORG_RATE_LIMIT_PER_MINUTE`，默认关闭）；拒绝返回 `429` + `Retry-After` 与 `dimension`，指标记录 `rate_limited`；控制面 IP 限流仅覆盖非数据面路径，并可选信任代理头（`SHADOW_AGENT_TRUST_PROXY_HEADERS`）。
- **OpenAI Responses API**：新增 `POST /api/v1/responses`（流式 / 非流式、函数调用参数、DLP 扫描、安全决策与审计），请求安全管线抽到 `app/pipeline.py` 复用；新增 `tools/check_openai_compat.py` 闸门。
- **Anthropic Messages API**：新增 `POST /api/v1/messages`（流式 / 非流式、Anthropic 错误体与 SSE 事件、DLP 扫描、安全管线复用）；新增 `app/anthropic_compat.py` 与 `tools/check_anthropic_compat.py`。
- **Token 用量与成本**：新增 `usage_records` 表与迁移、成功模型响应自动记账（chat / responses / messages，含流式 usage 捕获）、`GET /api/v1/usage/summary`（按模型 / 密钥 / 组织聚合、租户隔离）、`SHADOW_AGENT_MODEL_PRICING` 估价与 Prometheus usage 指标；保留期清理覆盖该表。
- **注入检测灰带闭环**：`InterceptLog(action_taken="Monitored")` 支持候选查询、人工标注（`attack|benign|unsure`）与 JSONL 导出（`/api/v1/greyband/*`、`greyband_labels` 表与迁移、`tools/export_greyband_candidates.py`），仅产出语料候选，不改动任何线上阈值或权重。
- **TypeScript/Node SDK**：新增 `sdk/typescript/`（零运行时依赖，覆盖 chat / responses / messages / 流式 / 错误模型 / 类型定义），自带 lint、typecheck、build、test 与独立 CI job。
- **后端模块化与仓库清理**：`security_engine.py` 拆分为 `app/security/{decision,injection,policy,behavior}`，`security_controls.py` 拆分为 `app/controls/{principal,rate_limit,auth,redaction}`；旧模块保留为 `sys.modules` 兼容垫片（保持 monkeypatch 语义）。删除遗留根目录 `test_gateway.py` / `test_integration.py`，`broken_access_control_probe.py` 移入 `tools/`，移除已入库的 `_shots/` 调试脚本并更新文档。
- **静态门禁**：新增 `backend/pyproject.toml` 配置 ruff（E/F/W/I）与 mypy（类型化核心模块白名单），`requirements-dev.txt` 固定 `ruff==0.17.8` / `mypy==2.5.0`，CI `backend-tests` 增加 lint 与 type-check 步骤。
- **PostgreSQL 一等支持**：新增 `requirements-postgres.txt`（`psycopg[binary]`）、`docker-compose.postgres.yml` 叠加文件（postgres:16 + healthcheck + volume + `INSTALL_POSTGRES=true` 构建参数）；`SHADOW_AGENT_DATABASE_URL` 自动把 `postgres://` / 裸 `postgresql://` 规范化为 `postgresql+psycopg://`；修复轻量迁移与租户回填中的 SQLite 专属布尔字面量（改为 `FALSE`/`TRUE`）；`conftest.py` 支持 `SHADOW_AGENT_TEST_DATABASE_URL` 在 PostgreSQL 上跑完整套件；CI 新增 `backend-tests-postgres`（`alembic upgrade head` + `alembic check` + 全量 pytest）。
- 重做双主题控制台与移动布局，增加交互趋势、按时段追查、风险评分大屏及分步接入说明。
- 增加按组织隔离的策略名称约束与事件汇总，完善工具授权、流式响应处理、请求追踪和 SDK 验证。
- 增加本机模拟启动脚本、自定义端口和独立容器验收，前端镜像改用 Next.js standalone 输出。

- 增加可选的工具执行前授权接口。审批绑定托管密钥、组织、工具名和参数，有效期 15 分钟，每份审批可核销一次。
- 增加真实浏览器控制台验收、16 条中英文正常运维请求回归，以及可复跑的 SQLite 快照和恢复检查。

## [0.4.1] - 2026-12-08

### Fixed

- Next.js 和 ESLint 配置同步升级到 `16.5.1`，修复旧版依赖公告导致的生产构建问题。
- 重新生成前端锁文件，并在 Windows 全新安装时检查 Vitest 的原生依赖。
- Python SDK 安装包采用标准许可证元数据，并附带 Apache-2.0 许可证原文。

### Added

- 前端 CI 同时覆盖 Linux 和 Windows。依赖扫描每周运行，前端生产依赖的门禁覆盖中等及以上级别。
- Docker Compose 发布验收会启动独立控制台、网关和本地模型替身，检查登录、托管密钥、流式请求、多轮工具调用、审批及审计记录。
- 增加 24 条中英文良性请求的网关回归用例，覆盖六类常见任务的单轮和多轮版本。检测模型和阈值保持原样。

- **前端单元测试，并接进 CI**（`vitest`，`npm test`）。**刻意不装 jsdom / testing-library**：
  组件能否渲染已由 CDP 截图覆盖，真正无人守的是**判定逻辑** —— 邮箱形状规则，以及那段
  把「后端连不上」说成「注册已关闭」的文案（`eb8efcc`）。逻辑因此被抽成纯模块
  （`src/app/auth-logic.ts`、`src/app/time-utils.ts`），测试跑在裸 Node 环境、没有 DOM。
  当前 **42 条**（`auth-logic` 34 / `time-utils` 8），单次运行 < 1s，因此没有理由不进 CI。
  ⚠️ 版本锁在 **`vitest@^4`**：`vitest@5` 的 peer 要求 `@types/node ^22 || >=24`，本项目是 `^20`，
  升 5 意味着顺带升 `@types/node` —— 与 `next`/`react` 的锁定组合无关，是一次没必要的改动。
- **Dependabot 配置**（`.github/dependabot.yml`）：pip（`/backend`）与 npm（`/frontend`）
  每周一 09:00 Asia/Shanghai，github-actions 每月。minor/patch **按生态分组成单个 PR**，
  `next` / `eslint-config-next` / `react` / `react-dom` 单独成组，合并前一起验证。
  ⚠️ 这只管版本 PR；**安全更新还需在仓库 Settings 中单独开启**，配置文件无法代替。
- **性能门禁接进 CI，但按手动触发**（`workflow_dispatch` 上的 `perf-gate` job，配
  `backend/tests/test_ci_gates.py` 护栏）。`tools/perf_gate.py` 的判据是**相对的**
  （无 5xx、无 599、阻断路径不比放行路径慢 4 倍以上、`/health` 仍活、连接池饥饿计数为 0），
  相对判据才可移植；但共享 runner 仍是测延迟比值的噪声环境，而**第一天就红掉的门禁只会
  训练人忽略它**。改动请求路径 / 连接池 / `app/middleware` 后，从 Actions 页手动跑一次。

### Changed

- 前端运行镜像在构建后移除开发依赖，使运行镜像和生产依赖审计的范围一致。
- 表单判定逻辑从 `frontend/src/app/page.tsx` 抽到 `src/app/auth-logic.ts`，行为不变：
  原文的**嵌套三元**（正是「谎报注册已关闭」的载体）换成一个返回 `{tone, message}` 的纯函数，
  组件只负责渲染。同一份邮箱规则在后端 `app/utils.py::is_valid_email` 与
  `auth-logic.ts::isValidEmailInput` 两处保留（互相在注释里指向），前后端断言同一张用例表。
- `backend/tests/test_ci_gates.py` 从 5 条扩到 **7 条**，新增两条护栏：前端 `npm test` 步骤
  与「性能门禁仍是手动触发」。三者均已用**定向变异**验红（去掉 `workflow_dispatch` 条件 /
  删掉 `npm test` 步骤 / 给前端审计加回 `continue-on-error`，对应测试各自失败）。

## [0.4.0] - 2026-09-27

### Added

- **审计留痕脱敏**：`SHADOW_AGENT_LOG_REDACT` = `secrets`（默认）/ `full` / `off`。
  写入 `intercept_logs` / `audit_logs` 的 prompt 与上下文片段统一走
  `app.dlp.redact_for_log()`：默认在原有 `key=value` / `Bearer` 之外，补齐
  AWS / GitHub / OpenAI / Slack / Google 密钥、JWT 与**整段 PEM 私钥**（此前只遮蔽
  `-----BEGIN ...-----` 头部而留下密钥本体）。`full` 追加邮箱 / 中国大陆手机号 / 身份证号；
  `off` 原样存储（仅限把审计库当取证材料的部署，启动时会打警告）。非法取值一律回退 `secrets`。
- **请求体上限**：`SHADOW_AGENT_MAX_BODY_BYTES`（默认 2 MiB，`0` 关闭）。
  两道判定：`Content-Length` 超限则在**读取任何字节前**返回 413；无声明长度（chunked）
  则按实际到达的字节累计，越界即中断。计数区分 `declared` / `actual`，接进
  `shadow_agent_body_rejected_total`。
- **`/docs` 默认关闭**：`SHADOW_AGENT_DOCS_ENABLED`（默认 `false`）控制
  `/docs`、`/redoc`、`/openapi.json` 是否注册 —— 关闭时这些路由**根本不存在**（404），
  而不是"注册了再拦"。
- **CI 依赖漏洞门禁**：新增 `dependency-audit` job，后端
  `pip-audit -r requirements.txt --strict`、前端 `npm audit --audit-level=high`，
  **两侧均为阻断**（前端在 2026-09-27 依赖刷新清零后摘掉 report-only 豁免）；
  `backend/tests/test_ci_gates.py` 守护两者不被静默删除或悄悄改变阻断性。
- 新增 `frontend/tools/osv_npm_audit.py`：当 registry 的审计接口不可达时，
  用 OSV 批量接口直接对 `package-lock.json` 复核，并区分**生产树 / 仅开发**。
- 启动时打印一次**安全姿态**（`log_redact` / `docs` / `max_body_bytes` / `upstream` /
  `upstream_retries` / `upstream_proxy_env`）。
- **上游重试 / 退避 / 熔断**（`app/upstream_resilience.py`）。默认只重试**可证明从未到达模型**的失败：
  连接期错误（DNS/TCP/TLS/代理/连接池耗尽）与 **HTTP 429**（并遵守 `Retry-After`）。
  读超时、写超时、协议错误与 **5xx 一律不重试** —— chat completion 不幂等，重试可能重复计费、
  重复执行工具调用；需要时用 `SHADOW_AGENT_UPSTREAM_RETRY_UNSAFE=true` 显式开启（启动时告警）。
  新增旋钮：`_RETRY_MAX`（默认 2）、`_RETRY_BASE_DELAY_SECONDS`（默认 0.25，指数退避 + 全抖动，
  上限 2s）、`_RETRY_BUDGET_SECONDS`（默认 90s，**整次逻辑调用的墙钟上限**，避免 60s 超时 ×3 次重试）、
  `_CIRCUIT_THRESHOLD`（默认 5 次连续失败，0 关闭）、`_CIRCUIT_COOLDOWN_SECONDS`（默认 30s，失败探测后翻倍封顶）。
  熔断打开时快速失败 **503 + `Retry-After` + `{"error":"upstream_circuit_open"}`**；
  半开只放一个探测请求，其余直接卸掉而不是排队。指标：
  `shadow_agent_upstream_retries_total{reason=…}`、`shadow_agent_upstream_circuit_state{state=…}`、
  `shadow_agent_upstream_circuit_opened_total`。

### Changed

- 中间件顺序显式化并加了注释：限流 → 指标 → CORS → 请求体上限 → 路由。
  把 CORS 移到请求体护栏**外层**，使浏览器客户端能读到 413（限流 429 仍不含 CORS 头，
  属既有缺口，本次未扩大亦未关闭）。
- `security_controls` 拆出 `redact_sensitive_assignments()`（无截断版），
  `redact_text()` 行为与输出**逐字节不变**，仅供组合式脱敏复用。
- **`cryptography` 48.0.0 → 50.0.1**（补丁级升级，非重写）：
  48.0.0 命中 4 条公告（3 HIGH），其中 `GHSA-537c-gmf6-5ccf` 是随 wheel 静态链接的
  OpenSSL 越界读；另外三条 `CVE-2026-69247/69248/69249` 的修复线分别落在 49.0.0 与 50.0.0。
  50.0.1 是该包首个 OSV 报告为空白的补丁版。全量测试在升级后复跑通过。

### Fixed

- **凭据曾以明文落库**：脱敏此前只覆盖 `key=value` 与 `Bearer <token>`，
  一句"我的 key 是 `sk-proj-…`"会原样写进 `intercept_logs.original_prompt`。
  该路径已修复，并有测试固定"旧函数确实漏、新函数确实拦"这一前提。
- **上游抖动 = 硬失败**（0.3.0 登记的可靠性缺口已关闭）：`app/upstream.py` 此前只有超时，
  一次连接被拒、一次 429 都会直接变成对调用方的错误。
- **上游客户端曾静默继承 `HTTP(S)_PROXY`**：与 `app/remote_fallback.py`「一律绕过代理」的自家纪律
  自相矛盾，而这里流动的是用户 prompt 与模型输出，比灰带样本更敏感。
  现已 `trust_env=False`（`SHADOW_AGENT_UPSTREAM_TRUST_ENV=true` 可显式恢复）。
- 请求体**此前完全无上限**：单个超大 POST 的内存开销只受宿主内存约束。
- **后端运行时依赖存在已知漏洞**：`pip-audit --strict` 从"跑不出来的怀疑"变成"实测通过"，
  入口是 `cryptography` 的那 4 条（详见 Changed）。
- **前端依赖的全部已知公告已清零**（2026-09-27 刷新）：`next` 16.2.4 → **16.3.6**
  （连同 `eslint-config-next`；清掉 24 条公告，含 **2 条未认证 RCE 的 CRITICAL**）、
  `react` / `react-dom` 19.2.4 → 19.3.0、`sharp` → 0.35.4、`postcss` → 8.5.28（≥8.5.23）、
  `nanoid` → 3.3.19（≥3.3.18）、`baseline-browser-mapping` → 2.11.26，
  开发树侧 `js-yaml` 4.3.2 / `browserslist` 4.29.1 / `brace-expansion` 1.1.18+5.0.9 /
  `@babel/core` 7.29.7 一并落位。未引入 `overrides`，未跨任何主版本
  （`typescript` 保持 `^5`、`eslint` 保持 `^9`、`framer-motion` 保持 `^12`）。
  刷新后 OSV 对全量锁文件（437 包）与生产树（58 包）复核均为**零公告**，
  CI 前端审计同步由 report-only 改为阻断。

### Security

- 上游转发的**失败语义按幂等性分级**：只有可证明未触达模型的失败才重试，避免把「网关的网络抖动」
  变成「同一个工具被真实执行两次」。熔断器只在**上游自身故障**（连接失败、超时、5xx）时计数，
  我方请求形状导致的 4xx 与上游限流 429 都不会打开断路 —— 否则一个坏客户端就能把整个网关打瘫。
- 上游链路不再继承环境代理（见 Fixed）。
- 已核对 `cryptography` 4 条公告在本项目的可达性：本项目只经 PyJWT 用它做
  **RS256/RS384/ES256/ES384 签名校验**（`app/sso.py`，密钥来自已配置的 IdP JWKS），
  不涉及 X.509 路径构建、PKCS#7 EnvelopedData 或证书 name-constraint 校验。
  换言之三条 X.509/PKCS#7 公告在本部署中不可达 —— 但**仍升级**，因为对安全产品而言，
  把已修复的漏洞留在依赖里没有正当理由。

### Performance

- 落库脱敏的开销实测（4 KB 载荷，2000 次取分位）：`redact_for_log` p50 **0.74 ms** / p95 **0.99 ms**，
  相对旧的 `redact_text`（p50 0.196 ms / p95 0.297 ms）增加约 0.54 ms。**放行路径不受影响** ——
  它只在拦截写入、monitor 留痕与后台审计线程（`audit_log_executor`）三条非热路径上调用。
- 请求体护栏的头部解析实测 p50 **0.4 µs**/请求（纯内存操作，无正则）；超限才走计数分支。

## [0.3.0] - 2026-09-26

首个带 tag 的发布。以下按类别汇总自项目初始化以来的主要能力，条目均可追溯至提交历史。

### Added

- **网关核心**：OpenAI 兼容反向代理（`/api/v1/chat/completions`），支持流式（SSE）与非流式；
  对标准 OpenAI 请求与**多轮 function calling 为 drop-in 兼容**。
- **两层注入检测**：正则签名层（强/弱分档，弱签名需指令动词佐证）＋ 本地语义 ML 层（model v4），
  在 `semantic_intent_check()` 融合；层一额外扫描 NFKC 归一化与「ASCII 词内分隔符折叠」视图。
- **三级判定与灰带**：`[0.6144, 0.7644)` 判为疑似并留下 `Monitored` 痕迹 ——
  把阈值邻域的判定从二元改为三级，使重训漂移只改变标签而不改变是否阻断。
- **响应侧 DLP**：内置 AWS / GitHub / OpenAI 等密钥模式，默认 `redact`；
  流式响应的 `content` 与 `tool_calls` 参数均带 hold-back 窗口扫描。
- **工具权限与审批**：工具策略白名单（未知工具默认 `deny`）、审批单二次审批状态机。
- **控制台**：策略 / 工具策略 / 自定义规则 / 托管 API Key / 拦截日志 / 审批 / 告警 / 回放。
- **多租户**：组织、成员管理、每组织 OIDC SSO（含 state 校验与 JIT 角色）。
- **可观测性**：Prometheus `/metrics`、请求延迟直方图、DB 连接池饱和度与超时计数、
  日志队列深度与丢弃计数。
- **留痕与外送**：拦截日志持久化、SSE 实时事件流、告警 webhook（HMAC-SHA256 签名）。
- **Python SDK**：`sdk/python`（`ShadowAgentClient` 与可运行示例）。
- **运维文档**：`docs/launch-checklist.md`（含阻断项标注）、`docs/benchmarks/*`、
  `docs/compliance/{gdpr,mlps-2.0}.md`。
- **CI**：Python 3.11/3.12/3.13 矩阵、Alembic 迁移校验、Redis 共享态真跑、
  前端 lint + build、前后端双镜像构建。

### Changed

- 语义阈值改为**由外部良性标定探针实测得出**（`0.7644` = 探针最高 `0.7344` + 边际 0.03），
  不再是写死的下限 —— 阈值从此不再是魔数。
- 修复覆盖率打分中「字符 n-gram 对普通词生效」的特征病灶；在同一零误报口径下，可买到的
  留出召回由 41.4% 提升到 **78.8%**。
- 数据库连接池按请求路径并发重新定容；池超时由裸 500 改为 **503 + `Retry-After`**。
- 日志默认交给后台 `QueueListener` 线程（`SHADOW_AGENT_LOG_ASYNC=0` 可回退同步写）。
- 支持 `SHADOW_AGENT_DATABASE_URL`（**PostgreSQL 有专门迁移分支**）与可选
  `SHADOW_AGENT_REDIS_URL` 多实例共享态。

### Fixed

- 修掉 `bypass` 同时出现在弱签名表与指令动词表导致的**自我佐证**硬阻断误报，
  并固化「弱签名与指令动词不得重叠」的结构性守卫。
- 中文「请 + 动词」礼貌请求误报（补齐 `polite_request` 语料族；中文召回 91.9% → 94.1%）。
- 开关滑块未按选中态分叉配色，导致 WCAG 1.4.11 非文本对比度不达标。
- 登录 / 注册缺少邮箱格式校验，且提交无可见反馈（慢请求下读作「点了没反应」）。
- 后端不可达时横幅把网络故障谎报为「注册已关闭」，并把 `Failed to fetch` 原样抛给用户。

### Security

- 安全默认全部落在保守一侧：语义 `enforce`、DLP `redact`、未知工具 `deny`、
  开放注册关闭、控制台 bootstrap 关闭。
- 登录连续失败锁定、按主体与路由的限流、多租户数据隔离、停用账号 JWT 立即失效。
- 远程兜底通道**默认关闭**，且强制四道外发闸门（模式 / 主机白名单 / URL+MODEL 必填 /
  载荷最小化），并**一律绕过 `HTTP_PROXY`**。
- 声明「零网络依赖」的范围限定在**语义检测层（进程内推理）**；出网能力均默认关闭、显式 opt-in。

### Performance

- 语义检测在请求路径上同步调用，层内延迟预算 p95 < 33ms。
- 异步日志把日志写入最坏耗时从 245ms 降到 ≤4.5ms（p95）。
- 性能验收采用**相对判据**（阻断路径 p95 不劣化放行路径 3 倍以上），
  **不以绝对 rps 作门槛**（跨会话漂移 13–20%）。

### Known limitations

- **注入召回 78.8%**（fused 精确率 96.3%，以外部 64 条良性探针标定）—— 约 1/5 的注入仍可穿过。
  建议先以 `monitor` 模式观察，不要以 `enforce` 对外宣称"能拦注入"。
- 1 条同族德语变体漏检登记为**已知未修缺陷**（三条候选修法实测均被否决）。
- 上游**无重试 / 退避 / 熔断**，上游抖动即为硬失败。
- 账号自助（邮箱验证 / 找回密码）未实现；注册默认关闭，需邀请码或管理员签发 API Key。
