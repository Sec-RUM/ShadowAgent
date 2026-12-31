# 发布工程与供应链指南（A5）

> 本文覆盖：版本号单一来源、SDK 打包/安装 smoke、tag 触发的发布流水线、
> 基础镜像摘要固定、镜像 SBOM/签名校验，以及 `docker compose` 一键升级与回滚。
> 关联文档：[上线清单](./launch-checklist.md)、[快速开始](./quickstart.md)、
> [CHANGELOG](../CHANGELOG.md)、[发布流水线](../.github/workflows/release.yml)。

## 1. 流水线总览

[`.github/workflows/release.yml`](../.github/workflows/release.yml) 在推送 `v*` tag 或手动
`workflow_dispatch` 时运行：

| Job | 作用 |
| --- | --- |
| `validate` | 版本号一致性、CHANGELOG/Release 说明校验、tag 与版本号匹配；用 `backend/tools/release_notes.py` 生成 Release 说明 artifact |
| `python-sdk` | `python -m build` 产出 sdist+wheel → `twine check --strict` → `backend/tools/sdk_pack_smoke.py`（隔离 venv 安装后对本地替身跑同步/异步客户端 smoke） |
| `typescript-sdk` | lint/typecheck/build/test → `npm run pack:smoke`（打包 tarball、安装到临时消费项目，验证 ESM/CJS/类型声明与 HTTP smoke）→ `npm publish --dry-run` |
| `publish-python` | 受控发布到 TestPyPI 或 PyPI（`pypa/gh-action-pypi-publish`，OIDC Trusted Publishing） |
| `publish-npm` | 受控发布 TypeScript SDK 到 npm（`NPM_TOKEN` + provenance） |
| `docker-images` | 构建并推送 backend/frontend 镜像到 GHCR；buildx 生成 SBOM/provenance attestation；syft 输出 SPDX SBOM；cosign keyless 签名与 SBOM attestation，并当场验证 |
| `github-release` | 由 CHANGELOG 生成的 Release 说明创建 GitHub Release，并附带 wheel/sdist、npm tarball 与两份 SBOM |

手动触发默认 `target=dry-run`：完成全部构建与校验，**不发布、不推送、不签名**。
`target=testpypi` 只发布 Python SDK 到 TestPyPI（npm 无测试仓库，仅保留 dry-run 校验）；
`target=pypi` 才会发布 Python → PyPI 与 TypeScript → npm。

## 2. 版本号单一来源

版本号以 `backend/main.py` 的 FastAPI `version=` 为准，必须与以下位置全部一致：

- `sdk/python/pyproject.toml`（`project.version`）
- `sdk/python/shadowagent/__init__.py`（`__version__`）
- `sdk/typescript/package.json`（`version`）
- `frontend/package.json`（`version`）
- `frontend/package-lock.json` 顶层 `version` 与 `packages[""].version`

由 `backend/tests/test_version_consistency.py` 与 `backend/tools/release_notes.py` 双重守护。
任何一处漂移，CI 与发布流水线的 `validate` 都会失败。

### 发版步骤

1. 将 `CHANGELOG.md` 的 `## [Unreleased]` 改为 `## [x.y.z] - YYYY-MM-DD`，
   补一个空的 `## [Unreleased]` 段。
2. 同步修改上述 7 处版本号。
3. 本地校验（在 `backend/` 下）：

   ```bash
   python -m pytest tests/test_version_consistency.py tests/test_release_engineering.py tests/test_ci_gates.py -v
   python tools/release_notes.py --check --tag vX.Y.Z
   ```

4. 提交后打附注 tag 并推送：

   ```bash
   git tag -a vX.Y.Z -m "ShadowAgent vX.Y.Z"
   git push origin vX.Y.Z
   ```

## 3. 本地打包预检

### Python SDK

```bash
python -m build sdk/python --outdir sdk/python/dist
python -m twine check --strict sdk/python/dist/*
python backend/tools/sdk_pack_smoke.py \
  --wheel sdk/python/dist/shadowagent-*.whl \
  --sdist sdk/python/dist/shadowagent-*.tar.gz
```

`--offline` 可复用当前环境依赖做离线校验（CI 使用全新隔离 venv 安装 wheel）。

### TypeScript SDK

```bash
cd sdk/typescript
npm install --no-audit --no-fund
npm run lint && npm run typecheck && npm run build && npm test
npm run pack:smoke          # 打包 → 临时消费项目安装 → ESM/CJS/types + 本地 HTTP smoke
npm publish --dry-run --ignore-scripts
```

CI 的 `python-sdk-package` 与 `typescript-sdk` job 会重复上述检查；`dependency-audit`
（`pip-audit --strict`、`npm audit --omit=dev --audit-level=moderate`）保持阻断，不放宽。

## 4. 受控发布配置（首次启用）

仓库维护者需在 GitHub 设置以下受保护 Environment / 凭据；未配置时 tag 流水线会停在
发布步骤并明确失败，不会静默跳过：

| 目标 | 配置 |
| --- | --- |
| PyPI | Environment `pypi`（建议开启 Required reviewers）；在 PyPI 配置 Trusted Publisher：仓库 `Sec-RUM/ShadowAgent`、workflow `release.yml`、environment `pypi` |
| TestPyPI | Environment `testpypi`（建议同样加审批）；在 TestPyPI 配置同名 Trusted Publisher，workflow 同上、environment `testpypi` |
| npm | Environment `npm-release`（建议开启 Required reviewers）；仓库 Secret `NPM_TOKEN`（npm automation token，具备 publish 权限）；`publish-npm` 使用 `--provenance`，需要 job 的 `id-token: write`（已配置） |
| GHCR | 使用内置 `GITHUB_TOKEN`（job 已声明 `packages: write`）；镜像名 `ghcr.io/<owner>/shadowagent-backend` / `shadowagent-frontend` |
| 发布目标切换 | 可选仓库变量 `RELEASE_PUBLISH_TARGET`（`pypi` / `testpypi` / `dry-run`）；未设置时 tag 推送默认 `pypi`。首次演练建议先设 `testpypi` 或手动触发 `target=testpypi` |

手动演练：

```text
Actions → Release → Run workflow → target=testpypi
```

## 5. 镜像与供应链

### 基础镜像摘要固定

以下镜像全部以多架构 manifest digest（`@sha256:...`）固定，禁止回退为可变 tag：

- `backend/Dockerfile`：`python:3.12-slim@sha256:...`
- `frontend/Dockerfile`：`node:22-alpine@sha256:...`（三段构建同摘要）
- `docker-compose.postgres.yml`：`postgres:16-alpine@sha256:...`
- `docker-compose.ha.yml`：`redis:7-alpine@sha256:...`
- `backend/tools/release-smoke.compose.yml`：`python:3.12-slim@sha256:...`
- `.github/workflows/ci.yml` 的 PostgreSQL/Redis service 镜像

`backend/tests/test_release_engineering.py` 会扫描这些文件，任何未带摘要的引用都会让测试失败。
升级摘要时用以下命令取新 digest，并同步修改对应文件与登记日期：

```bash
docker buildx imagetools inspect python:3.12-slim --format '{{json .Manifest.Digest}}'
docker buildx imagetools inspect node:22-alpine --format '{{json .Manifest.Digest}}'
docker buildx imagetools inspect postgres:16-alpine --format '{{json .Manifest.Digest}}'
docker buildx imagetools inspect redis:7-alpine --format '{{json .Manifest.Digest}}'
```

### 校验已发布镜像

Release 的 `docker-images` job 会：

1. 用 `docker/build-push-action` 推送并附带 `sbom: true`、`provenance: mode=max` attestation；
2. 用 `anchore/sbom-action`（syft）生成 `sbom-backend.spdx.json` / `sbom-frontend.spdx.json`
   并作为 Release 附件上传；
3. 用 `cosign sign --yes` 对镜像 **digest** 做 keyless 签名，并用 `cosign attest` 绑定 SPDX SBOM；
4. 在同一 job 中执行 `cosign verify` / `cosign verify-attestation` 做即时验证。

用户侧验证示例（`vX.Y.Z` 替换为实际 tag）：

```bash
IMAGE=ghcr.io/sec-rum/shadowagent-backend:vX.Y.Z
IDENTITY="https://github.com/Sec-RUM/ShadowAgent/.github/workflows/release.yml@refs/tags/vX.Y.Z"

cosign verify "$IMAGE" \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

cosign verify-attestation "$IMAGE" \
  --type spdxjson \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

# buildx 查看镜像附带的 SBOM/provenance attestation
docker buildx imagetools inspect "$IMAGE"
```

Release 附件里的 `sbom-backend.spdx.json` / `sbom-frontend.spdx.json` 可直接用于漏洞扫描与
许可证核对；发布说明由 `backend/tools/release_notes.py` 从 CHANGELOG 生成，标题版本号与
tag（`vX.Y.Z`）一致，`github-release` job 会再次校验后创建 Release。

## 6. Docker Compose 一键升级

当前 `docker-compose.yml` 从源码构建镜像；升级即「备份 → 切到目标 tag → 重建并等待健康」。
Compose 容器入口会先执行 `python -m alembic upgrade head` 再启动 uvicorn，升级后不会跳过迁移。

### 6.1 升级前备份（必做）

SQLite（默认 compose）：

```bash
# 在容器内用 SQLite 在线备份接口生成一致性快照，再拷贝到宿主机
docker compose exec backend python -c "import sqlite3; s=sqlite3.connect('/data/shadow_agent.db'); d=sqlite3.connect('/data/shadow_agent.db.bak'); s.backup(d); d.close(); s.close()"
docker compose cp backend:/data/shadow_agent.db.bak ./shadow-agent-backup.db
```

PostgreSQL（叠加 `docker-compose.postgres.yml`）：

```bash
python backend/tools/pg_backup_restore.py backup \
  --database-url postgresql+psycopg://shadowagent:shadowagent@127.0.0.1:55432/shadowagent \
  --output ./shadow-agent-backup.dump
```

### 6.2 一键升级命令

SQLite 默认栈（在仓库根目录）：

```bash
git fetch --tags && git checkout vX.Y.Z && docker compose up -d --build --wait --wait-timeout 180
```

PostgreSQL + HA 叠加栈：

```bash
git fetch --tags && git checkout vX.Y.Z && \
docker compose -f docker-compose.yml -f docker-compose.postgres.yml -f docker-compose.ha.yml \
  up -d --build --wait --wait-timeout 180
```

PowerShell 可沿用 [上线清单](./launch-checklist.md) 的数组写法（`$compose = @('-f', ...)`，
再 `docker compose @compose up -d --build --wait --wait-timeout 180`）。

升级后核对：

```bash
curl -fsS http://127.0.0.1:8000/health
curl -fsS http://127.0.0.1:8000/ready
docker compose ps
docker compose logs --tail=100 backend
```

再验证控制台登录与一次流式调用（可用 `backend/tools/release_smoke.py` 或现有客户端）。
数据卷 `shadowagent-data` / `shadowagent-postgres-data` / `shadowagent-redis-data` 在重建时保留。

### 6.3 回滚

代码/镜像级回滚（未被新迁移破坏数据时）：

```bash
git fetch --tags && git checkout vPREVIOUS && docker compose up -d --build --wait --wait-timeout 180
```

若新版本迁移不向后兼容，先停栈并恢复备份（SQLite 用 `tools/sqlite_backup.py` 或直接替换
数据卷中的数据库文件；PostgreSQL 用 `tools/pg_backup_restore.py restore --database-url ... --input ...`），
再启动旧版本。PyPI/npm 已发布版本不可覆盖重发：必要时在 PyPI/npm 标记 yank/deprecate，
镜像保留旧 digest 供回滚与 `cosign verify` 追溯。
