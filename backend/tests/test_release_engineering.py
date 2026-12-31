"""发布工程与供应链守卫（A5）。

固定以下约束，防止发布流程在后续重构中静默失效：

1. 版本号单一来源（含 TypeScript SDK 与前端锁文件根条目）与 CHANGELOG 段落一致；
2. Release 说明只能由 CHANGELOG 对应版本段生成，tag 必须与版本号匹配；
3. SDK 打包元数据（PyPI readme/license/urls、npm exports/types/files）与
   安装 smoke 脚本存在并被 CI 调用；
4. 基础镜像（Dockerfile / compose / CI service）全部以 ``@sha256:`` 摘要固定；
5. tag 触发发布流水线：SDK 构建与 smoke、受控 PyPI/npm 发布、镜像 SBOM/签名、
   由 CHANGELOG 生成说明的 GitHub Release；依赖审计保持阻断。
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from tools import release_notes as release

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
CHANGELOG = REPO_ROOT / "CHANGELOG.md"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
RELEASE_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "release.yml"
RELEASE_TEMPLATE = REPO_ROOT / ".github" / "release.yml"
TYPESCRIPT_VERIFY_PACK = REPO_ROOT / "sdk" / "typescript" / "scripts" / "verify-pack.mjs"
PYTHON_PACK_SMOKE = BACKEND_DIR / "tools" / "sdk_pack_smoke.py"
RELEASING_DOC = REPO_ROOT / "docs" / "releasing.md"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _job_block(workflow: str, name: str) -> str:
    marker = f"\n  {name}:\n"
    assert marker in workflow, f"workflow 缺少 job：{name}"
    rest = workflow.split(marker, 1)[1]
    next_job = re.search(r"\n  [a-z][a-z0-9-]*:\n", rest)
    return rest[: next_job.start()] if next_job else rest


def _synthetic_versions(version: str = "1.2.3") -> dict[str, str]:
    return {key: version for key in release.collect_versions()}


VALID_CHANGELOG = """# Changelog

## [Unreleased]

- 待发布条目。

## [1.2.3] - 2026-01-02

### Fixed

- 修复一个可复现问题。
"""


# ---------------------------------------------------------------------------
# 版本与 CHANGELOG / Release 说明
# ---------------------------------------------------------------------------


def test_version_locations_agree_including_typescript_sdk() -> None:
    values = release.collect_versions()
    assert release.version_errors(values) == []
    assert values["sdk/typescript/package.json (version)"] == release.current_version(values)
    assert values['frontend/package-lock.json (packages[""].version)'] == release.current_version(values)


def test_release_notes_cli_check_passes() -> None:
    result = subprocess.run(
        [sys.executable, "tools/release_notes.py", "--check"],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert "RELEASE NOTES OK" in result.stdout
    assert f"v{release.current_version()}" in result.stdout


def test_release_notes_cli_accepts_matching_tag_and_rejects_mismatch() -> None:
    version = release.current_version()
    ok = subprocess.run(
        [sys.executable, "tools/release_notes.py", "--check", "--tag", f"v{version}"],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
    )
    assert ok.returncode == 0, ok.stderr

    bad = subprocess.run(
        [sys.executable, "tools/release_notes.py", "--check", "--tag", "v999.0.0"],
        cwd=BACKEND_DIR,
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 1
    assert "不一致" in bad.stderr


def test_release_notes_generated_from_changelog_match_version() -> None:
    version = release.current_version()
    date, body = release.extract_release_section(version)
    notes = release.build_release_notes(tag=f"v{version}", repository="Sec-RUM/ShadowAgent")
    assert notes.startswith(f"# ShadowAgent v{version}\n")
    assert f"发布日期：{date}" in notes
    assert body in notes
    assert f"pip install shadowagent=={version}" in notes
    assert f"npm install shadowagent@{version}" in notes
    assert f"ghcr.io/sec-rum/shadowagent-backend:v{version}" in notes
    assert f"ghcr.io/sec-rum/shadowagent-frontend:v{version}" in notes
    assert "docs/releasing.md" in notes


def test_synthetic_changelog_renders_notes() -> None:
    notes = release.build_release_notes(
        "v1.2.3",
        changelog_text=VALID_CHANGELOG,
        versions=_synthetic_versions(),
        repository="Sec-RUM/ShadowAgent",
    )
    assert "修复一个可复现问题。" in notes
    assert "发布日期：2026-01-02" in notes
    assert "pip install shadowagent==1.2.3" in notes


@pytest.mark.parametrize(
    ("changelog", "tag", "expected"),
    [
        (
            VALID_CHANGELOG.replace("## [Unreleased]\n\n- 待发布条目。\n\n", ""),
            "v1.2.3",
            "Unreleased",
        ),
        (
            VALID_CHANGELOG.replace("## [1.2.3] - 2026-01-02\n\n### Fixed\n\n- 修复一个可复现问题。", ""),
            "v1.2.3",
            "缺少 [1.2.3]",
        ),
        (
            VALID_CHANGELOG.replace("- 修复一个可复现问题。", ""),
            "v1.2.3",
            "正文为空",
        ),
        (
            VALID_CHANGELOG.replace("- 修复一个可复现问题。", "只是一段没有列表条目的正文。"),
            "v1.2.3",
            "没有列表条目",
        ),
        (
            VALID_CHANGELOG.replace("## [1.2.3] - 2026-01-02", "## [1.2.3]"),
            "v1.2.3",
            "缺少发布日期",
        ),
        (
            VALID_CHANGELOG.replace("2026-01-02", "2026-13-40"),
            "v1.2.3",
            "不是有效日期",
        ),
        (
            VALID_CHANGELOG,
            "v1.2.4",
            "不一致",
        ),
        (
            VALID_CHANGELOG,
            "release-1.2.3",
            "不是合法的发布 tag",
        ),
    ],
)
def test_bad_release_inputs_are_rejected(changelog: str, tag: str, expected: str) -> None:
    with pytest.raises(release.ReleaseError) as exc_info:
        release.build_release_notes(
            tag,
            changelog_text=changelog,
            versions=_synthetic_versions(),
            repository="Sec-RUM/ShadowAgent",
        )
    assert expected in str(exc_info.value)


def test_duplicate_release_heading_is_rejected() -> None:
    duplicated = VALID_CHANGELOG + "\n## [1.2.3] - 2026-01-03\n\n- 重复段。\n"
    problems = release.changelog_errors("1.2.3", duplicated)
    assert any("多个 [1.2.3]" in problem for problem in problems)


def test_tag_normalization() -> None:
    assert release.normalize_tag("v0.4.1") == "0.4.1"
    assert release.normalize_tag("0.4.1") == "0.4.1"
    assert release.normalize_tag("v0.5.0-rc.1") == "0.5.0-rc.1"
    with pytest.raises(release.ReleaseError):
        release.normalize_tag("v0.4")


def test_github_release_template_categories_exist() -> None:
    assert RELEASE_TEMPLATE.is_file()
    template = _read(RELEASE_TEMPLATE)
    assert "changelog:" in template
    assert "categories:" in template
    assert "exclude:" in template


# ---------------------------------------------------------------------------
# SDK 打包元数据与安装 smoke 脚本
# ---------------------------------------------------------------------------


def test_python_sdk_metadata_supports_pypi() -> None:
    data = tomllib.loads(_read(REPO_ROOT / "sdk" / "python" / "pyproject.toml"))
    project = data["project"]
    assert project["name"] == "shadowagent"
    assert project["version"] == release.current_version()
    assert project["readme"] == "README.md"
    assert (REPO_ROOT / "sdk" / "python" / "README.md").is_file()
    assert project["license"] == "Apache-2.0"
    assert (REPO_ROOT / "sdk" / "python" / "LICENSE").is_file()
    assert {"Homepage", "Repository", "Issues", "Changelog"} <= set(project["urls"])
    assert any(str(dep).lower().startswith("httpx") for dep in project["dependencies"])


def test_typescript_sdk_package_metadata_and_exports() -> None:
    package = json.loads(_read(REPO_ROOT / "sdk" / "typescript" / "package.json"))
    assert package["name"] == "shadowagent"
    assert package["version"] == release.current_version()
    assert package["main"] == "./dist/index.cjs"
    assert package["module"] == "./dist/esm/index.js"
    assert package["types"] == "./dist/index.d.ts"
    assert package["exports"]["."] == {
        "types": "./dist/index.d.ts",
        "import": "./dist/esm/index.js",
        "require": "./dist/index.cjs",
    }
    assert {"dist", "README.md", "LICENSE"} <= set(package["files"])
    assert package["publishConfig"]["access"] == "public"
    assert package["repository"]["directory"] == "sdk/typescript"
    assert "pack:smoke" in package["scripts"]
    assert "prepublishOnly" in package["scripts"]
    assert re.search(r">=18", package["engines"]["node"])


def test_sdk_package_smoke_scripts_exist() -> None:
    assert PYTHON_PACK_SMOKE.is_file()
    python_smoke = _read(PYTHON_PACK_SMOKE)
    for needle in ("validate_wheel", "validate_sdist", "importlib.metadata", "--offline"):
        assert needle in python_smoke
    assert TYPESCRIPT_VERIFY_PACK.is_file()
    ts_smoke = _read(TYPESCRIPT_VERIFY_PACK)
    for needle in ("npm pack", "smoke.mjs", "smoke.cjs", "consumer.ts", "ShadowAgentBlockedError"):
        assert needle in ts_smoke


# ---------------------------------------------------------------------------
# 基础镜像摘要固定
# ---------------------------------------------------------------------------

PINNED_IMAGE_FILES = [
    REPO_ROOT / "backend" / "Dockerfile",
    REPO_ROOT / "frontend" / "Dockerfile",
    REPO_ROOT / "docker-compose.postgres.yml",
    REPO_ROOT / "docker-compose.ha.yml",
    REPO_ROOT / "backend" / "tools" / "release-smoke.compose.yml",
    CI_WORKFLOW,
]
DIGEST_REF = re.compile(r"^([A-Za-z0-9._/-]+:[A-Za-z0-9._-]+)@sha256:([0-9a-f]{64})$")


def _image_references(path: Path) -> tuple[list[str], list[str]]:
    """Return (pinned refs, unpinned image tokens) from Dockerfile/compose/workflow."""
    pinned: list[str] = []
    unpinned: list[str] = []
    for raw_line in _read(path).splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        tokens: list[str] = []
        if line.upper().startswith("FROM "):
            parts = line.split()
            tokens = [part for part in parts[1:] if not part.startswith("--")][:1]
        elif line.lower().startswith("image:"):
            value = line.split(":", 1)[1].strip().strip("\"'")
            tokens = [value] if value else []
        for token in tokens:
            if DIGEST_REF.fullmatch(token):
                pinned.append(token)
            else:
                unpinned.append(f"{path.relative_to(REPO_ROOT)}: {token}")
    return pinned, unpinned


def test_base_and_service_images_are_digest_pinned() -> None:
    digests_by_tag: dict[str, set[str]] = {}
    unpinned: list[str] = []
    for path in PINNED_IMAGE_FILES:
        pinned, missing = _image_references(path)
        assert pinned, f"{path.relative_to(REPO_ROOT)} 未发现固定摘要的镜像引用"
        unpinned.extend(missing)
        for ref in pinned:
            tag, digest = ref.rsplit("@sha256:", 1)
            digests_by_tag.setdefault(tag, set()).add(digest)
    assert not unpinned, "存在未固定 @sha256 摘要的镜像：\n" + "\n".join(unpinned)
    conflicts = {tag: digests for tag, digests in digests_by_tag.items() if len(digests) > 1}
    assert not conflicts, f"同名镜像在不同文件使用了不一致的摘要：{conflicts}"


# ---------------------------------------------------------------------------
# CI 与 Release 流水线护栏
# ---------------------------------------------------------------------------


def test_ci_builds_and_smokes_sdks_and_runs_publish_dry_run() -> None:
    workflow = _read(CI_WORKFLOW)
    ts_job = _job_block(workflow, "typescript-sdk")
    for needle in ("npm run pack:smoke", "npm publish --dry-run", "npm test"):
        assert needle in ts_job, f"typescript-sdk job 缺少 {needle!r}"
    py_job = _job_block(workflow, "python-sdk-package")
    for needle in ("python -m build", "twine check --strict", "tools/sdk_pack_smoke.py"):
        assert needle in py_job, f"python-sdk-package job 缺少 {needle!r}"
    assert "pip-audit -r requirements.txt --strict" in workflow
    assert "npm audit --omit=dev --audit-level=moderate" in workflow


def test_release_workflow_is_tag_driven_and_controlled() -> None:
    workflow = _read(RELEASE_WORKFLOW)
    assert 'tags: ["v*"]' in workflow
    assert "workflow_dispatch:" in workflow
    assert "default: dry-run" in workflow
    validate = _job_block(workflow, "validate")
    for needle in (
        "tests/test_version_consistency.py",
        "tests/test_release_engineering.py",
        "tools/release_notes.py --check --tag",
        "tools/release_notes.py --tag",
        "--output release-notes.md",
        "name: release-notes",
    ):
        assert needle in validate, f"validate job 缺少 {needle!r}"

    python_sdk = _job_block(workflow, "python-sdk")
    for needle in ("python -m build sdk/python", "twine check --strict", "tools/sdk_pack_smoke.py"):
        assert needle in python_sdk, f"python-sdk job 缺少 {needle!r}"

    typescript_sdk = _job_block(workflow, "typescript-sdk")
    for needle in ("npm run pack:smoke", "npm publish --dry-run", "npm pack --pack-destination dist"):
        assert needle in typescript_sdk, f"typescript-sdk job 缺少 {needle!r}"


def test_release_workflow_publishes_sdks_through_protected_environments() -> None:
    workflow = _read(RELEASE_WORKFLOW)
    publish_python = _job_block(workflow, "publish-python")
    assert "environment: ${{ needs.validate.outputs.target }}" in publish_python
    assert "pypa/gh-action-pypi-publish@release/v1" in publish_python
    assert "https://test.pypi.org/legacy/" in publish_python
    assert "id-token: write" in publish_python
    assert "target == 'testpypi'" in publish_python
    assert "target == 'pypi'" in publish_python

    publish_npm = _job_block(workflow, "publish-npm")
    assert "environment: npm-release" in publish_npm
    assert "NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}" in publish_npm
    assert "npm publish" in publish_npm
    assert "--provenance" in publish_npm
    assert "id-token: write" in publish_npm


def test_release_workflow_builds_signs_and_attests_images() -> None:
    workflow = _read(RELEASE_WORKFLOW)
    docker_job = _job_block(workflow, "docker-images")
    for needle in (
        "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
        "packages: write",
        "id-token: write",
        "docker/login-action@v3",
        "docker/build-push-action@v6",
        "sbom: true",
        "provenance: mode=max",
        "anchore/sbom-action@v0",
        "format: spdx-json",
        "sigstore/cosign-installer@v3",
        "cosign sign --yes",
        "cosign attest --yes",
        "cosign verify",
        "cosign verify-attestation",
        "sbom-${{ matrix.service }}.spdx.json",
        "name: sbom-${{ matrix.service }}",
    ):
        assert needle in docker_job, f"docker-images job 缺少 {needle!r}"
    assert "service: backend" in docker_job
    assert "service: frontend" in docker_job


def test_release_workflow_creates_github_release_from_changelog_notes() -> None:
    workflow = _read(RELEASE_WORKFLOW)
    release_job = _job_block(workflow, "github-release")
    for needle in (
        "needs: [validate, python-sdk, typescript-sdk, docker-images]",
        "if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
        "contents: write",
        "name: release-notes",
        "release-notes/release-notes.md",
        'test "$TAG" = "v${VERSION}"',
        "gh release create",
        "--notes-file release-notes/release-notes.md",
        "--verify-tag",
        "release-assets/python/*",
        "release-assets/typescript/*",
        "release-assets/sbom/*",
    ):
        assert needle in release_job, f"github-release job 缺少 {needle!r}"


# ---------------------------------------------------------------------------
# 文档与升级流程
# ---------------------------------------------------------------------------


def test_releasing_doc_covers_compose_upgrade_and_supply_chain() -> None:
    assert RELEASING_DOC.is_file()
    doc = _read(RELEASING_DOC)
    for needle in (
        "git fetch --tags && git checkout vX.Y.Z && docker compose up -d --build --wait --wait-timeout 180",
        "-f docker-compose.postgres.yml -f docker-compose.ha.yml",
        "tools/pg_backup_restore.py backup",
        "curl -fsS http://127.0.0.1:8000/ready",
        "cosign verify",
        "cosign verify-attestation",
        "--certificate-identity",
        "RELEASE_PUBLISH_TARGET",
        "npm-release",
        "NPM_TOKEN",
        "TestPyPI",
        "回滚",
        "docker buildx imagetools inspect",
    ):
        assert needle in doc, f"docs/releasing.md 缺少 {needle!r}"


def test_docs_link_release_guide_and_registry_installs() -> None:
    launch = _read(REPO_ROOT / "docs" / "launch-checklist.md")
    assert "releasing.md" in launch
    readme = _read(REPO_ROOT / "README.md")
    assert "./docs/releasing.md" in readme
    quickstart = _read(REPO_ROOT / "docs" / "quickstart.md")
    assert "pip install shadowagent" in quickstart
    assert "npm install shadowagent" in quickstart
    assert (REPO_ROOT / "sdk" / "python" / "README.md").is_file()
    assert "sdk/python/README.md" in readme
