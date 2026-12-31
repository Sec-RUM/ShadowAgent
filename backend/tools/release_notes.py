"""发布元数据校验与 GitHub Release 说明生成。

单一来源规则：后端 ``main.py``、Python SDK（``pyproject.toml`` 与
``__version__``）、TypeScript SDK、前端 ``package.json`` 与锁文件顶层版本
必须一致；``CHANGELOG.md`` 必须包含当前版本带日期的段落和 ``[Unreleased]``。
Release 说明只从 ``CHANGELOG.md`` 的对应版本段渲染，tag（``vX.Y.Z``）必须与
版本号一致，避免「tag 打了、包版本没改」或「Release 说明与版本对不上」。

用法（在 ``backend/`` 下）::

    python tools/release_notes.py --check
    python tools/release_notes.py --check --tag v0.4.1
    python tools/release_notes.py --tag v0.4.1 --output release-notes.md
    python tools/release_notes.py --print-version
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
CHANGELOG_PATH = REPO_ROOT / "CHANGELOG.md"
DEFAULT_REPOSITORY = "Sec-RUM/ShadowAgent"

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")
TAG_RE = re.compile(r"^v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?)$")
SECTION_RE = re.compile(r"^##\s+\[([^\]]+)\](?:\s+-\s+(.+?))?\s*$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class ReleaseError(RuntimeError):
    """发布元数据或 CHANGELOG 不满足发版条件。"""


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _backend_version() -> str:
    text = _read(REPO_ROOT / "backend" / "main.py")
    match = re.search(r"FastAPI\((.*?)\)", text, re.S)
    if not match:
        raise ReleaseError("未在 backend/main.py 找到 FastAPI(...) 构造调用")
    version = re.search(r'version\s*=\s*"([^"]+)"', match.group(1))
    if not version:
        raise ReleaseError("未在 FastAPI(...) 中找到 version=...")
    return version.group(1)


def _sdk_pyproject_version() -> str:
    data = tomllib.loads(_read(REPO_ROOT / "sdk" / "python" / "pyproject.toml"))
    return str(data["project"]["version"])


def _sdk_init_version() -> str:
    match = re.search(
        r'__version__\s*=\s*"([^"]+)"',
        _read(REPO_ROOT / "sdk" / "python" / "shadowagent" / "__init__.py"),
    )
    if not match:
        raise ReleaseError("未在 sdk/python/shadowagent/__init__.py 找到 __version__")
    return match.group(1)


def _sdk_ts_version() -> str:
    data = json.loads(_read(REPO_ROOT / "sdk" / "typescript" / "package.json"))
    return str(data["version"])


def _frontend_version() -> str:
    data = json.loads(_read(REPO_ROOT / "frontend" / "package.json"))
    return str(data["version"])


def _frontend_lock_version() -> str:
    data = json.loads(_read(REPO_ROOT / "frontend" / "package-lock.json"))
    return str(data["version"])


def _frontend_lock_root_version() -> str:
    data = json.loads(_read(REPO_ROOT / "frontend" / "package-lock.json"))
    return str(data.get("packages", {}).get("", {}).get("version", ""))


def collect_versions() -> dict[str, str]:
    """返回所有版本号位置的当前值（顺序稳定，便于错误信息定位）。"""
    return {
        "backend/main.py (FastAPI version=)": _backend_version(),
        "sdk/python/pyproject.toml (project.version)": _sdk_pyproject_version(),
        "sdk/python/shadowagent/__init__.py (__version__)": _sdk_init_version(),
        "sdk/typescript/package.json (version)": _sdk_ts_version(),
        "frontend/package.json (version)": _frontend_version(),
        "frontend/package-lock.json (version)": _frontend_lock_version(),
        'frontend/package-lock.json (packages[""].version)': _frontend_lock_root_version(),
    }


def version_errors(versions: dict[str, str] | None = None) -> list[str]:
    """检查版本号是否全部一致且为语义化版本。"""
    values = versions or collect_versions()
    errors: list[str] = []
    distinct = set(values.values())
    if len(distinct) != 1:
        detail = "\n".join(f"  {location} = {value}" for location, value in values.items())
        errors.append(f"版本号漂移（应统一为同一值）：\n{detail}")
    for location, value in values.items():
        if not SEMVER_RE.fullmatch(value):
            errors.append(f"{location} 的版本号 {value!r} 不是语义化版本（期望 x.y.z）")
    return errors


def current_version(versions: dict[str, str] | None = None) -> str:
    values = versions or collect_versions()
    return values["backend/main.py (FastAPI version=)"]


def normalize_tag(tag: str) -> str:
    """把 ``v0.4.1`` / ``0.4.1`` 规范化为版本号；非法 tag 抛 ``ReleaseError``。"""
    match = TAG_RE.fullmatch(tag.strip())
    if not match:
        raise ReleaseError(f"tag {tag!r} 不是合法的发布 tag（期望 vX.Y.Z 或 X.Y.Z）")
    return match.group(1)


def parse_sections(text: str) -> list[dict[str, Any]]:
    """解析 ``## [version] - date`` 二级标题及其正文。"""
    lines = text.splitlines()
    headings: list[tuple[int, re.Match[str]]] = []
    for index, line in enumerate(lines):
        match = SECTION_RE.match(line)
        if match:
            headings.append((index, match))
    sections: list[dict[str, Any]] = []
    for position, (index, match) in enumerate(headings):
        end = headings[position + 1][0] if position + 1 < len(headings) else len(lines)
        body_lines = lines[index + 1 : end]
        sections.append(
            {
                "name": match.group(1),
                "date": (match.group(2) or "").strip() or None,
                "body": "\n".join(body_lines).strip(),
                "line": index + 1,
            }
        )
    return sections


def changelog_errors(version: str, text: str) -> list[str]:
    """校验当前版本段、发布日期与 Unreleased 段。"""
    errors: list[str] = []
    sections = parse_sections(text)
    names = [section["name"] for section in sections]
    if "Unreleased" not in names:
        errors.append("CHANGELOG.md 缺少 [Unreleased] 段 —— 新变更应先记录在那里")
    if names.count("Unreleased") > 1:
        errors.append("CHANGELOG.md 存在多个 [Unreleased] 段")

    matching = [section for section in sections if section["name"] == version]
    if not matching:
        errors.append(
            f"CHANGELOG.md 中缺少 [{version}] 段 —— 发版时请先补条目再打 tag"
        )
    elif len(matching) > 1:
        errors.append(f"CHANGELOG.md 中存在多个 [{version}] 段")
    else:
        section = matching[0]
        date = section["date"]
        if not date:
            errors.append(f"[{version}] 段缺少发布日期（期望 '## [{version}] - YYYY-MM-DD'）")
        elif not DATE_RE.fullmatch(date):
            errors.append(f"[{version}] 段的日期 {date!r} 不是 YYYY-MM-DD")
        else:
            try:
                dt.date.fromisoformat(date)
            except ValueError:
                errors.append(f"[{version}] 段的日期 {date!r} 不是有效日期")
        body_lines = [line.strip() for line in section["body"].splitlines() if line.strip()]
        content_lines = [line for line in body_lines if not line.startswith("#")]
        if not content_lines:
            errors.append(f"[{version}] 段正文为空 —— Release 说明不能是空模板")
        elif not any(line.startswith(("- ", "* ")) for line in content_lines):
            errors.append(f"[{version}] 段正文没有列表条目（期望至少一条 '- ...' 变更记录）")

    for section in sections:
        if section["name"] == "Unreleased":
            continue
        if not section["date"]:
            errors.append(f"[{section['name']}] 段缺少发布日期（第 {section['line']} 行）")
        elif not DATE_RE.fullmatch(section["date"]):
            errors.append(
                f"[{section['name']}] 段的日期 {section['date']!r} 不是 YYYY-MM-DD（第 {section['line']} 行）"
            )
        else:
            try:
                dt.date.fromisoformat(section["date"])
            except ValueError:
                errors.append(
                    f"[{section['name']}] 段的日期 {section['date']!r} 不是有效日期（第 {section['line']} 行）"
                )
    return errors


def extract_release_section(version: str, text: str | None = None) -> tuple[str, str]:
    """返回 ``(发布日期, 正文)``；缺失或为空时抛 ``ReleaseError``。"""
    changelog = text if text is not None else _read(CHANGELOG_PATH)
    sections = [section for section in parse_sections(changelog) if section["name"] == version]
    if not sections:
        raise ReleaseError(f"CHANGELOG.md 中缺少 [{version}] 段")
    if len(sections) > 1:
        raise ReleaseError(f"CHANGELOG.md 中存在多个 [{version}] 段")
    section = sections[0]
    if not section["date"] or not section["body"]:
        raise ReleaseError(f"[{version}] 段缺少日期或正文，无法生成 Release 说明")
    return str(section["date"]), str(section["body"])


def render_release_notes(
    version: str,
    date: str,
    body: str,
    *,
    repository: str = DEFAULT_REPOSITORY,
) -> str:
    """按固定模板渲染 Release 说明（正文来自 CHANGELOG 对应版本段）。"""
    owner = repository.split("/")[0].lower()
    image_prefix = f"ghcr.io/{owner}/shadowagent"
    repo_url = f"https://github.com/{repository}"
    return (
        f"# ShadowAgent v{version}\n\n"
        f"> 发布日期：{date} · 本说明由 `CHANGELOG.md` 自动生成\n\n"
        f"{body.strip()}\n\n"
        "---\n\n"
        "## 安装与校验\n\n"
        "```bash\n"
        f"pip install shadowagent=={version}\n"
        f"npm install shadowagent@{version}\n"
        f"docker pull {image_prefix}-backend:v{version}\n"
        f"docker pull {image_prefix}-frontend:v{version}\n"
        "```\n\n"
        "容器镜像以 Sigstore cosign（keyless）签名，并附带 SBOM 与 provenance 证明；\n"
        f"验证方法见 {repo_url}/blob/main/docs/releasing.md。\n\n"
        f"完整变更历史：{repo_url}/blob/main/CHANGELOG.md\n"
    )


def build_release_notes(
    tag: str | None = None,
    *,
    repository: str | None = None,
    changelog_text: str | None = None,
    versions: dict[str, str] | None = None,
) -> str:
    """校验版本/tag/CHANGELOG 后生成 Release 说明；任何不一致抛 ``ReleaseError``。"""
    values = versions or collect_versions()
    errors = version_errors(values)
    version = current_version(values)
    if tag is not None:
        try:
            tagged_version = normalize_tag(tag)
        except ReleaseError as exc:
            errors.append(str(exc))
        else:
            if tagged_version != version:
                errors.append(f"tag {tag!r} 对应版本 {tagged_version}，与仓库版本号 {version} 不一致")
    changelog_text = changelog_text if changelog_text is not None else _read(CHANGELOG_PATH)
    errors.extend(changelog_errors(version, changelog_text))
    if errors:
        raise ReleaseError("\n".join(errors))
    date, body = extract_release_section(version, changelog_text)
    resolved_repository = (
        repository
        or os.environ.get("GITHUB_REPOSITORY")
        or DEFAULT_REPOSITORY
    )
    return render_release_notes(version, date, body, repository=resolved_repository)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="待发布 tag（vX.Y.Z）；必须与仓库版本号一致")
    parser.add_argument("--output", help="把生成的 Release 说明写入该文件")
    parser.add_argument("--check", action="store_true", help="只校验版本号与 CHANGELOG，不写文件")
    parser.add_argument("--print-version", action="store_true", help="打印当前仓库版本号")
    parser.add_argument("--repository", help="GitHub 仓库 slug（默认读取 GITHUB_REPOSITORY 或内置默认值）")
    args = parser.parse_args(argv)

    try:
        if args.print_version:
            print(current_version())
            return 0
        if args.check and not args.output:
            values = collect_versions()
            errors = version_errors(values)
            version = current_version(values)
            if args.tag is not None:
                try:
                    tagged = normalize_tag(args.tag)
                except ReleaseError as exc:
                    errors.append(str(exc))
                else:
                    if tagged != version:
                        errors.append(f"tag {args.tag!r} 对应版本 {tagged}，与仓库版本号 {version} 不一致")
            errors.extend(changelog_errors(version, _read(CHANGELOG_PATH)))
            if errors:
                raise ReleaseError("\n".join(errors))
            date, _body = extract_release_section(version)
            print(f"RELEASE NOTES OK: v{version} ({date})")
            return 0
        notes = build_release_notes(args.tag, repository=args.repository)
        if args.output:
            output = Path(args.output)
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(notes, encoding="utf-8")
            print(f"RELEASE NOTES WRITTEN: {output}")
        elif not args.check:
            print(notes, end="")
    except ReleaseError as exc:
        print(f"RELEASE ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
