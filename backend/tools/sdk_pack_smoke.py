"""Python SDK 打包产物校验与安装 smoke。

验证 ``python -m build`` 产出的 wheel/sdist 元数据与文件清单，然后把 wheel
安装到隔离环境（或 ``--offline`` 的目标目录）中对本地 HTTP 替身跑一遍同步 /
异步客户端 smoke。CI 与发布流水线在 ``twine check`` 之后执行本脚本。

用法::

    python tools/sdk_pack_smoke.py --wheel ../sdk/python/dist/shadowagent-0.4.1-py3-none-any.whl
    python tools/sdk_pack_smoke.py --wheel ... --sdist ../sdk/python/dist/shadowagent-0.4.1.tar.gz
    python tools/sdk_pack_smoke.py --offline   # 无网络本地校验（复用当前环境依赖）
"""

from __future__ import annotations

import argparse
import asyncio
import email.parser
import importlib.metadata
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import tomllib
import venv
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SDK_DIR = REPO_ROOT / "sdk" / "python"
MODEL = "sdk-pack-smoke-model"
API_KEY = "sak_smoke.test"


def _sdk_version() -> str:
    data = tomllib.loads((SDK_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    return str(data["project"]["version"])


def validate_wheel(wheel: Path, expected_version: str) -> list[str]:
    """检查 wheel 文件名、METADATA 与必需文件。"""
    errors: list[str] = []
    if not wheel.exists():
        return [f"wheel 不存在：{wheel}"]
    if not wheel.name.startswith(f"shadowagent-{expected_version}-") or not wheel.name.endswith(".whl"):
        errors.append(
            f"wheel 文件名 {wheel.name!r} 与版本 {expected_version} 不匹配"
            "（期望 shadowagent-<version>-*.whl）"
        )
    try:
        with zipfile.ZipFile(wheel) as archive:
            names = archive.namelist()
            metadata_names = [name for name in names if name.endswith(".dist-info/METADATA")]
            if not metadata_names:
                errors.append("wheel 缺少 *.dist-info/METADATA")
                return errors
            metadata_text = archive.read(metadata_names[0]).decode("utf-8")
    except zipfile.BadZipFile:
        return [f"{wheel} 不是有效的 wheel（zip）文件"]

    metadata = email.parser.Parser().parsestr(metadata_text)
    if metadata.get("Name") != "shadowagent":
        errors.append(f"METADATA Name={metadata.get('Name')!r}（期望 shadowagent）")
    if metadata.get("Version") != expected_version:
        errors.append(
            f"METADATA Version={metadata.get('Version')!r}（期望 {expected_version}）"
        )
    if "3.10" not in (metadata.get("Requires-Python") or ""):
        errors.append(f"METADATA Requires-Python={metadata.get('Requires-Python')!r}（期望 >=3.10）")
    requires = metadata.get_all("Requires-Dist") or []
    if not any(str(item).lower().startswith("httpx") for item in requires):
        errors.append(f"METADATA 缺少 httpx 依赖声明：{requires!r}")
    license_expression = metadata.get("License-Expression") or ""
    has_license_file = any("LICENSE" in name.upper() for name in names)
    if license_expression != "Apache-2.0" and not has_license_file:
        errors.append("wheel 缺少 Apache-2.0 许可证元数据/文件")
    description = metadata.get("Description") or metadata.get_payload() or ""
    if "ShadowAgent" not in description:
        errors.append("METADATA 缺少 README 长描述（project.readme 未生效）")
    for required in ("shadowagent/__init__.py", "shadowagent/client.py"):
        if required not in names:
            errors.append(f"wheel 缺少源码文件 {required}")
    return errors


def validate_sdist(sdist: Path, expected_version: str) -> list[str]:
    """检查 sdist 根目录、README/LICENSE 与包源码是否齐全。"""
    errors: list[str] = []
    if not sdist.exists():
        return [f"sdist 不存在：{sdist}"]
    if not sdist.name.startswith(f"shadowagent-{expected_version}") or not sdist.name.endswith(".tar.gz"):
        errors.append(
            f"sdist 文件名 {sdist.name!r} 与版本 {expected_version} 不匹配"
            "（期望 shadowagent-<version>.tar.gz）"
        )
    prefix = f"shadowagent-{expected_version}/"
    try:
        with tarfile.open(sdist, "r:gz") as archive:
            names = {member.name for member in archive.getmembers() if member.isfile()}
    except tarfile.TarError:
        return [f"{sdist} 不是有效的 tar.gz 文件"]
    for required in (
        "pyproject.toml",
        "README.md",
        "LICENSE",
        "PKG-INFO",
        "shadowagent/__init__.py",
        "shadowagent/client.py",
    ):
        if prefix + required not in names:
            errors.append(f"sdist 缺少 {required}")
    return errors


class _FixtureHandler(BaseHTTPRequestHandler):
    """最小网关替身：覆盖 models / chat / stream / 403 / 工具授权 / analyze。"""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/api/v1/models":
            self._send_json(200, {"object": "list", "data": [{"id": MODEL}]})
        else:
            self._send_json(404, {"detail": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length) or b"{}")
        if self.path == "/api/v1/chat/completions":
            content = json.dumps(payload.get("messages", []))
            if "__blocked__" in content:
                self._send_json(
                    403,
                    {
                        "detail": {
                            "error": "shadow_agent_intercepted",
                            "request_id": "req-pack-smoke",
                            "layer": "semantic",
                            "reason": "fixture block",
                            "risk_score": 0.91,
                            "category": "prompt_injection",
                            "recommended_action": "block",
                        }
                    },
                )
                return
            if payload.get("stream"):
                chunk = {
                    "id": "resp-smoke",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {"index": 0, "delta": {"content": "installed-smoke"}, "finish_reason": "stop"}
                    ],
                }
                body = f"data: {json.dumps(chunk)}\r\n\r\ndata: [DONE]\r\n\r\n".encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self._send_json(
                200,
                {
                    "id": "resp-smoke",
                    "object": "chat.completion",
                    "choices": [
                        {
                            "index": 0,
                            "message": {"role": "assistant", "content": "installed-smoke"},
                            "finish_reason": "stop",
                        }
                    ],
                },
            )
            return
        if self.path == "/api/v1/tools/authorize":
            if "approval_id" not in payload:
                self._send_json(
                    202,
                    {
                        "authorized": False,
                        "approval_id": "apr-smoke",
                        "expires_at": "2026-12-31T00:00:00Z",
                    },
                )
            elif payload.get("approval_id") == "apr-smoke":
                self._send_json(200, {"authorized": True})
            else:
                self._send_json(409, {"detail": "approval unavailable"})
            return
        if self.path == "/api/v1/analyze":
            self._send_json(
                200,
                {"decision": "allow", "risk_score": 0.0, "request_id": "req-analyze"},
            )
            return
        self._send_json(404, {"detail": "not found"})


def run_installed_smoke(expected_version: str, install_root: Path) -> None:
    """在已安装环境（子进程）中导入包并跑同步/异步客户端 smoke。"""
    for key in ("NO_PROXY", "no_proxy"):
        os.environ[key] = "127.0.0.1,localhost,::1"

    import shadowagent
    from shadowagent import (
        ApprovalUnavailableError,
        AsyncShadowAgentClient,
        ShadowAgentBlockedError,
        ShadowAgentClient,
    )

    package_file = Path(shadowagent.__file__).resolve()
    if not package_file.is_relative_to(install_root.resolve()):
        raise AssertionError(
            f"导入的 shadowagent 来自 {package_file}，不在安装目录 {install_root} 下"
            "（可能被源码目录遮蔽，打包 smoke 无效）"
        )
    installed_version = importlib.metadata.version("shadowagent")
    if installed_version != expected_version:
        raise AssertionError(
            f"importlib.metadata.version('shadowagent')={installed_version}，期望 {expected_version}"
        )
    if shadowagent.__version__ != expected_version:
        raise AssertionError(
            f"shadowagent.__version__={shadowagent.__version__}，期望 {expected_version}"
        )

    server = ThreadingHTTPServer(("127.0.0.1", 0), _FixtureHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    messages = [{"role": "user", "content": "status?"}]
    try:
        with ShadowAgentClient(base_url, API_KEY) as client:
            if client.models() != [MODEL]:
                raise AssertionError("models() 未返回替身模型")
            reply = client.chat(messages, model=MODEL)
            if reply["choices"][0]["message"]["content"] != "installed-smoke":
                raise AssertionError("同步 chat() 响应不符合预期")
            with client.stream_chat(messages, model=MODEL) as stream:
                lines = [line for line in stream.iter_lines() if line]
            if not any("installed-smoke" in line for line in lines) or lines[-1] != "data: [DONE]":
                raise AssertionError(f"同步 stream_chat() 帧不完整：{lines!r}")
            try:
                client.chat([{"role": "user", "content": "__blocked__"}], model=MODEL)
            except ShadowAgentBlockedError as exc:
                if exc.request_id != "req-pack-smoke" or exc.reason != "fixture block":
                    raise AssertionError(f"403 决策字段丢失：{exc.decision!r}") from exc
            else:
                raise AssertionError("403 响应未抛出 ShadowAgentBlockedError")
            pending = client.authorize_tool("read_summary", {"chapter": 2})
            if bool(pending) or pending.approval_id != "apr-smoke":
                raise AssertionError(f"待审批授权结果异常：{pending!r}")
            granted = client.authorize_tool(
                "read_summary", {"chapter": 2}, approval_id=pending.approval_id
            )
            if not granted.authorized:
                raise AssertionError("带 approval_id 重试未获授权")
            try:
                client.authorize_tool("read_summary", {"chapter": 2}, approval_id="bad")
            except ApprovalUnavailableError:
                pass
            else:
                raise AssertionError("无效 approval_id 未触发 ApprovalUnavailableError")
            if client.analyze("hello").get("decision") != "allow":
                raise AssertionError("analyze() 响应异常")

        async def verify_async() -> None:
            async with AsyncShadowAgentClient(base_url, API_KEY) as client:
                if await client.models() != [MODEL]:
                    raise AssertionError("异步 models() 未返回替身模型")
                reply = await client.chat(messages, model=MODEL)
                if reply["choices"][0]["message"]["content"] != "installed-smoke":
                    raise AssertionError("异步 chat() 响应不符合预期")
                async with client.stream_chat(messages, model=MODEL) as stream:
                    lines = [line async for line in stream.aiter_lines() if line]
                if not any("installed-smoke" in line for line in lines) or lines[-1] != "data: [DONE]":
                    raise AssertionError(f"异步 stream_chat() 帧不完整：{lines!r}")

        asyncio.run(verify_async())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    print(
        f"PASS installed Python SDK smoke (v{installed_version} from {package_file.parent})"
    )


def _venv_python(venv_dir: Path) -> Path:
    if os.name == "nt":
        return venv_dir / "Scripts" / "python.exe"
    return venv_dir / "bin" / "python"


def _smoke_env(extra_pythonpath: str | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("NO_PROXY", "no_proxy"):
        env[key] = "127.0.0.1,localhost,::1"
    if extra_pythonpath:
        existing = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            extra_pythonpath + os.pathsep + existing if existing else extra_pythonpath
        )
    return env


def install_and_run(
    wheel: Path, expected_version: str, workdir: Path, *, offline: bool
) -> None:
    script = Path(__file__).resolve()
    if offline:
        target = workdir / "site"
        install = subprocess.run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                "--no-deps",
                "--target",
                str(target),
                str(wheel),
            ],
            capture_output=True,
            text=True,
        )
        if install.returncode != 0:
            raise RuntimeError(f"pip install --target 失败：\n{install.stdout}\n{install.stderr}")
        command = [
            sys.executable,
            str(script),
            "--run-installed",
            "--expected-version",
            expected_version,
            "--install-root",
            str(target),
        ]
        env = _smoke_env(str(target))
        cwd = workdir
    else:
        venv_dir = workdir / "venv"
        venv.EnvBuilder(with_pip=True, clear=True).create(venv_dir)
        python = _venv_python(venv_dir)
        install = subprocess.run(
            [
                str(python),
                "-m",
                "pip",
                "install",
                "--disable-pip-version-check",
                "--no-input",
                str(wheel),
            ],
            capture_output=True,
            text=True,
        )
        if install.returncode != 0:
            raise RuntimeError(f"隔离 venv 安装 wheel 失败：\n{install.stdout}\n{install.stderr}")
        command = [
            str(python),
            str(script),
            "--run-installed",
            "--expected-version",
            expected_version,
            "--install-root",
            str(venv_dir),
        ]
        env = _smoke_env()
        cwd = workdir
    smoke = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
    if smoke.stdout:
        print(smoke.stdout, end="")
    if smoke.returncode != 0:
        if smoke.stderr:
            print(smoke.stderr, end="", file=sys.stderr)
        raise RuntimeError(f"已安装包 smoke 失败（退出码 {smoke.returncode}）")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", help="待校验的 wheel 路径（默认 sdk/python/dist/shadowagent-<version>-*.whl）")
    parser.add_argument("--sdist", help="可选：同时校验 sdist 路径")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="离线模式：pip install --no-deps --target 并复用当前解释器的依赖（CI 使用隔离 venv）",
    )
    parser.add_argument("--expected-version", help=argparse.SUPPRESS)
    parser.add_argument("--install-root", help=argparse.SUPPRESS)
    parser.add_argument("--run-installed", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args.run_installed:
        if not args.expected_version or not args.install_root:
            parser.error("--run-installed 需要 --expected-version 与 --install-root")
        run_installed_smoke(args.expected_version, Path(args.install_root))
        return 0

    expected_version = args.expected_version or _sdk_version()
    wheel = (
        Path(args.wheel)
        if args.wheel
        else SDK_DIR / "dist" / f"shadowagent-{expected_version}-py3-none-any.whl"
    )
    errors = validate_wheel(wheel, expected_version)
    if args.sdist:
        errors.extend(validate_sdist(Path(args.sdist), expected_version))
    if errors:
        for error in errors:
            print(f"PACKAGE ERROR: {error}", file=sys.stderr)
        return 1
    print(f"wheel metadata OK: {wheel.name} (v{expected_version})")
    if args.sdist:
        print(f"sdist contents OK: {Path(args.sdist).name}")
    try:
        with tempfile.TemporaryDirectory(prefix="shadowagent-sdk-pack-") as tmp:
            install_and_run(wheel, expected_version, Path(tmp), offline=args.offline)
    except (RuntimeError, AssertionError, OSError) as exc:
        print(f"PACKAGE SMOKE FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"PASS Python SDK package smoke: {wheel.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
