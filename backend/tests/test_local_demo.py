"""Onboarding can run without any production environment or remote model."""

import json
import os
from pathlib import Path
from shutil import copyfile

import pytest

from env_loader import load_local_env
from tools.init_local import ROOT, SECRETS, create_local_env
from tools.perf_gate import build_env


def test_initializer_is_local_private_and_never_overwrites(tmp_path: Path) -> None:
    copyfile(ROOT / ".env.example", tmp_path / ".env.example")
    target = create_local_env(tmp_path)
    first = target.read_text(encoding="utf-8")
    settings = dict(line.split("=", 1) for line in first.splitlines() if line and not line.startswith("#"))
    assert len({settings[key] for key in SECRETS}) == len(SECRETS)
    assert all(len(settings[key]) >= 48 for key in SECRETS)
    assert "replace-with" not in first
    assert settings["SHADOW_AGENT_UPSTREAM_BASE_URL"] == ""
    assert settings["SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES"] == "true"
    assert settings["SHADOW_AGENT_ALLOW_OPEN_CONSOLE_BOOTSTRAP"] == "false"
    assert settings["SHADOW_AGENT_BACKEND_PORT"] == "127.0.0.1:8000"
    assert settings["SHADOW_AGENT_FRONTEND_PORT"] == "127.0.0.1:3000"
    assert settings["SHADOW_AGENT_ALERT_WEBHOOK_URL"] == ""
    if os.name != "nt":
        assert target.stat().st_mode & 0o077 == 0
    with pytest.raises(FileExistsError):
        create_local_env(tmp_path)
    assert target.read_text(encoding="utf-8") == first


def test_initializer_uses_matching_loopback_addresses(tmp_path: Path) -> None:
    copyfile(ROOT / ".env.example", tmp_path / ".env.example")
    target = create_local_env(tmp_path, frontend_port=13030, backend_port=18080)
    settings = dict(line.split("=", 1) for line in target.read_text().splitlines() if line and not line.startswith("#"))
    assert settings["SHADOW_AGENT_FRONTEND_PORT"] == "127.0.0.1:13030"
    assert settings["SHADOW_AGENT_BACKEND_PORT"] == "127.0.0.1:18080"
    assert settings["SHADOW_AGENT_ALLOWED_ORIGINS"] == "http://127.0.0.1:13030,http://localhost:13030"
    assert settings["SHADOW_AGENT_PUBLIC_API_BASE"] == "http://127.0.0.1:18080"
    assert settings["SHADOW_AGENT_PUBLIC_BASE_URL"] == "http://127.0.0.1:18080"
    assert settings["SHADOW_AGENT_CONSOLE_URL"] == "http://127.0.0.1:13030"


@pytest.mark.parametrize("frontend,backend", [(0, 80), (3000, 65536), (8000, 8000), (-1, 8000)])
def test_initializer_refuses_unusable_ports(tmp_path: Path, frontend: int, backend: int) -> None:
    with pytest.raises(ValueError):
        create_local_env(tmp_path, frontend_port=frontend, backend_port=backend)
    assert not (tmp_path / ".env").exists()


def test_incomplete_template_leaves_no_partial_file(tmp_path: Path) -> None:
    (tmp_path / ".env.example").write_text("SHADOW_AGENT_JWT_SECRET=placeholder")
    with pytest.raises(ValueError, match="Missing"):
        create_local_env(tmp_path)
    assert not (tmp_path / ".env").exists()


def test_local_runs_cannot_inherit_database_and_upstream_overrides(monkeypatch) -> None:
    monkeypatch.setattr("env_loader._load_env_file", lambda _: pytest.fail("read a local dotenv"))
    load_local_env()
    keys = [
        "SHADOW_AGENT_DATABASE_URL", "SHADOW_AGENT_UPSTREAM_BASE_URL",
        "SHADOW_AGENT_UPSTREAM_CHAT_COMPLETIONS_URL", "SHADOW_AGENT_ALERT_WEBHOOK_URL",
        "SHADOW_AGENT_REDIS_URL",
    ]
    for name in keys:
        monkeypatch.setenv(name, "outside")
    server = build_env("disposable.db")
    assert server["SHADOW_AGENT_DATABASE_PATH"] == "disposable.db"
    assert server["SHADOW_AGENT_LOAD_LOCAL_ENV"] == "false"
    assert all(server[name] == "" for name in keys)


def test_simulation_works_for_both_chat_protocols(client, client_headers, monkeypatch) -> None:
    monkeypatch.setenv("SHADOW_AGENT_UPSTREAM_BASE_URL", "")
    monkeypatch.setenv("SHADOW_AGENT_UPSTREAM_MODEL", "")
    monkeypatch.setenv("SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES", "true")
    assert client.get("/health").json()["proxy_mode"] == "simulated"
    model = client.get("/api/v1/models", headers=client_headers).json()["data"][0]["id"]
    assert model == "shadow-agent-simulated"
    url = "/api/v1/chat/completions"
    body = {"messages": [{"role": "user", "content": "Summarize our meeting notes."}], "model": model}
    completion = client.post(url, json=body, headers=client_headers).json()
    assert completion["shadow_agent"]["mode"] == "simulated"
    reply = client.post(url, json={**body, "stream": True}, headers=client_headers)
    assert reply.status_code == 200
    assert reply.headers["content-type"].startswith("text/event-stream")
    assert reply.headers["x-shadow-agent-mode"] == "simulated"
    frames = reply.text.strip().split("\n\n")
    assert frames[-1] == "data: [DONE]"
    chunks = [json.loads(frame.removeprefix("data: ")) for frame in frames[:-1]]
    assert all(chunk["object"] == "chat.completion.chunk" for chunk in chunks)
    assert chunks[0]["choices"][0]["delta"]["role"] == "assistant"
    assert chunks[-1]["choices"][0]["finish_reason"] == "stop"
    assert chunks[1]["choices"][0]["delta"]["content"] == completion["choices"][0]["message"]["content"]


def test_unconfigured_gateway_does_not_claim_simulation(client, client_headers, monkeypatch) -> None:
    monkeypatch.setenv("SHADOW_AGENT_UPSTREAM_BASE_URL", "")
    monkeypatch.setenv("SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES", "false")
    assert client.get("/health").json()["proxy_mode"] == "unconfigured"
    for stream in (True, False):
        reply = client.post(
            "/api/v1/chat/completions", headers=client_headers,
            json={"messages": [{"role": "user", "content": "Hello"}], "stream": stream},
        )
        assert reply.status_code == 503
