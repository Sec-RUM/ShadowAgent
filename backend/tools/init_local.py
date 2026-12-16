"""Create a local-only simulated demo configuration without replacing any file."""

from __future__ import annotations

import argparse
import os
import secrets
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECRETS = (
    "SHADOW_AGENT_JWT_SECRET",
    "SHADOW_AGENT_ADMIN_API_KEY",
    "SHADOW_AGENT_CLIENT_API_KEY",
    "SHADOW_AGENT_API_KEY_PEPPER",
    "SHADOW_AGENT_CONSOLE_BOOTSTRAP_TOKEN",
)


def create_local_env(root: Path, *, frontend_port: int = 3000, backend_port: int = 8000) -> Path:
    if not all(1 <= port <= 65535 for port in (frontend_port, backend_port)):
        raise ValueError("Ports must be in the range 1 to 65535")
    if frontend_port == backend_port:
        raise ValueError("Frontend and backend ports must be different")
    console = f"127.0.0.1:{frontend_port}"
    api = f"127.0.0.1:{backend_port}"
    template = (root / ".env.example").read_text(encoding="utf-8")
    settings = {
        **{name: secrets.token_urlsafe(48) for name in SECRETS},
        "SHADOW_AGENT_UPSTREAM_BASE_URL": "",
        "SHADOW_AGENT_UPSTREAM_API_KEY": "",
        "SHADOW_AGENT_UPSTREAM_MODEL": "",
        "SHADOW_AGENT_ALLOW_SIMULATED_RESPONSES": "true",
        "SHADOW_AGENT_ALLOW_OPEN_CONSOLE_BOOTSTRAP": "false",
        "SHADOW_AGENT_BACKEND_PORT": api,
        "SHADOW_AGENT_FRONTEND_PORT": console,
        "SHADOW_AGENT_CONSOLE_URL": f"http://{console}",
        "SHADOW_AGENT_ALLOWED_ORIGINS": f"http://{console},http://localhost:{frontend_port}",
        "SHADOW_AGENT_PUBLIC_BASE_URL": f"http://{api}",
        "SHADOW_AGENT_PUBLIC_API_BASE": f"http://{api}",
    }
    lines = [
        "# Local simulation only. Keep this file private.",
        "COMPOSE_PROJECT_NAME=shadowagent-local",
        "SHADOW_AGENT_DATABASE_PATH=shadowagent-local.db",
    ]
    for line in template.splitlines():
        key = line.partition("=")[0]
        if key in settings:
            lines.append(f"{key}={settings.pop(key)}")
        elif not line.startswith("#"):
            lines.append(line)
    if settings:
        raise ValueError(f"Missing .env.example settings: {', '.join(sorted(settings))}")

    target = root / ".env"
    # O_EXCL also refuses symlinks and races with a second initializer.
    fd = os.open(target, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
        output.write("\n".join(lines) + "\n")
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frontend-port", type=int, default=3000, help="Console host port (default: 3000)")
    parser.add_argument("--backend-port", type=int, default=8000, help="Gateway host port (default: 8000)")
    args = parser.parse_args()
    try:
        create_local_env(ROOT, frontend_port=args.frontend_port, backend_port=args.backend_port)
    except ValueError as error:
        parser.error(str(error))
    except FileExistsError:
        print("Existing .env left unchanged. Review it before starting the stack.")
        return 1
    print("Created .env for a loopback-only Compose demo with simulated model replies.")
    print(f"Run docker compose up -d --build --wait, then open http://127.0.0.1:{args.frontend_port}")
    print("Use SHADOW_AGENT_CONSOLE_BOOTSTRAP_TOKEN from .env for the first registration.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
