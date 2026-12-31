"""Console authentication, managed API keys, JWT and password hashing."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import os
import re
import secrets
import time
from typing import Any

import jwt as pyjwt
from fastapi import HTTPException, Request, status
from fastapi.security.utils import get_authorization_scheme_param

from app.utils import utc_now
from database import SessionLocal
from models import ConsoleUser, ManagedApiKey

from .principal import ADMIN_ROLES, CLIENT_ROLES, Principal
from .rate_limit import _normalize_source_host

PASSWORD_HASH_ITERATIONS = 120_000
MANAGED_API_KEY_PREFIX = "sak"


def _env_secret(name: str) -> str | None:
    value = os.getenv(name)
    if value and value.strip():
        return value.strip()
    return None


def _jwt_secret() -> str | None:
    # The JWT signing key must be configured explicitly. Deriving it from the
    # static API keys would let any client-key holder forge admin JWTs, so that
    # fallback has been removed (console login now requires SHADOW_AGENT_JWT_SECRET).
    return _env_secret("SHADOW_AGENT_JWT_SECRET")


def _api_key_pepper() -> str | None:
    configured = _env_secret("SHADOW_AGENT_API_KEY_PEPPER")
    if configured:
        return configured

    # Fallback chain preserves hashes created by earlier versions:
    # explicit pepper -> JWT secret -> derived from static API keys.
    jwt_secret = _env_secret("SHADOW_AGENT_JWT_SECRET")
    if jwt_secret:
        return jwt_secret

    admin_key = _env_secret("SHADOW_AGENT_ADMIN_API_KEY") or ""
    client_key = _env_secret("SHADOW_AGENT_CLIENT_API_KEY") or ""
    if not admin_key and not client_key:
        return None

    return hashlib.sha256(f"{admin_key}|{client_key}|shadow-agent-jwt".encode("utf-8")).hexdigest()


def _unauthorized(message: str = "Authentication required.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail={"error": "unauthorized", "message": message},
        headers={"WWW-Authenticate": "Bearer"},
    )


def _forbidden(message: str = "Insufficient permissions.") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={"error": "forbidden", "message": message},
    )


def _auth_not_configured() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "error": "auth_not_configured",
            "message": (
                "Set SHADOW_AGENT_ADMIN_API_KEY, SHADOW_AGENT_CLIENT_API_KEY, "
                "SHADOW_AGENT_JWT_SECRET, or create managed API keys before using protected endpoints."
            ),
        },
    )


def _api_key_pepper_not_configured() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail={
            "error": "api_key_pepper_not_configured",
            "message": (
                "Set SHADOW_AGENT_API_KEY_PEPPER or SHADOW_AGENT_JWT_SECRET before "
                "creating or verifying managed API keys."
            ),
        },
    )


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        PASSWORD_HASH_ITERATIONS,
    )
    return f"pbkdf2_sha256${PASSWORD_HASH_ITERATIONS}${salt}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations_text, salt, expected_hash = stored_hash.split("$", 3)
    except ValueError:
        return False

    if algorithm != "pbkdf2_sha256":
        return False

    try:
        iterations = int(iterations_text)
    except ValueError:
        return False

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        iterations,
    )
    return hmac.compare_digest(derived.hex(), expected_hash)


def _hash_managed_api_key(raw_key: str) -> str:
    pepper = _api_key_pepper()
    if not pepper:
        raise _api_key_pepper_not_configured()
    return hashlib.sha256(f"{pepper}:{raw_key}".encode("utf-8")).hexdigest()


def _request_source_label(request: Request) -> str:
    forwarded_for = request.headers.get("x-forwarded-for", "")
    forwarded = request.headers.get("forwarded", "")
    real_ip = request.headers.get("x-real-ip", "")

    candidates: list[tuple[str, str]] = []
    if forwarded_for:
        first_forwarded = forwarded_for.split(",", 1)[0].strip()
        if first_forwarded:
            candidates.append((first_forwarded, "x-forwarded-for"))

    if forwarded:
        match = re.search(r"for=(?:\"?\[?)([^;,\]\" ]+)", forwarded, flags=re.IGNORECASE)
        if match:
            candidates.append((match.group(1).strip(), "forwarded"))

    if real_ip:
        candidates.append((real_ip.strip(), "x-real-ip"))

    if request.client and request.client.host:
        candidates.append((request.client.host.strip(), "direct"))

    for raw_value, source in candidates:
        normalized = _normalize_source_host(raw_value)
        if not normalized:
            continue
        try:
            ipaddress.ip_address(normalized)
            return f"{normalized}|{source}"
        except ValueError:
            if normalized.lower() == "unknown":
                continue
            return f"{normalized}|{source}"

    return "unknown|unknown"


def generate_managed_api_key(role: str) -> tuple[str, str, str]:
    key_prefix = f"{MANAGED_API_KEY_PREFIX}_{role[:3].lower()}_{secrets.token_hex(4)}"
    key_secret = secrets.token_urlsafe(32)
    raw_key = f"{key_prefix}.{key_secret}"
    return raw_key, key_prefix, _hash_managed_api_key(raw_key)


def create_jwt(
    subject: str,
    role: str,
    expires_in_seconds: int = 60 * 60 * 12,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, int]:
    secret = _jwt_secret()
    if not secret:
        raise _auth_not_configured()
    if len(secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "weak_jwt_secret",
                "message": "SHADOW_AGENT_JWT_SECRET must be at least 32 characters.",
            },
        )

    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "iat": now,
        "nbf": now,
        "exp": now + max(60, expires_in_seconds),
    }
    if extra_claims:
        payload.update(extra_claims)

    token = pyjwt.encode(payload, secret, algorithm="HS256")
    return token, payload["exp"]


def _verify_jwt(token: str) -> Principal | None:
    secret = _jwt_secret()
    if not secret:
        return None
    if len(secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "error": "weak_jwt_secret",
                "message": "SHADOW_AGENT_JWT_SECRET must be at least 32 characters.",
            },
        )

    try:
        payload = pyjwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            options={"require": ["exp", "sub"]},
        )
    except pyjwt.ExpiredSignatureError:
        raise _unauthorized("JWT has expired.")
    except pyjwt.ImmatureSignatureError:
        raise _unauthorized("JWT is not valid yet.")
    except pyjwt.InvalidAlgorithmError:
        raise _unauthorized("Unsupported JWT header.")
    except pyjwt.PyJWTError:
        raise _unauthorized("Invalid or malformed JWT.")

    role = str(payload.get("role", "client"))
    subject = str(payload.get("sub", "jwt-subject"))

    org_id: int | None = None
    raw_org_id = payload.get("org_id")
    if isinstance(raw_org_id, int):
        org_id = raw_org_id
    elif isinstance(raw_org_id, str) and raw_org_id.isdigit():
        try:
            org_id = int(raw_org_id)
        except ValueError:
            org_id = None

    org_role = payload.get("org_role")
    org_role = str(org_role) if org_role else None

    return Principal(
        subject=subject,
        role=role,
        auth_method="jwt",
        org_id=org_id,
        org_role=org_role,
    )


def _verify_api_key(request: Request, bearer_credentials: str = "") -> Principal | None:
    presented = (
        request.headers.get("x-api-key")
        or request.headers.get("x-admin-api-key")
        or request.headers.get("x-client-api-key")
        or bearer_credentials
    )
    if not presented:
        return None

    managed_api_key = _verify_managed_api_key(request, presented)
    if managed_api_key is not None:
        return managed_api_key

    admin_key = _env_secret("SHADOW_AGENT_ADMIN_API_KEY")
    client_key = _env_secret("SHADOW_AGENT_CLIENT_API_KEY")

    if admin_key and hmac.compare_digest(presented, admin_key):
        return Principal(subject="api-key-admin", role="admin", auth_method="api_key")
    if client_key and hmac.compare_digest(presented, client_key):
        return Principal(subject="api-key-client", role="client", auth_method="api_key")

    raise _unauthorized("Invalid API key.")


def _verify_managed_api_key(request: Request, presented: str) -> Principal | None:
    if "." not in presented:
        return None

    key_prefix = presented.split(".", 1)[0].strip()
    if not key_prefix.startswith(f"{MANAGED_API_KEY_PREFIX}_"):
        return None

    db = SessionLocal()
    try:
        api_key = (
            db.query(ManagedApiKey)
            .filter(ManagedApiKey.key_prefix == key_prefix)
            .one_or_none()
        )
        if api_key is None:
            return None
        if not api_key.is_active:
            raise _unauthorized("Managed API key is revoked.")
        if api_key.expires_at is not None and api_key.expires_at <= utc_now():
            raise _unauthorized("Managed API key has expired.")
        if not hmac.compare_digest(api_key.key_hash, _hash_managed_api_key(presented)):
            raise _unauthorized("Invalid API key.")

        api_key.last_used_at = utc_now()
        api_key.last_used_by = _request_source_label(request)
        db.commit()
        return Principal(
            subject=f"managed-api-key:{api_key.id}",
            role=api_key.role,
            auth_method="managed_api_key",
            org_id=api_key.org_id,
            api_key_id=api_key.id,
            key_prefix=api_key.key_prefix,
        )
    finally:
        db.close()


def _managed_api_keys_configured() -> bool:
    db = SessionLocal()
    try:
        item = (
            db.query(ManagedApiKey.id)
            .filter(ManagedApiKey.is_active.is_(True))
            .limit(1)
            .one_or_none()
        )
        return item is not None
    except Exception:
        return False
    finally:
        db.close()


def _verify_console_user_active(principal: Principal) -> Principal:
    """Re-check console user state so disabled users lose access immediately.

    Also re-validates the claimed organization: if the user was removed from
    the organization (or the organization was deleted) the token's org claims
    go stale, and every org-scoped request must be rejected.
    """

    prefix = "console-user:"
    if not principal.subject.startswith(prefix):
        return principal

    try:
        user_id = int(principal.subject[len(prefix):])
    except ValueError:
        raise _unauthorized("Invalid console user token.")

    db = SessionLocal()
    try:
        user = db.query(ConsoleUser).filter(ConsoleUser.id == user_id).one_or_none()
        if user is not None and principal.org_id is not None:
            from models import OrganizationMembership

            membership = (
                db.query(OrganizationMembership)
                .filter(
                    OrganizationMembership.user_id == user_id,
                    OrganizationMembership.org_id == principal.org_id,
                )
                .one_or_none()
            )
            if membership is None:
                raise _unauthorized(
                    "Your account no longer has access to this organization."
                )
            if principal.org_role is not None and membership.role != principal.org_role:
                principal = Principal(
                    subject=principal.subject,
                    role=principal.role,
                    auth_method=principal.auth_method,
                    org_id=principal.org_id,
                    org_role=membership.role,
                )
    finally:
        db.close()

    if user is None or not user.is_active:
        raise _unauthorized("Console user is inactive or no longer exists.")
    return principal


def _looks_like_jwt(credentials: str) -> bool:
    """Heuristic: real JWTs are `header.payload.signature` (two dots)."""
    return credentials.count(".") == 2


def _authenticate(request: Request) -> Principal:
    authorization = request.headers.get("authorization")
    scheme, credentials = get_authorization_scheme_param(authorization)
    bearer_credentials = credentials if scheme.lower() == "bearer" and credentials else ""

    # Bearer tokens that look like a JWT must verify as one (errors surface
    # immediately). Anything else (e.g. `sak_...` managed keys or plain env
    # keys sent by OpenAI-style SDKs) falls through to the API-key path.
    if bearer_credentials and _looks_like_jwt(bearer_credentials):
        principal = _verify_jwt(bearer_credentials)
        if principal:
            return _verify_console_user_active(principal)

    principal = _verify_api_key(request, bearer_credentials=bearer_credentials)
    if principal:
        return principal

    if any(
        _env_secret(name)
        for name in (
            "SHADOW_AGENT_ADMIN_API_KEY",
            "SHADOW_AGENT_CLIENT_API_KEY",
            "SHADOW_AGENT_JWT_SECRET",
        )
    ) or _managed_api_keys_configured():
        raise _unauthorized()
    raise _auth_not_configured()


async def require_admin(request: Request) -> Principal:
    principal = _authenticate(request)
    if principal.role not in ADMIN_ROLES:
        raise _forbidden("Admin role required.")
    return principal


async def require_client(request: Request) -> Principal:
    principal = _authenticate(request)
    if principal.role not in CLIENT_ROLES:
        raise _forbidden("Gateway client role required.")
    return principal
