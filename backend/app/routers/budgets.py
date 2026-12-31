"""Budget policy management: CRUD with live period usage status.

Budgets match traffic by optional organization / API key / model selectors
(``NULL`` = any) and cap per-day or per-month usage on tokens and/or estimated
USD cost. Reaching a hard limit rejects model requests with HTTP 402
(``dimension="budget"``); crossing the soft threshold emits one alert per
budget per period. Enforcement lives in ``app.budgets`` and runs inside the
model request pipeline.

Access control mirrors the other admin resources:

- platform principals (static env keys) see and manage every budget;
- organization admins see their own organization's budgets plus
  platform-shared rows (``org_id IS NULL``), which stay read-only for them;
- mutations require ``require_org_admin`` (platform admin, or owner/admin of
  the active organization); a plain member cannot edit budgets.

Scope selectors are immutable after creation; ``PATCH`` only edits name,
period, limits, soft threshold and enabled. Every mutation writes an
``AuditLog`` admin action via ``_record_admin_action``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.audit import _record_admin_action
from app.budgets import (
    BudgetStatus,
    compute_budget_status,
    invalidate_budget_cache,
)
from app.controls import Principal, require_admin
from app.metrics import clear_budget_metrics
from app.schemas import BudgetPolicyCreateRequest, BudgetPolicyUpdateRequest
from app.tenancy import (
    can_manage_row,
    org_owned_query,
    require_org_admin,
    scoped_query,
)
from app.utils import _utc_timestamp
from database import get_db
from models import BudgetPolicy, ManagedApiKey, Organization

router = APIRouter(prefix="/api/v1/budgets", tags=["budgets"])

_SCOPE_FIELDS = ("org_id", "api_key_id", "model")


def _not_found() -> HTTPException:
    return HTTPException(
        status_code=404,
        detail={"error": "budget_not_found", "message": "Budget policy does not exist."},
    )


def _load_budget(db: Session, principal: Principal, budget_id: int) -> BudgetPolicy:
    policy = (
        scoped_query(db, BudgetPolicy, principal)
        .filter(BudgetPolicy.id == budget_id)
        .one_or_none()
    )
    if policy is None:
        raise _not_found()
    return policy


def _assert_manageable(principal: Principal, policy: BudgetPolicy) -> None:
    if not can_manage_row(principal, policy):
        raise HTTPException(
            status_code=403,
            detail={
                "error": "budget_read_only",
                "message": "Platform-shared budgets are read-only for organization admins.",
            },
        )


def _status_payload(status: BudgetStatus) -> dict[str, Any]:
    return {
        "period_key": status.period_key,
        "period_start": _utc_timestamp(status.period_start),
        "period_end": _utc_timestamp(status.period_end),
        "tokens_used": status.tokens_used,
        "cost_usd_used": status.cost_usd_used,
        "unpriced_requests": status.unpriced_requests,
        "token_usage_percent": status.token_usage_percent,
        "cost_usage_percent": status.cost_usage_percent,
        "soft_threshold_reached": status.soft_threshold_reached,
        "hard_limit_exceeded": status.hard_limit_exceeded,
    }


def _serialize_budget(
    db: Session, policy: BudgetPolicy, principal: Principal
) -> dict[str, Any]:
    return {
        "id": policy.id,
        "org_id": policy.org_id,
        "api_key_id": policy.api_key_id,
        "model": policy.model,
        "name": policy.name,
        "period": policy.period,
        "token_limit": policy.token_limit,
        "cost_limit_usd": policy.cost_limit_usd,
        "soft_threshold_percent": policy.soft_threshold_percent,
        "enabled": bool(policy.enabled),
        "last_soft_alert_period": policy.last_soft_alert_period,
        "can_manage": can_manage_row(principal, policy),
        "created_at": _utc_timestamp(policy.created_at),
        "updated_at": _utc_timestamp(policy.updated_at),
        "status": _status_payload(compute_budget_status(db, policy)),
    }


def _validate_api_key_scope(
    db: Session,
    principal: Principal,
    api_key_id: int | None,
    org_id: int | None,
) -> None:
    if api_key_id is None:
        return
    if principal.org_id is not None:
        api_key = (
            org_owned_query(db, ManagedApiKey, principal)
            .filter(ManagedApiKey.id == api_key_id)
            .one_or_none()
        )
    else:
        api_key = (
            db.query(ManagedApiKey).filter(ManagedApiKey.id == api_key_id).one_or_none()
        )
    if api_key is None:
        raise HTTPException(
            status_code=404,
            detail={
                "error": "api_key_not_found",
                "message": "Managed API key does not exist.",
            },
        )
    if org_id is not None and api_key.org_id != org_id:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "budget_scope_mismatch",
                "message": "api_key_id belongs to a different organization than org_id.",
            },
        )


def _resolve_create_scope(
    db: Session,
    principal: Principal,
    payload: BudgetPolicyCreateRequest,
) -> tuple[int | None, int | None, str | None]:
    if principal.org_id is not None:
        if payload.org_id is not None and payload.org_id != principal.org_id:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": "forbidden",
                    "message": "Organization admins may only create budgets for their own organization.",
                },
            )
        org_id: int | None = principal.org_id
    else:
        org_id = payload.org_id
        if (
            org_id is not None
            and db.query(Organization).filter(Organization.id == org_id).one_or_none()
            is None
        ):
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_org", "message": "Organization does not exist."},
            )
    _validate_api_key_scope(db, principal, payload.api_key_id, org_id)
    return org_id, payload.api_key_id, payload.model


def _apply_update(policy: BudgetPolicy, payload: BudgetPolicyUpdateRequest) -> None:
    fields = payload.model_fields_set

    for scope_field in _SCOPE_FIELDS:
        if scope_field not in fields:
            continue
        incoming = getattr(payload, scope_field)
        if scope_field == "model" and isinstance(incoming, str):
            incoming = incoming.strip() or None
        if incoming != getattr(policy, scope_field):
            raise HTTPException(
                status_code=400,
                detail={
                    "error": "budget_scope_immutable",
                    "message": (
                        "Budget scope (org_id, api_key_id, model) cannot be changed; "
                        "create a new budget instead."
                    ),
                },
            )

    if "name" in fields and payload.name is not None:
        name = payload.name.strip()
        if not name:
            raise HTTPException(
                status_code=400,
                detail={"error": "invalid_name", "message": "Budget name cannot be empty."},
            )
        policy.name = name
    if "period" in fields and payload.period is not None:
        policy.period = payload.period
    if "token_limit" in fields:
        policy.token_limit = payload.token_limit
    if "cost_limit_usd" in fields:
        policy.cost_limit_usd = payload.cost_limit_usd
    if "soft_threshold_percent" in fields and payload.soft_threshold_percent is not None:
        policy.soft_threshold_percent = payload.soft_threshold_percent
    if "enabled" in fields and payload.enabled is not None:
        policy.enabled = payload.enabled

    if policy.token_limit is None and policy.cost_limit_usd is None:
        raise HTTPException(
            status_code=400,
            detail={
                "error": "budget_limit_required",
                "message": "At least one of token_limit or cost_limit_usd must be set.",
            },
        )


def _audit_details(policy: BudgetPolicy) -> dict[str, Any]:
    return {
        "name": policy.name,
        "org_id": policy.org_id,
        "api_key_id": policy.api_key_id,
        "model": policy.model,
        "period": policy.period,
        "token_limit": policy.token_limit,
        "cost_limit_usd": policy.cost_limit_usd,
        "soft_threshold_percent": policy.soft_threshold_percent,
        "enabled": bool(policy.enabled),
    }


@router.get("")
def list_budgets(
    principal: Principal = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policies = (
        scoped_query(db, BudgetPolicy, principal)
        .order_by(BudgetPolicy.id.asc())
        .all()
    )
    return {
        "items": [_serialize_budget(db, policy, principal) for policy in policies],
        "can_manage_platform": principal.org_id is None,
    }


@router.post("")
def create_budget(
    payload: BudgetPolicyCreateRequest,
    principal: Principal = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    name = payload.name.strip()
    if not name:
        raise HTTPException(
            status_code=400,
            detail={"error": "invalid_name", "message": "Budget name cannot be empty."},
        )
    org_id, api_key_id, model = _resolve_create_scope(db, principal, payload)
    policy = BudgetPolicy(
        org_id=org_id,
        api_key_id=api_key_id,
        model=model,
        name=name,
        period=payload.period,
        token_limit=payload.token_limit,
        cost_limit_usd=payload.cost_limit_usd,
        soft_threshold_percent=payload.soft_threshold_percent,
        enabled=payload.enabled,
    )
    db.add(policy)
    db.flush()
    _record_admin_action(
        db,
        action="budget_created",
        target=f"budget:{policy.id}",
        principal=principal,
        details=_audit_details(policy),
        org_id=policy.org_id,
    )
    db.commit()
    db.refresh(policy)
    invalidate_budget_cache()
    return {"item": _serialize_budget(db, policy, principal)}


@router.patch("/{budget_id}")
def update_budget(
    budget_id: int,
    payload: BudgetPolicyUpdateRequest,
    principal: Principal = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _load_budget(db, principal, budget_id)
    _assert_manageable(principal, policy)
    _apply_update(policy, payload)
    _record_admin_action(
        db,
        action="budget_updated",
        target=f"budget:{policy.id}",
        principal=principal,
        details=_audit_details(policy),
        org_id=policy.org_id,
    )
    db.commit()
    db.refresh(policy)
    invalidate_budget_cache()
    clear_budget_metrics(policy.id)
    return {"item": _serialize_budget(db, policy, principal)}


@router.delete("/{budget_id}")
def delete_budget(
    budget_id: int,
    principal: Principal = Depends(require_org_admin),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = _load_budget(db, principal, budget_id)
    _assert_manageable(principal, policy)
    name = policy.name
    _record_admin_action(
        db,
        action="budget_deleted",
        target=f"budget:{budget_id}",
        principal=principal,
        details={"name": name, "org_id": policy.org_id},
        org_id=policy.org_id,
    )
    db.delete(policy)
    db.commit()
    invalidate_budget_cache()
    clear_budget_metrics(budget_id)
    return {"deleted": True, "id": budget_id, "name": name}
