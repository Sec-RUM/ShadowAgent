"""Optional authorization immediately before an Agent dispatches a tool."""

from typing import Any
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Response
from sqlalchemy import update
from sqlalchemy.orm import Session

from app.approvals import APPROVAL_TTL, canonical_parameters, execution_binding
from app.audit import _record_admin_action
from app.config import _unknown_tool_allowed
from app.controls import Principal, _api_key_pepper
from app.dlp import redact_for_log
from app.rate_limits import enforce_data_plane_rate_limit
from app.schemas import ToolAuthorizationRequest
from app.security import behavior_risk_check, permission_control
from app.utils import utc_now
from database import get_db
from models import ApprovalRequest

router = APIRouter(prefix="/api/v1/tools", tags=["tool execution"])


@router.post("/authorize")
def authorize_tool(
    payload: ToolAuthorizationRequest,
    response: Response,
    principal: Principal = Depends(enforce_data_plane_rate_limit),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if principal.auth_method != "managed_api_key" or principal.role not in {"client", "gateway"}:
        raise HTTPException(403, detail="A managed client or gateway key is required.")
    try:
        arguments = canonical_parameters(payload.parameters)
    except ValueError as exc:
        raise HTTPException(422, detail="Tool parameters must be finite JSON values.") from exc

    policy = permission_control(
        payload.tool_name, payload.parameters, db, principal.org_id, unknown_tool_allowed=_unknown_tool_allowed()
    )
    risk = behavior_risk_check("", "", payload.tool_name, payload.parameters)
    if not risk.allowed or (not policy.allowed and policy.reason != "admin_approval_required"):
        raise HTTPException(403, detail={"error": "tool_denied", "reason": risk.reason if not risk.allowed else policy.reason})
    if policy.allowed and payload.approval_id is None:
        return {"authorized": True}

    pepper = _api_key_pepper()
    if not pepper:
        raise HTTPException(503, detail="Approval signing is unavailable.")
    binding = execution_binding(principal, payload.tool_name, arguments, pepper)
    now = utc_now()

    if payload.approval_id is None:
        approval_id = str(uuid4())
        db.add(
            ApprovalRequest(
                org_id=principal.org_id,
                request_id=approval_id,
                tool_name=payload.tool_name,
                threat_type="Tool execution approval",
                reason=policy.reason,
                original_prompt=redact_for_log(arguments),
                execution_binding=binding,
                created_at=now,
            )
        )
        db.commit()
        response.status_code = 202
        return {
            "authorized": False,
            "approval_id": approval_id,
            "expires_at": (now + APPROVAL_TTL).isoformat() + "Z",
        }

    approval_id = str(payload.approval_id)
    result = db.execute(
        update(ApprovalRequest)
        .where(
            ApprovalRequest.request_id == approval_id,
            ApprovalRequest.org_id == principal.org_id,
            ApprovalRequest.status == "approved",
            ApprovalRequest.execution_binding == binding,
            ApprovalRequest.execution_consumed_at.is_(None),
            ApprovalRequest.created_at > now - APPROVAL_TTL,
        )
        .values(execution_consumed_at=now)
    )
    if result.rowcount != 1:
        raise HTTPException(409, detail={"error": "approval_unavailable"})
    _record_admin_action(db, action="tool_execution_authorized", target=f"approval:{approval_id}", principal=principal)
    db.commit()
    return {"authorized": True}
