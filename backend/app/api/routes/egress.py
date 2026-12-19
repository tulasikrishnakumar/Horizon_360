"""API routes for Module 5: Zero Trust Egress Guardrails."""

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from app.core.security import verify_internal_api_key
from app.models.egress import EgressMode, EgressOverview, OutboundInspectRequest, QuarantineEvent
from app.services.egress_engine import (
    get_egress_overview,
    inspect_outbound_flow,
    set_egress_mode,
    update_quarantine_status,
)

router = APIRouter(prefix="/api/v1/egress", tags=["Module 5 - Zero Trust Egress"])


class ModeUpdateRequest(BaseModel):
    mode: EgressMode


class QuarantineActionRequest(BaseModel):
    status: str


@router.get("/overview", response_model=EgressOverview)
async def egress_overview() -> EgressOverview:
    return get_egress_overview()


@router.post("/mode", dependencies=[Depends(verify_internal_api_key)])
async def change_egress_mode(payload: ModeUpdateRequest) -> dict[str, str]:
    mode = set_egress_mode(payload.mode)
    return {"mode": mode.value}


@router.post("/inspect", dependencies=[Depends(verify_internal_api_key)])
async def inspect_flow(payload: OutboundInspectRequest) -> dict:
    evt = inspect_outbound_flow(payload)
    return {"allowed": evt is None, "quarantine_event": evt}


@router.post("/quarantine/{event_id}/action", response_model=QuarantineEvent, dependencies=[Depends(verify_internal_api_key)])
async def quarantine_action(event_id: str, payload: QuarantineActionRequest) -> QuarantineEvent:
    evt = update_quarantine_status(event_id, payload.status)
    if not evt:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Quarantine event not found")
    return evt
