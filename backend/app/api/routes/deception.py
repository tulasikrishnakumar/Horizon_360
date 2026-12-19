"""API routes for Module 4: Deception Architecture (Honeypot & Canary Network)."""

from fastapi import APIRouter, Depends
from app.core.security import verify_internal_api_key
from app.models.deception import CanaryTriggerRequest, DeceptionOverview, HoneypotEvent
from app.services.deception_engine import get_blocklist_ips, get_deception_overview, trigger_canary_callback

router = APIRouter(prefix="/api/v1/deception", tags=["Module 4 - Deception"])


@router.get("/overview", response_model=DeceptionOverview)
async def deception_overview() -> DeceptionOverview:
    """Returns DMZ honeypot decoys, passive canary tokens, events, and blocklist."""
    return get_deception_overview()


@router.get("/blocklist", response_model=list[str])
async def export_firewall_blocklist() -> list[str]:
    """Exports attacker IPs captured by honeypots for perimeter firewall blocking."""
    return get_blocklist_ips()


@router.post("/canary/trigger", response_model=HoneypotEvent, dependencies=[Depends(verify_internal_api_key)])
async def record_canary_callback(payload: CanaryTriggerRequest) -> HoneypotEvent:
    """Records a passive canary token callback (IP, UA) and updates blocklist."""
    return trigger_canary_callback(payload)
