"""API routes for Module 2: 24/7/365 Managed SOC & 360° Dashboard."""

from fastapi import APIRouter, Depends, HTTPException, status
from app.core.security import verify_internal_api_key
from app.models.soc import SOCIncident, SOCOverview, TelemetryIngestRequest
from app.services.soc_engine import (
    contain_incident,
    escalate_incident,
    get_soc_overview,
    ingest_telemetry,
    list_incidents,
)

router = APIRouter(prefix="/api/v1/soc", tags=["Module 2 - Managed SOC"])


@router.get("/overview", response_model=SOCOverview)
async def soc_overview() -> SOCOverview:
    """Returns 24/7 shift coverage, read-only connector health, and SLA metrics."""
    return get_soc_overview()


@router.get("/incidents", response_model=list[SOCIncident])
async def get_soc_incidents() -> list[SOCIncident]:
    """Lists active and contained SOC incidents with 5m/15m SLA deadlines."""
    return list_incidents()


@router.post("/ingest", response_model=SOCIncident, dependencies=[Depends(verify_internal_api_key)])
async def ingest_soc_telemetry(payload: TelemetryIngestRequest) -> SOCIncident:
    """Ingests read-only telemetry (Rapid7, Syslog, DNS, Windows) with PHI scrubbing."""
    return ingest_telemetry(payload)


@router.post("/incidents/{incident_id}/escalate", response_model=SOCIncident, dependencies=[Depends(verify_internal_api_key)])
async def trigger_5m_escalation(incident_id: str) -> SOCIncident:
    """Marks an incident escalated to executives within the 5-minute SLA."""
    inc = escalate_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return inc


@router.post("/incidents/{incident_id}/contain", response_model=SOCIncident, dependencies=[Depends(verify_internal_api_key)])
async def execute_15m_containment(incident_id: str) -> SOCIncident:
    """Executes pre-authorized remote isolation & firewall block within the 15-min IR SLA."""
    inc = contain_incident(incident_id)
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return inc
