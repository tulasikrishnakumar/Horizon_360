"""API routes for Module 1: NY Regional CTI & AI Brand Monitoring."""

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from app.core.security import verify_internal_api_key
from app.models.cti import (
    CTISource,
    DailyDigestReport,
    EmergencyAlertPayload,
    LookalikeDomain,
    ThreatItem,
)
from app.services.alert_dispatcher import build_daily_digest, dispatch_emergency_alert
from app.services.lookalike_monitor import check_lookalike_domains
from app.services.scraper_engine import DEFAULT_SOURCES, process_raw_signal, run_cti_scan

router = APIRouter(prefix="/api/v1/cti", tags=["Module 1 - NY CTI"])

# In-memory store for rapid Sprint 1 operation (backed by Postgres/TimescaleDB in production)
_THREAT_STORE: list[ThreatItem] = []


class IngestSignalRequest(BaseModel):
    source_id: str = "manual-feed"
    source_name: str = "Manual / Webhook Intel"
    title: str
    raw_text: str


@router.get("/sources", response_model=list[CTISource])
async def list_cti_sources() -> list[CTISource]:
    """Returns all 10+ configured adversarial and public CTI sources."""
    return DEFAULT_SOURCES


@router.get("/threats", response_model=list[ThreatItem])
async def list_threats(
    ny_only: bool = Query(default=False),
    horizon_only: bool = Query(default=False),
) -> list[ThreatItem]:
    """Returns ingested and AI-triaged threats, initializing baseline scan if empty."""
    global _THREAT_STORE
    if not _THREAT_STORE:
        _THREAT_STORE = await run_cti_scan(include_live_feeds=False)

    results = _THREAT_STORE
    if ny_only:
        results = [t for t in results if t.is_new_york]
    if horizon_only:
        results = [t for t in results if t.horizon_asset_match]
    return results


@router.post("/scan", response_model=list[ThreatItem], dependencies=[Depends(verify_internal_api_key)])
async def trigger_cti_scan(include_live_feeds: bool = True) -> list[ThreatItem]:
    """Runs an on-demand CTI scan across configured feeds."""
    global _THREAT_STORE
    _THREAT_STORE = await run_cti_scan(include_live_feeds=include_live_feeds)
    return _THREAT_STORE


@router.post("/ingest", response_model=ThreatItem, dependencies=[Depends(verify_internal_api_key)])
async def ingest_custom_signal(payload: IngestSignalRequest) -> ThreatItem:
    """Ingests a raw signal, scrubs PHI, detects NY/Horizon hits, and triggers alerts if critical."""
    global _THREAT_STORE
    item = await process_raw_signal(
        payload.source_id, payload.source_name, payload.title, payload.raw_text
    )
    _THREAT_STORE.insert(0, item)
    if item.emergency_triggered:
        await dispatch_emergency_alert(item)
    return item


@router.get("/lookalikes", response_model=list[LookalikeDomain])
async def get_lookalike_domains() -> list[LookalikeDomain]:
    """Checks AI-phishing and typosquat lookalike domains for horizonfamilymedgroup.com."""
    return check_lookalike_domains()


@router.get("/digest/preview", response_model=DailyDigestReport)
async def preview_daily_digest() -> DailyDigestReport:
    """Previews the 08:00 AM EST Quantum email daily threat digest."""
    threats = await list_threats()
    lookalikes = check_lookalike_domains()
    return build_daily_digest(threats, lookalikes)


@router.post("/alerts/test-emergency", response_model=EmergencyAlertPayload, dependencies=[Depends(verify_internal_api_key)])
async def test_emergency_morse_alert() -> EmergencyAlertPayload:
    """Fires a test emergency 'Morse code' alert to verify Quantum email & SMS routing."""
    sample = await process_raw_signal(
        "drill-test",
        "Phase 1 Emergency Notification Drill",
        "DRILL: Simulated Horizon Family Medical Group credential leak in NYC",
        "Test emergency trigger for horizonfamilymedgroup.com in Manhattan, NY 10001.",
    )
    return await dispatch_emergency_alert(sample)
