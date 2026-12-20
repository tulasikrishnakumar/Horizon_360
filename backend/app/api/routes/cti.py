"""API routes for Module 1: NY Regional CTI & AI Brand Monitoring."""

from datetime import datetime, time, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.security import verify_internal_api_key
from app.db.database import get_db
from app.db.models import EmailLogModel
from app.models.cti import (
    CTISource,
    DailyDigestReport,
    EmailLogEntry,
    EmergencyAlertPayload,
    LookalikeDomain,
    ReportCadence,
    ScheduledReportPreview,
    ThreatItem,
)
from app.services.alert_dispatcher import (
    build_cadence_report,
    build_daily_digest,
    dispatch_emergency_alert,
    send_scheduled_report,
)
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


@router.get("/reports/preview", response_model=ScheduledReportPreview)
async def preview_scheduled_report(
    cadence: ReportCadence = Query(default=ReportCadence.DAILY),
) -> ScheduledReportPreview:
    """Previews Daily, Weekly, 15-Day, or Monthly Module 1 email report format."""
    threats = await list_threats()
    lookalikes = check_lookalike_domains()
    return build_cadence_report(cadence, threats, lookalikes)


@router.post("/reports/dispatch", dependencies=[Depends(verify_internal_api_key)])
async def dispatch_cadence_report(
    cadence: ReportCadence = Query(default=ReportCadence.DAILY),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    """Builds, dispatches, and logs the selected cadence report."""
    threats = await list_threats()
    lookalikes = check_lookalike_domains()
    report = build_cadence_report(cadence, threats, lookalikes)
    sent_via_smtp = send_scheduled_report(report)
    status_label = "sent_smtp" if sent_via_smtp else "compiled_dry_run"

    log_row = EmailLogModel(
        cadence=cadence.value,
        sender_email=report.sender_email,
        recipient_email=report.recipient_email,
        subject=report.subject,
        delivery_status=status_label,
        html_body=report.html_body,
        text_body=report.text_body,
    )
    db.add(log_row)
    await db.commit()
    await db.refresh(log_row)

    return {
        "id": log_row.id,
        "cadence": cadence.value,
        "from": report.sender_email,
        "to": report.recipient_email,
        "subject": report.subject,
        "sent_via_smtp": sent_via_smtp,
        "delivery_status": status_label,
    }


@router.get("/reports/history", response_model=list[EmailLogEntry])
async def get_report_mail_history(
    cadence: ReportCadence | None = Query(default=None),
    date: str | None = Query(default=None, description="Filter by YYYY-MM-DD"),
    tz_offset_minutes: int = Query(default=0, description="Browser JS getTimezoneOffset() in minutes"),
    db: AsyncSession = Depends(get_db),
) -> list[EmailLogEntry]:
    """Returns persisted log history of sent/dispatched Module 1 threat report emails."""
    stmt = select(EmailLogModel)
    if cadence is not None:
        stmt = stmt.where(EmailLogModel.cadence == cadence.value)
    if date:
        try:
            parsed_date = datetime.strptime(date, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid date format. Use YYYY-MM-DD.",
            )
        # JS getTimezoneOffset() = UTC - local_time (e.g. -330 for IST +05:30)
        offset = timedelta(minutes=tz_offset_minutes)
        start_dt = datetime.combine(parsed_date, time.min, tzinfo=timezone.utc) + offset
        end_dt = datetime.combine(parsed_date, time.max, tzinfo=timezone.utc) + offset
        stmt = stmt.where(EmailLogModel.sent_at >= start_dt, EmailLogModel.sent_at <= end_dt)

    rows = (await db.execute(stmt.order_by(desc(EmailLogModel.id)).limit(100))).scalars().all()
    return [
        EmailLogEntry(
            id=r.id,
            cadence=r.cadence,
            sender_email=r.sender_email,
            recipient_email=r.recipient_email,
            subject=r.subject,
            delivery_status=r.delivery_status,
            html_body=r.html_body,
            text_body=r.text_body,
            sent_at=r.sent_at,
        )
        for r in rows
    ]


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
