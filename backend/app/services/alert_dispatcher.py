"""Quantum email daily digest & emergency 'Morse code' priority alert dispatcher."""

import smtplib
from email.message import EmailMessage
import httpx
from app.core.config import get_settings
from app.models.cti import (
    DailyDigestReport,
    EmergencyAlertPayload,
    LookalikeDomain,
    Severity,
    ThreatItem,
)

# Morse-style priority tag for critical alerts ("SOS" = ... --- ...)
MORSE_SOS_TAG = "[... --- ...] PRIORITY-ALPHA"


def build_emergency_payload(threat: ThreatItem) -> EmergencyAlertPayload:
    """Formats an emergency alert with custom Morse-code-style priority headers."""
    settings = get_settings()
    code_header = f"{settings.emergency_code_word} | {MORSE_SOS_TAG}"
    subject = f"{code_header} — {threat.severity.value.upper()}: {threat.title}"
    body = (
        f"EMERGENCY CODE: {settings.emergency_code_word}\n"
        f"MORSE PRIORITY: {MORSE_SOS_TAG}\n"
        f"SOURCE: {threat.source_name}\n"
        f"NEW YORK MATCH: {threat.is_new_york} ({', '.join(threat.ny_matched_signals)})\n"
        f"HORIZON ASSET MATCH: {threat.horizon_asset_match} ({', '.join(threat.matched_assets)})\n"
        f"AI TRIAGE: {threat.ai_triage_note}\n"
        f"EXCERPT: {threat.raw_excerpt[:400]}\n"
    )
    return EmergencyAlertPayload(
        code_word_header=code_header,
        morse_priority_tag=MORSE_SOS_TAG,
        recipient_email=settings.quantum_alert_email,
        sms_dispatched=bool(settings.sms_webhook_url),
        subject=subject,
        body_preview=body,
    )


async def dispatch_emergency_alert(threat: ThreatItem) -> EmergencyAlertPayload:
    """Dispatches immediate Quantum email + out-of-band SMS webhook when configured."""
    settings = get_settings()
    payload = build_emergency_payload(threat)

    if settings.smtp_host and settings.smtp_user:
        try:
            msg = EmailMessage()
            msg["Subject"] = payload.subject
            msg["From"] = settings.smtp_from
            msg["To"] = settings.quantum_alert_email
            msg["X-Priority"] = "1 (Highest)"
            msg["X-Horizon-Emergency-Code"] = settings.emergency_code_word
            msg.set_content(payload.body_preview)
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
                server.starttls()
                server.login(settings.smtp_user, settings.smtp_password)
                server.send_message(msg)
        except Exception:
            pass

    if settings.sms_webhook_url:
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(
                    settings.sms_webhook_url,
                    json={
                        "code_word": settings.emergency_code_word,
                        "morse_tag": MORSE_SOS_TAG,
                        "title": threat.title,
                        "severity": threat.severity.value,
                    },
                )
        except Exception:
            pass

    return payload


def build_daily_digest(
    threats: list[ThreatItem], lookalikes: list[LookalikeDomain]
) -> DailyDigestReport:
    """Compiles the 08:00 AM EST structured Quantum email threat digest."""
    settings = get_settings()
    ny_count = sum(1 for t in threats if t.is_new_york)
    horizon_count = sum(1 for t in threats if t.horizon_asset_match)
    crit_count = sum(1 for t in threats if t.severity == Severity.CRITICAL)

    ranked = sorted(
        threats,
        key=lambda t: (
            t.horizon_asset_match,
            t.severity == Severity.CRITICAL,
            t.is_new_york,
            t.published_at,
        ),
        reverse=True,
    )
    return DailyDigestReport(
        schedule_est=f"{settings.digest_schedule_hour_est:02d}:{settings.digest_schedule_minute_est:02d} AM EST",
        recipient_email=settings.quantum_alert_email,
        total_threats_24h=len(threats),
        ny_regional_count=ny_count,
        horizon_direct_hits=horizon_count,
        critical_alerts_count=crit_count,
        top_threats=ranked[:10],
        lookalikes_detected=lookalikes[:5],
    )
