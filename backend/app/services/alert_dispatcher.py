"""Quantum email scheduled reports (Daily, Weekly, 15-Day, Monthly) & Morse alerts."""

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from html import escape
import smtplib
import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.config import get_settings
from app.db.models import EmailLogModel
from app.models.cti import (
    DailyDigestReport,
    EmergencyAlertPayload,
    LookalikeDomain,
    ReportCadence,
    ScheduledReportPreview,
    Severity,
    ThreatItem,
)

# Morse-style priority tag for critical alerts ("SOS" = ... --- ...)
MORSE_SOS_TAG = "[... --- ...] PRIORITY-ALPHA"

CADENCE_META: dict[ReportCadence, tuple[str, str, str]] = {
    ReportCadence.DAILY: (
        "Daily 24-Hour Threat Briefing",
        "Daily at 08:00 AM EST",
        "DAILY-CTI",
    ),
    ReportCadence.WEEKLY: (
        "Weekly 7-Day Threat Trend Summary",
        "Every Monday at 08:00 AM EST",
        "WEEKLY-CTI",
    ),
    ReportCadence.FIFTEEN_DAY: (
        "15-Day Bi-Weekly Executive Intelligence Digest",
        "1st & 16th of Month at 08:00 AM EST",
        "15DAY-CTI",
    ),
    ReportCadence.MONTHLY: (
        "Monthly 30-Day Strategic Threat & Risk Report",
        "1st of Month at 08:00 AM EST",
        "MONTHLY-CTI",
    ),
}


def build_emergency_payload(threat: ThreatItem) -> EmergencyAlertPayload:
    """Formats an emergency alert with custom Morse-code-style priority headers."""
    settings = get_settings()
    code_header = f"{settings.emergency_code_word} | {MORSE_SOS_TAG}"
    subject = f"{code_header} — {threat.severity.value.upper()}: {threat.title}"
    body = (
        f"FROM: {settings.smtp_from}\n"
        f"TO: {settings.quantum_alert_email}\n"
        f"EMERGENCY CODE: {settings.emergency_code_word}\n"
        f"MORSE PRIORITY: {MORSE_SOS_TAG}\n"
        f"SOURCE: {threat.source_name}\n"
        f"NEW YORK MATCH: {threat.is_new_york} ({', '.join(threat.ny_matched_signals)})\n"
        f"HORIZON ASSET MATCH: {threat.horizon_asset_match} ({', '.join(threat.matched_assets)})\n"
        f"TRIAGE NOTE: {threat.ai_triage_note}\n"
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
            msg["Reply-To"] = settings.smtp_from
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
                        "from": settings.smtp_from,
                        "to": settings.quantum_alert_email,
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
        sender_email=settings.smtp_from,
        recipient_email=settings.quantum_alert_email,
        total_threats_24h=len(threats),
        ny_regional_count=ny_count,
        horizon_direct_hits=horizon_count,
        critical_alerts_count=crit_count,
        top_threats=ranked[:10],
        lookalikes_detected=lookalikes[:5],
    )


def build_cadence_report(
    cadence: ReportCadence,
    threats: list[ThreatItem],
    lookalikes: list[LookalikeDomain],
) -> ScheduledReportPreview:
    """Builds a structured Daily, Weekly, 15-Day, or Monthly Module 1 email report."""
    settings = get_settings()
    window_label, schedule_est, tag = CADENCE_META[cadence]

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
    )[:8]

    subject = (
        f"[{tag}] Horizon Family Medical Group — {window_label} "
        f"({crit_count} Critical | {ny_count} NY Hits)"
    )

    # Plain-text email format
    lines = [
        "HORIZON FAMILY MEDICAL GROUP — MODULE 1 THREAT INTELLIGENCE REPORT",
        f"Report Type : {window_label}",
        f"Schedule    : {schedule_est}",
        f"From        : {settings.smtp_from}",
        f"To          : {settings.quantum_alert_email}",
        "-" * 68,
        f"Total Signals : {len(threats)} | NY Regional : {ny_count} | Horizon Assets : {horizon_count} | Critical : {crit_count}",
        "-" * 68,
        "TOP PRIORITIZED THREATS:",
    ]
    for idx, t in enumerate(ranked, 1):
        lines.append(
            f"{idx}. [{t.severity.value.upper()}] {t.title} "
            f"(Source: {t.source_name} | NY={t.is_new_york} | Asset={t.horizon_asset_match})"
        )
        lines.append(f"   Action/Note: {t.ai_triage_note}")
    lines.append("-" * 68)
    lines.append("LOOKALIKE DOMAIN WATCH (horizonfamilymedgroup.com):")
    for lk in lookalikes[:4]:
        status = "LIVE DNS" if lk.dns_resolves else "Monitoring"
        lines.append(f" - {lk.domain} ({lk.technique}, Risk {lk.risk_score}, {status})")
    lines.append("-" * 68)
    lines.append("Compliance: HIPAA & NYDFS 23 NYCRR 500 | CyberPrivilege / Roblocksec Threat Intel")
    text_body = "\n".join(lines)

    # Responsive HTML email format
    threat_rows = ""
    for t in ranked:
        sev_color = "#dc2626" if t.severity == Severity.CRITICAL else ("#d97706" if t.severity == Severity.HIGH else "#2563eb")
        ny_badge = '<span style="background:#dbeafe;color:#1d4ed8;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;">NY MATCH</span>' if t.is_new_york else ""
        asset_badge = '<span style="background:#fee2e2;color:#b91c1c;padding:2px 6px;border-radius:4px;font-size:10px;font-weight:700;margin-left:4px;">HORIZON ASSET</span>' if t.horizon_asset_match else ""
        threat_rows += (
            f"<tr>"
            f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;vertical-align:top;'>"
            f"<span style='color:{sev_color};font-weight:700;font-size:11px;text-transform:uppercase;'>{escape(t.severity.value)}</span>"
            f"</td>"
            f"<td style='padding:8px;border-bottom:1px solid #e2e8f0;'>"
            f"<div style='font-weight:600;color:#0f172a;font-size:13px;'>{escape(t.title)}</div>"
            f"<div style='color:#475569;font-size:12px;margin-top:2px;'>{escape(t.ai_triage_note)}</div>"
            f"<div style='margin-top:4px;font-size:11px;color:#64748b;'>Source: {escape(t.source_name)} {ny_badge}{asset_badge}</div>"
            f"</td>"
            f"</tr>"
        )

    lookalike_rows = ""
    for lk in lookalikes[:4]:
        lk_status = "<strong style='color:#dc2626;'>LIVE DNS</strong>" if lk.dns_resolves else "<span style='color:#64748b;'>Unregistered</span>"
        lookalike_rows += (
            f"<tr>"
            f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-family:monospace;font-size:12px;'>{escape(lk.domain)}</td>"
            f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;'>{escape(lk.technique)}</td>"
            f"<td style='padding:6px 8px;border-bottom:1px solid #e2e8f0;font-size:12px;'>{lk.risk_score}/100 ({lk_status})</td>"
            f"</tr>"
        )

    html_body = f"""
<div style="font-family:'Segoe UI',Arial,sans-serif;max-width:720px;margin:0 auto;border:1px solid #cbd5e1;border-radius:10px;overflow:hidden;background:#ffffff;color:#0f172a;">
  <div style="background:#0f172a;color:#ffffff;padding:18px 22px;">
    <div style="font-size:11px;text-transform:uppercase;letter-spacing:1px;color:#38bdf8;font-weight:700;">
      Horizon 360° • Module 1 Threat Intelligence
    </div>
    <h2 style="margin:4px 0 0 0;font-size:18px;color:#ffffff;">{escape(window_label)}</h2>
    <div style="margin-top:6px;font-size:12px;color:#cbd5e1;">
      From: <strong>{escape(settings.smtp_from)}</strong> &rarr; To: <strong>{escape(settings.quantum_alert_email)}</strong>
    </div>
  </div>

  <div style="padding:16px 22px;background:#f8fafc;border-bottom:1px solid #e2e8f0;">
    <table style="width:100%;border-collapse:collapse;text-align:center;">
      <tr>
        <td style="padding:8px;background:#ffffff;border:1px solid #e2e8f0;border-radius:6px;">
          <div style="font-size:11px;color:#64748b;">Total Signals</div>
          <div style="font-size:20px;font-weight:700;color:#0f172a;">{len(threats)}</div>
        </td>
        <td style="width:8px;"></td>
        <td style="padding:8px;background:#ffffff;border:1px solid #e2e8f0;border-radius:6px;">
          <div style="font-size:11px;color:#64748b;">NY Regional</div>
          <div style="font-size:20px;font-weight:700;color:#2563eb;">{ny_count}</div>
        </td>
        <td style="width:8px;"></td>
        <td style="padding:8px;background:#ffffff;border:1px solid #e2e8f0;border-radius:6px;">
          <div style="font-size:11px;color:#64748b;">Horizon Assets</div>
          <div style="font-size:20px;font-weight:700;color:#dc2626;">{horizon_count}</div>
        </td>
        <td style="width:8px;"></td>
        <td style="padding:8px;background:#ffffff;border:1px solid #e2e8f0;border-radius:6px;">
          <div style="font-size:11px;color:#64748b;">Critical</div>
          <div style="font-size:20px;font-weight:700;color:#b91c1c;">{crit_count}</div>
        </td>
      </tr>
    </table>
  </div>

  <div style="padding:18px 22px;">
    <h3 style="margin:0 0 10px 0;font-size:14px;color:#1e3a8a;">Prioritized Threat Intelligence</h3>
    <table style="width:100%;border-collapse:collapse;">
      {threat_rows}
    </table>

    <h3 style="margin:20px 0 10px 0;font-size:14px;color:#1e3a8a;">Phishing &amp; Lookalike Domain Watch</h3>
    <table style="width:100%;border-collapse:collapse;">
      <thead>
        <tr style="background:#f1f5f9;text-align:left;font-size:11px;color:#475569;">
          <th style="padding:6px 8px;">Domain</th>
          <th style="padding:6px 8px;">Technique</th>
          <th style="padding:6px 8px;">Risk / Status</th>
        </tr>
      </thead>
      <tbody>
        {lookalike_rows}
      </tbody>
    </table>
  </div>

  <div style="padding:12px 22px;background:#f1f5f9;border-top:1px solid #e2e8f0;font-size:11px;color:#475569;">
    Schedule: <strong>{escape(schedule_est)}</strong> &bull; HIPAA &amp; NYDFS 23 NYCRR 500 Aligned &bull; Sender: {escape(settings.smtp_from)}
  </div>
</div>
""".strip()

    return ScheduledReportPreview(
        cadence=cadence,
        window_label=window_label,
        schedule_est=schedule_est,
        sender_email=settings.smtp_from,
        recipient_email=settings.quantum_alert_email,
        subject=subject,
        total_threats=len(threats),
        ny_regional_count=ny_count,
        horizon_direct_hits=horizon_count,
        critical_count=crit_count,
        top_threats=ranked,
        lookalikes_detected=lookalikes[:6],
        text_body=text_body,
        html_body=html_body,
    )


def send_scheduled_report(report: ScheduledReportPreview) -> bool:
    """Sends the HTML + plain-text report via SMTP when SMTP credentials are configured."""
    settings = get_settings()
    if not (settings.smtp_host and settings.smtp_user):
        return False

    msg = EmailMessage()
    msg["Subject"] = report.subject
    msg["From"] = report.sender_email
    msg["To"] = report.recipient_email
    msg["Reply-To"] = report.sender_email
    msg.set_content(report.text_body)
    msg.add_alternative(report.html_body, subtype="html")

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
        server.starttls()
        server.login(settings.smtp_user, settings.smtp_password)
        server.send_message(msg)
    return True


async def seed_default_email_logs(
    db: AsyncSession, threats: list[ThreatItem], lookalikes: list[LookalikeDomain]
) -> None:
    """Seeds baseline history for Daily, Weekly, 15-Day, and Monthly cadences if empty."""
    existing = (await db.execute(select(EmailLogModel).limit(1))).scalar_one_or_none()
    if existing:
        return

    now = datetime.now(timezone.utc)
    offsets = [
        (ReportCadence.DAILY, timedelta(hours=2)),
        (ReportCadence.DAILY, timedelta(days=1, hours=2)),
        (ReportCadence.WEEKLY, timedelta(days=3)),
        (ReportCadence.FIFTEEN_DAY, timedelta(days=5)),
        (ReportCadence.MONTHLY, timedelta(days=10)),
    ]
    for cadence, delta in offsets:
        rep = build_cadence_report(cadence, threats, lookalikes)
        db.add(
            EmailLogModel(
                cadence=cadence.value,
                sender_email=rep.sender_email,
                recipient_email=rep.recipient_email,
                subject=rep.subject,
                delivery_status="compiled_dry_run",
                html_body=rep.html_body,
                text_body=rep.text_body,
                sent_at=now - delta,
            )
        )
    await db.commit()
