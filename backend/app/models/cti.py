"""Pydantic models for Module 1: NY Regional CTI & AI Brand Monitoring."""

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Sector(str, Enum):
    HEALTHCARE = "healthcare"
    FINANCIAL = "financial"
    MUNICIPAL = "municipal"
    COMMERCIAL = "commercial"
    UNKNOWN = "unknown"


class SourceType(str, Enum):
    TOR_ONION = "tor_onion"
    PASTE_SITE = "paste_site"
    UNDERGROUND_FORUM = "underground_forum"
    TELEGRAM = "telegram"
    PUBLIC_FEED = "public_feed"
    CT_LOGS = "ct_logs"


class ReportCadence(str, Enum):
    DAILY = "daily"
    WEEKLY = "weekly"
    FIFTEEN_DAY = "15day"
    MONTHLY = "monthly"


class CTISource(BaseModel):
    id: str
    name: str
    source_type: SourceType
    url: str
    enabled: bool = True
    requires_tor: bool = False
    status: str = "operational"
    last_checked: datetime | None = None


class ExtractedIOCs(BaseModel):
    ips: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    cves: list[str] = Field(default_factory=list)
    hashes: list[str] = Field(default_factory=list)


class ThreatItem(BaseModel):
    id: str
    source_id: str
    source_name: str
    title: str
    summary: str
    raw_excerpt: str
    published_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    is_new_york: bool = False
    ny_matched_signals: list[str] = Field(default_factory=list)
    sector: Sector = Sector.UNKNOWN
    horizon_asset_match: bool = False
    matched_assets: list[str] = Field(default_factory=list)
    severity: Severity = Severity.MEDIUM
    ai_triage_note: str = ""
    iocs: ExtractedIOCs = Field(default_factory=ExtractedIOCs)
    emergency_triggered: bool = False


class LookalikeDomain(BaseModel):
    domain: str
    base_domain: str
    technique: str
    risk_score: int
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    dns_resolves: bool = False


class EmergencyAlertPayload(BaseModel):
    code_word_header: str
    morse_priority_tag: str
    recipient_email: str
    sms_dispatched: bool
    subject: str
    body_preview: str
    triggered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class DailyDigestReport(BaseModel):
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    schedule_est: str = "08:00 AM EST"
    sender_email: str = "tulasikrishna@team.cyberprivilege.com"
    recipient_email: str
    total_threats_24h: int
    ny_regional_count: int
    horizon_direct_hits: int
    critical_alerts_count: int
    top_threats: list[ThreatItem] = Field(default_factory=list)
    lookalikes_detected: list[LookalikeDomain] = Field(default_factory=list)


class ScheduledReportPreview(BaseModel):
    cadence: ReportCadence
    window_label: str
    schedule_est: str
    sender_email: str
    recipient_email: str
    subject: str
    total_threats: int
    ny_regional_count: int
    horizon_direct_hits: int
    critical_count: int
    top_threats: list[ThreatItem] = Field(default_factory=list)
    lookalikes_detected: list[LookalikeDomain] = Field(default_factory=list)
    text_body: str
    html_body: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EmailLogEntry(BaseModel):
    id: int
    cadence: str
    sender_email: str
    recipient_email: str
    subject: str
    delivery_status: str
    html_body: str = ""
    text_body: str = ""
    sent_at: datetime
