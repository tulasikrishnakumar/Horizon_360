"""Pydantic models for Module 2: 24/7/365 Managed SOC & 360° Dashboard."""

from datetime import datetime, timedelta, timezone
from enum import Enum
from pydantic import BaseModel, Field


class IncidentSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class IncidentStatus(str, Enum):
    OPEN = "open"
    ESCALATED_5M = "escalated_5m"
    CONTAINED_15M = "contained_15m"
    RESOLVED = "resolved"


class ReadOnlyConnector(BaseModel):
    id: str
    name: str
    telemetry_type: str
    read_only: bool = True
    status: str = "connected"
    events_per_min: int = 0
    last_heartbeat: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ShiftCoverage(BaseModel):
    shift_name: str
    window_est: str
    status: str
    active_analysts: int


class SOCIncident(BaseModel):
    id: str
    title: str
    source_connector: str
    source_ip: str
    target_host: str
    geo_origin: str
    mitre_tactic: str
    severity: IncidentSeverity
    status: IncidentStatus = IncidentStatus.OPEN
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    escalation_deadline: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=5)
    )
    containment_deadline: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc) + timedelta(minutes=15)
    )
    contained_at: datetime | None = None
    ai_correlation_note: str
    prescriptive_commands: list[str] = Field(default_factory=list)
    pre_authorized_playbook: str


class TelemetryIngestRequest(BaseModel):
    source_connector: str = "rapid7-siem"
    source_ip: str
    target_host: str
    geo_origin: str = "Unknown"
    raw_log: str


class SOCOverview(BaseModel):
    shifts_24x7: list[ShiftCoverage]
    connectors: list[ReadOnlyConnector]
    open_incidents: int
    critical_incidents: int
    contained_within_sla_pct: float
    dual_verification_active: bool = True
