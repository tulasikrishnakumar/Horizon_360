"""Pydantic models for Module 5: Zero Trust Data Exfiltration Control & Egress Guardrails."""

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field


class EgressMode(str, Enum):
    AUDIT_LEARNING = "audit_learning"
    STRICT_DENY_ALL = "strict_deny_all"


class AllowlistRule(BaseModel):
    id: str
    destination: str
    port: int
    protocol: str
    category: str
    fqdn_aware: bool = True


class QuarantineEvent(BaseModel):
    id: str
    source_host: str
    destination: str
    port: int
    anomaly_type: str
    detail: str
    status: str = "quarantined"
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class OutboundInspectRequest(BaseModel):
    source_host: str
    destination: str
    port: int
    protocol: str = "TCP"
    payload_sample: str = ""


class EgressOverview(BaseModel):
    mode: EgressMode
    default_policy: str = "DENY ALL (Zero Trust Outbound)"
    allowlist: list[AllowlistRule]
    quarantined_flows: list[QuarantineEvent]
    nftables_preview: list[str]
