"""Pydantic models for Module 4: Deception Architecture (Honeypot & Canary Network)."""

from datetime import datetime, timezone
from pydantic import BaseModel, Field


class DecoyService(BaseModel):
    id: str
    name: str
    protocol: str
    port: int
    vlan: str = "DMZ-VLAN-99"
    status: str = "active"
    interactions_24h: int = 0


class CanaryToken(BaseModel):
    id: str
    label: str
    decoy_file: str
    triggered_count: int = 0
    last_attacker_ip: str | None = None
    last_user_agent: str | None = None
    last_triggered_at: datetime | None = None


class HoneypotEvent(BaseModel):
    id: str
    attacker_ip: str
    decoy_service: str
    mitre_technique: str
    payload_summary: str
    ai_bot_fingerprinted: bool = False
    added_to_blocklist: bool = True
    captured_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CanaryTriggerRequest(BaseModel):
    token_id: str = "can-ehr-01"
    attacker_ip: str
    user_agent: str = "Mozilla/5.0 (compatible; Automated-Scanner/2.1)"


class DeceptionOverview(BaseModel):
    legacy_ip_mode: str = "Routed to Isolated DMZ Honeypot (VLAN 99)"
    clean_prod_ip_mode: str = "Zero Trust Microsegmented Production EHR"
    legal_boundary: str = "Strictly Passive & Observational (CFAA & NY Penal Code Compliant - Zero Hack-Back)"
    decoys: list[DecoyService]
    canaries: list[CanaryToken]
    recent_events: list[HoneypotEvent]
    blocklist_ips: list[str]
