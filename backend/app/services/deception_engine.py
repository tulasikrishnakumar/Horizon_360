"""Module 4 Engine: Honeypot decoys, passive canary tokens, MITRE mapping & blocklist."""

from datetime import datetime, timezone
import hashlib
from app.models.deception import (
    CanaryToken,
    CanaryTriggerRequest,
    DecoyService,
    DeceptionOverview,
    HoneypotEvent,
)

DECOY_SERVICES: list[DecoyService] = [
    DecoyService(id="dec-ssh", name="Simulated Medical Bastion SSH", protocol="SSH", port=22, interactions_24h=412),
    DecoyService(id="dec-rdp", name="Simulated Admin Terminal RDP", protocol="RDP", port=3389, interactions_24h=189),
    DecoyService(id="dec-dicom", name="Synthetic Radiology DICOM Node", protocol="DICOM", port=104, interactions_24h=27),
    DecoyService(id="dec-ehr", name="Fake EHR & Synthetic Patient DB", protocol="HTTPS/SQL", port=443, interactions_24h=64),
]

CANARY_TOKENS: list[CanaryToken] = [
    CanaryToken(
        id="can-ehr-01",
        label="Synthetic Patient Billing Export",
        decoy_file="Q4_NY_Patient_Ledger_Decoy.xlsx",
        triggered_count=1,
        last_attacker_ip="185.220.101.47",
        last_user_agent="python-requests/2.31.0",
        last_triggered_at=datetime.now(timezone.utc),
    ),
    CanaryToken(
        id="can-ad-02",
        label="Decoy Domain Admin KeePass",
        decoy_file="NY_Clinic_VPN_Creds_Backup.kdbx",
        triggered_count=0,
    ),
]

_HONEYPOT_EVENTS: list[HoneypotEvent] = [
    HoneypotEvent(
        id="hp-evt-01",
        attacker_ip="185.220.101.47",
        decoy_service="Fake EHR & Synthetic Patient DB",
        mitre_technique="T1046 / T1190 - Automated AI Exploit Scanner",
        payload_summary="AI-driven scanner probed /api/ehr/export and opened decoy canary document.",
        ai_bot_fingerprinted=True,
        added_to_blocklist=True,
    ),
    HoneypotEvent(
        id="hp-evt-02",
        attacker_ip="45.155.205.91",
        decoy_service="Simulated Medical Bastion SSH",
        mitre_technique="T1110.004 - Credential Stuffing",
        payload_summary="840 automated SSH login attempts using dark-web breach dictionary.",
        ai_bot_fingerprinted=True,
        added_to_blocklist=True,
    ),
]

_BLOCKLIST_IPS: list[str] = ["185.220.101.47", "45.155.205.91"]


def get_deception_overview() -> DeceptionOverview:
    return DeceptionOverview(
        decoys=DECOY_SERVICES,
        canaries=CANARY_TOKENS,
        recent_events=_HONEYPOT_EVENTS[:15],
        blocklist_ips=sorted(set(_BLOCKLIST_IPS)),
    )


def get_blocklist_ips() -> list[str]:
    return sorted(set(_BLOCKLIST_IPS))


def trigger_canary_callback(req: CanaryTriggerRequest) -> HoneypotEvent:
    """Records a strictly passive canary callback and pushes attacker IP to blocklist."""
    now = datetime.now(timezone.utc)
    for token in CANARY_TOKENS:
        if token.id == req.token_id:
            token.triggered_count += 1
            token.last_attacker_ip = req.attacker_ip
            token.last_user_agent = req.user_agent
            token.last_triggered_at = now

    if req.attacker_ip not in _BLOCKLIST_IPS:
        _BLOCKLIST_IPS.append(req.attacker_ip)

    is_bot = any(k in req.user_agent.lower() for k in ("bot", "scanner", "python", "curl", "go-http"))
    evt_id = "hp-" + hashlib.sha256(f"{req.attacker_ip}:{now.isoformat()}".encode()).hexdigest()[:6]
    event = HoneypotEvent(
        id=evt_id,
        attacker_ip=req.attacker_ip,
        decoy_service=f"Passive Canary ({req.token_id})",
        mitre_technique="T1530 - Data from Cloud/Local Decoy Opened",
        payload_summary=f"Passive tracking beacon fired from {req.attacker_ip} (UA: {req.user_agent[:60]}).",
        ai_bot_fingerprinted=is_bot,
        added_to_blocklist=True,
        captured_at=now,
    )
    _HONEYPOT_EVENTS.insert(0, event)
    return event
