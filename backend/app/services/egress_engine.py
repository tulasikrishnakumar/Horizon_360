"""Module 5 Engine: Default DENY ALL egress allowlisting & behavioral exfiltration quarantine."""

from datetime import datetime, timezone
import hashlib
import re
from app.models.egress import (
    AllowlistRule,
    EgressMode,
    EgressOverview,
    OutboundInspectRequest,
    QuarantineEvent,
)

_CURRENT_MODE = EgressMode.STRICT_DENY_ALL

ALLOWLIST_RULES: list[AllowlistRule] = [
    AllowlistRule(id="eg-01", destination="api.questdiagnostics.com", port=443, protocol="HTTPS", category="Validated Clinical Lab API"),
    AllowlistRule(id="eg-02", destination="edi.availity.com", port=443, protocol="HTTPS", category="Certified Insurance Clearinghouse"),
    AllowlistRule(id="eg-03", destination="login.microsoftonline.com", port=443, protocol="HTTPS", category="Verified Cloud Tenant (FQDN/SNI)"),
    AllowlistRule(id="eg-04", destination="insightidr.rapid7.com", port=443, protocol="HTTPS", category="Authorized SIEM Telemetry"),
]

_QUARANTINE_STORE: list[QuarantineEvent] = [
    QuarantineEvent(
        id="eg-q-01",
        source_host="WS-BILLING-04.horizon.local",
        destination="185.220.101.14",
        port=53,
        anomaly_type="dns_tunneling",
        detail="High-entropy base32 TXT query stream blocked at packet layer.",
        status="quarantined",
    ),
    QuarantineEvent(
        id="eg-q-02",
        source_host="SRV-ARCHIVE-01.horizon.local",
        destination="45.155.205.91",
        port=22,
        anomaly_type="rogue_ssh",
        detail="Unauthorized outbound SSH tunnel attempt frozen; SOC & Caesar alerted.",
        status="blocked",
    ),
]

_BASE64_POST_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def get_egress_overview() -> EgressOverview:
    rules_preview = [
        f"nft add rule inet egress filter ip daddr != @allowlist_{r.id} tcp dport {r.port} drop # {r.destination}"
        for r in ALLOWLIST_RULES
    ]
    return EgressOverview(
        mode=_CURRENT_MODE,
        allowlist=ALLOWLIST_RULES,
        quarantined_flows=_QUARANTINE_STORE[:15],
        nftables_preview=rules_preview,
    )


def set_egress_mode(mode: EgressMode) -> EgressMode:
    global _CURRENT_MODE
    _CURRENT_MODE = mode
    return _CURRENT_MODE


def inspect_outbound_flow(req: OutboundInspectRequest) -> QuarantineEvent | None:
    """Inspects outbound traffic for covert exfiltration or unlisted destinations."""
    is_allowed = any(
        r.destination.lower() == req.destination.lower() and r.port == req.port
        for r in ALLOWLIST_RULES
    )

    anomaly = None
    detail = ""
    if req.port == 53 and len(req.payload_sample) > 45:
        anomaly = "dns_tunneling"
        detail = f"Oversized/high-entropy DNS payload ({len(req.payload_sample)} chars) to {req.destination}."
    elif req.port == 22 and not is_allowed:
        anomaly = "rogue_ssh"
        detail = f"Unauthorized outbound SSH connection to {req.destination}:22."
    elif _BASE64_POST_RE.search(req.payload_sample):
        anomaly = "base64_http_post"
        detail = f"Suspected base64-encoded data exfiltration over HTTP POST to {req.destination}."
    elif not is_allowed:
        anomaly = "unauthorized_ip"
        detail = f"Destination {req.destination}:{req.port} not in verified egress allowlist."

    if anomaly is None:
        return None

    qid = "eg-q-" + hashlib.sha256(f"{req.source_host}:{req.destination}:{datetime.now(timezone.utc).isoformat()}".encode()).hexdigest()[:6]
    evt = QuarantineEvent(
        id=qid,
        source_host=req.source_host,
        destination=req.destination,
        port=req.port,
        anomaly_type=anomaly,
        detail=detail,
        status="audit_logged" if _CURRENT_MODE == EgressMode.AUDIT_LEARNING else "quarantined",
    )
    _QUARANTINE_STORE.insert(0, evt)
    return evt


def update_quarantine_status(event_id: str, status: str) -> QuarantineEvent | None:
    for evt in _QUARANTINE_STORE:
        if evt.id == event_id:
            evt.status = status
            return evt
    return None
