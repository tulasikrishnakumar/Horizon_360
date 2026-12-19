"""Module 3 Engine: Controlled VAPT register, CVSS scoring & remediation tracking."""

import hashlib
from app.models.vapt import CreateFindingRequest, FindingStatus, MaintenanceWindow, VAPTFinding

MAINTENANCE_WINDOWS: list[MaintenanceWindow] = [
    MaintenanceWindow(
        id="mw-jan-wk1-offpeak",
        name="Jan 2027 Week 1 — Off-Peak External Perimeter Window",
        schedule_est="Sat 01:00 AM - 04:00 AM EST",
        approved_by="Caesar (Internal Networking Lead)",
    ),
    MaintenanceWindow(
        id="mw-jan-wk1-internal",
        name="Jan 2027 Week 1 — Internal Gateway & VPN Window",
        schedule_est="Sun 01:00 AM - 03:30 AM EST",
        approved_by="Caesar (Internal Networking Lead)",
    ),
]

_FINDING_STORE: list[VAPTFinding] = [
    VAPTFinding(
        id="vapt-001",
        title="Legacy Perimeter VPN Gateway Supports Deprecated TLS 1.1 & Weak CBC Ciphers",
        target_asset="vpn-legacy.horizonfamilymedgroup.com",
        asset_type="vpn",
        cvss_v3_score=7.5,
        severity="high",
        cve_id="CVE-2016-2183",
        poc_reproduction="nmap --script ssl-enum-ciphers -p 443 vpn-legacy.horizonfamilymedgroup.com (non-disruptive handshake check)",
        line_by_line_remediation=[
            "1. Disable TLS 1.0 and TLS 1.1 on the perimeter VPN concentrator.",
            "2. Enforce TLS 1.2 / 1.3 with AEAD suites: TLS_AES_256_GCM_SHA384, ECDHE-RSA-AES256-GCM-SHA384.",
            "3. Re-verify during maintenance window without terminating active clinical tunnels.",
        ],
        status=FindingStatus.OPEN,
        maintenance_window_id="mw-jan-wk1-offpeak",
    ),
    VAPTFinding(
        id="vapt-002",
        title="Missing Strict Security Headers on Public Web Server (horizonfamilymedgroup.com)",
        target_asset="horizonfamilymedgroup.com",
        asset_type="web",
        cvss_v3_score=5.4,
        severity="medium",
        cve_id=None,
        poc_reproduction="curl -sI https://horizonfamilymedgroup.com | grep -iE 'strict-transport|content-security|x-frame'",
        line_by_line_remediation=[
            "1. Add Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
            "2. Add X-Frame-Options: DENY and X-Content-Type-Options: nosniff",
            "3. Coordinate injection with Ross (External Host) during scheduled screen-share.",
        ],
        status=FindingStatus.PATCHING,
        maintenance_window_id="mw-jan-wk1-offpeak",
    ),
    VAPTFinding(
        id="vapt-003",
        title="Exposed Legacy Public IP Responding to ICMP & Unauthenticated Banner Probes",
        target_asset="Legacy Exposed External IP",
        asset_type="perimeter",
        cvss_v3_score=8.2,
        severity="high",
        cve_id=None,
        poc_reproduction="Passive banner probe confirms SSH/RDP management ports visible from dark-web-listed IP.",
        line_by_line_remediation=[
            "1. Migrate all production EHR & clinical apps to the clean public IP range (Module 4).",
            "2. Remap legacy IP routing table directly to isolated DMZ Honeypot VLAN 99.",
            "3. Block direct SSH/RDP from 0.0.0.0/0 on clean production perimeter.",
        ],
        status=FindingStatus.OPEN,
        maintenance_window_id="mw-jan-wk1-internal",
    ),
]


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def list_windows() -> list[MaintenanceWindow]:
    return MAINTENANCE_WINDOWS


def list_findings() -> list[VAPTFinding]:
    return sorted(_FINDING_STORE, key=lambda f: f.cvss_v3_score, reverse=True)


def create_finding(req: CreateFindingRequest) -> VAPTFinding:
    fid = "vapt-" + hashlib.sha256(f"{req.target_asset}:{req.title}".encode()).hexdigest()[:6]
    finding = VAPTFinding(
        id=fid,
        title=req.title,
        target_asset=req.target_asset,
        asset_type=req.asset_type,
        cvss_v3_score=req.cvss_v3_score,
        severity=_score_to_severity(req.cvss_v3_score),
        cve_id=req.cve_id,
        poc_reproduction=req.poc_reproduction,
        line_by_line_remediation=req.line_by_line_remediation,
        maintenance_window_id=req.maintenance_window_id,
    )
    _FINDING_STORE.insert(0, finding)
    return finding


def update_finding_status(finding_id: str, new_status: FindingStatus) -> VAPTFinding | None:
    for f in _FINDING_STORE:
        if f.id == finding_id:
            f.status = new_status
            return f
    return None
