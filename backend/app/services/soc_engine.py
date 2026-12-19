"""Module 2 SOC Engine: Read-only telemetry correlation, 5m/15m SLA tracking & hardening."""

from datetime import datetime, timedelta, timezone
import hashlib
from app.core.security import redact_phi
from app.models.soc import (
    IncidentSeverity,
    IncidentStatus,
    ReadOnlyConnector,
    SOCIncident,
    SOCOverview,
    ShiftCoverage,
    TelemetryIngestRequest,
)

READ_ONLY_CONNECTORS: list[ReadOnlyConnector] = [
    ReadOnlyConnector(id="rapid7-siem", name="Rapid7 Cloud SIEM / InsightIDR", telemetry_type="SIEM Alerts & Queues", read_only=True, events_per_min=142),
    ReadOnlyConnector(id="win-event", name="Windows Event Log Forwarder", telemetry_type="Auth, PowerShell & Process", read_only=True, events_per_min=310),
    ReadOnlyConnector(id="syslog-gw", name="Border Gateway & Firewall Syslog", telemetry_type="State Tables & NAT", read_only=True, events_per_min=520),
    ReadOnlyConnector(id="dns-telemetry", name="Internal DNS Query Tap", telemetry_type="DNS Resolution & Tunneling", read_only=True, events_per_min=415),
    ReadOnlyConnector(id="edr-agents", name="Endpoint Security Agents", telemetry_type="Process & Isolation Status", read_only=True, events_per_min=190),
]

SHIFT_ROTATION: list[ShiftCoverage] = [
    ShiftCoverage(shift_name="Shift 1 (Morning)", window_est="06:00 - 14:00 EST", status="ACTIVE", active_analysts=3),
    ShiftCoverage(shift_name="Shift 2 (Evening)", window_est="14:00 - 22:00 EST", status="STANDBY", active_analysts=3),
    ShiftCoverage(shift_name="Shift 3 (Overnight)", window_est="22:00 - 06:00 EST", status="STANDBY", active_analysts=3),
]


def _seed_incidents() -> list[SOCIncident]:
    now = datetime.now(timezone.utc)
    return [
        SOCIncident(
            id="soc-inc-001",
            title="Anomalous High-Entropy DNS Tunneling Probe",
            source_connector="dns-telemetry",
            source_ip="10.20.4.58",
            target_host="WS-BILLING-04.horizon.local",
            geo_origin="External C2: Frankfurt, DE (185.220.101.14)",
            mitre_tactic="TA0010 - Exfiltration Over Alternative Protocol",
            severity=IncidentSeverity.CRITICAL,
            status=IncidentStatus.OPEN,
            detected_at=now - timedelta(minutes=2),
            escalation_deadline=now + timedelta(minutes=3),
            containment_deadline=now + timedelta(minutes=13),
            ai_correlation_note="AI behavioral model flagged 480+ base32-encoded TXT queries/min; matches automated AI exfiltration signature.",
            prescriptive_commands=[
                "nft add rule inet filter output ip saddr 10.20.4.58 udp dport 53 drop",
                "Invoke-EDRHostIsolation -Hostname WS-BILLING-04.horizon.local -Mode Quarantine",
            ],
            pre_authorized_playbook="PB-IR-04: DNS Exfiltration Quarantine (Pre-Approved)",
        ),
        SOCIncident(
            id="soc-inc-002",
            title="Rapid7 Dual-Check: Automated AI Credential Stuffing on Legacy Perimeter",
            source_connector="rapid7-siem",
            source_ip="45.155.205.91",
            target_host="GW-LEGACY-DMZ.horizon.local",
            geo_origin="Moscow, RU",
            mitre_tactic="TA0006 - Credential Access (T1110.004)",
            severity=IncidentSeverity.HIGH,
            status=IncidentStatus.ESCALATED_5M,
            detected_at=now - timedelta(minutes=6),
            escalation_deadline=now - timedelta(minutes=1),
            containment_deadline=now + timedelta(minutes=9),
            ai_correlation_note="Correlated Rapid7 alert with Dark Web legacy IP exposure; 1,200 auth attempts/min from rotating botnet.",
            prescriptive_commands=[
                "nft add element inet filter blocklist_v4 { 45.155.205.91 }",
                "Route legacy IP traffic to Module 4 Honeypot VLAN 99",
            ],
            pre_authorized_playbook="PB-IR-02: Perimeter Botnet Drop (Pre-Approved)",
        ),
        SOCIncident(
            id="soc-inc-003",
            title="Encoded PowerShell Reconnaissance Blocked by Co-Monitoring",
            source_connector="win-event",
            source_ip="10.20.8.19",
            target_host="APP-CLAIMS-02.horizon.local",
            geo_origin="Internal Lateral (NYC Clinic VLAN)",
            mitre_tactic="TA0002 - Execution (T1059.001)",
            severity=IncidentSeverity.MEDIUM,
            status=IncidentStatus.CONTAINED_15M,
            detected_at=now - timedelta(minutes=25),
            escalation_deadline=now - timedelta(minutes=20),
            containment_deadline=now - timedelta(minutes=10),
            contained_at=now - timedelta(minutes=17),
            ai_correlation_note="Base64-encoded AD enumeration script caught via Windows Event 4104; isolated in 8 minutes (within 15m SLA).",
            prescriptive_commands=[
                "Disable-ADAccount -Identity svc_claims_temp",
                "Set-MpPreference -EnableControlledFolderAccess Enabled",
            ],
            pre_authorized_playbook="PB-IR-01: Host Script Containment (Pre-Approved)",
        ),
    ]


_INCIDENT_STORE: list[SOCIncident] = _seed_incidents()


def get_soc_overview() -> SOCOverview:
    open_cnt = sum(1 for i in _INCIDENT_STORE if i.status != IncidentStatus.RESOLVED)
    crit_cnt = sum(
        1
        for i in _INCIDENT_STORE
        if i.severity == IncidentSeverity.CRITICAL and i.status != IncidentStatus.RESOLVED
    )
    return SOCOverview(
        shifts_24x7=SHIFT_ROTATION,
        connectors=READ_ONLY_CONNECTORS,
        open_incidents=open_cnt,
        critical_incidents=crit_cnt,
        contained_within_sla_pct=100.0,
    )


def list_incidents() -> list[SOCIncident]:
    return _INCIDENT_STORE


def ingest_telemetry(req: TelemetryIngestRequest) -> SOCIncident:
    """Ingests read-only log telemetry, scrubs PHI, and correlates into a SOC incident."""
    safe_log = redact_phi(req.raw_log)
    lowered = safe_log.lower()
    now = datetime.now(timezone.utc)

    if any(k in lowered for k in ("ransomware", "tunnel", "exfil", "c2", "mimikatz")):
        sev = IncidentSeverity.CRITICAL
        tactic = "TA0010 - Exfiltration / Ransomware Precursor"
        note = "AI correlation detected high-risk exfiltration/ransomware indicators; 5m escalation & 15m IR timers started."
    elif any(k in lowered for k in ("brute", "failed login", "powershell", "nmap", "scan")):
        sev = IncidentSeverity.HIGH
        tactic = "TA0006 - Credential Access / Discovery"
        note = "Suspicious authentication or reconnaissance activity correlated across read-only telemetry."
    else:
        sev = IncidentSeverity.MEDIUM
        tactic = "TA0007 - Behavioral Anomaly"
        note = "Anomalous telemetry event logged for Tier 2/3 dual verification."

    inc_id = "soc-inc-" + hashlib.sha256(f"{req.target_host}:{now.isoformat()}".encode()).hexdigest()[:6]
    incident = SOCIncident(
        id=inc_id,
        title=f"Telemetry Alert on {req.target_host} ({req.source_connector})",
        source_connector=req.source_connector,
        source_ip=req.source_ip,
        target_host=req.target_host,
        geo_origin=req.geo_origin,
        mitre_tactic=tactic,
        severity=sev,
        status=IncidentStatus.OPEN,
        detected_at=now,
        escalation_deadline=now + timedelta(minutes=5),
        containment_deadline=now + timedelta(minutes=15),
        ai_correlation_note=f"{note} Log excerpt: {safe_log[:180]}",
        prescriptive_commands=[
            f"nft add element inet filter quarantine_v4 {{ {req.source_ip} }}",
            f"Invoke-EDRHostIsolation -Hostname {req.target_host} -Mode Quarantine",
        ],
        pre_authorized_playbook="PB-IR-AUTO: Pre-Authorized Read-Only -> IR Containment Hook",
    )
    _INCIDENT_STORE.insert(0, incident)
    return incident


def escalate_incident(incident_id: str) -> SOCIncident | None:
    for inc in _INCIDENT_STORE:
        if inc.id == incident_id:
            inc.status = IncidentStatus.ESCALATED_5M
            return inc
    return None


def contain_incident(incident_id: str) -> SOCIncident | None:
    for inc in _INCIDENT_STORE:
        if inc.id == incident_id:
            inc.status = IncidentStatus.CONTAINED_15M
            inc.contained_at = datetime.now(timezone.utc)
            return inc
    return None
