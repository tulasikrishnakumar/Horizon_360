"""Unit and API tests for Sprint 0 security and Module 1 NY CTI Engine."""

from fastapi.testclient import TestClient
from app.core.security import redact_phi
from app.main import app
from app.models.cti import Sector
from app.services.ny_detector import classify_sector, detect_ny_signals, match_horizon_assets
from app.services.lookalike_monitor import generate_typosquat_candidates

client = TestClient(app)


def test_health_endpoint():
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_ny_detection_and_sector():
    text = "Ransomware hit a clinic in Brooklyn, NY 11201 (718-555-0199) affecting EHR."
    is_ny, signals = detect_ny_signals(text)
    assert is_ny is True
    assert any("location:brooklyn" in s for s in signals)
    assert any("zip:11201" in s for s in signals)
    assert classify_sector(text) == Sector.HEALTHCARE


def test_horizon_asset_matching():
    matched, assets = match_horizon_assets("Leaked creds for user@horizonfamilymedgroup.com")
    assert matched is True
    assert "horizonfamilymedgroup.com" in assets


def test_phi_redaction():
    scrubbed = redact_phi("Patient SSN 123-45-6789 and MRN: HFM-99281 leaked")
    assert "123-45-6789" not in scrubbed
    assert "[REDACTED-SSN]" in scrubbed
    assert "[REDACTED-MRN]" in scrubbed


def test_cti_sources_and_threats_api():
    sources_resp = client.get("/api/v1/cti/sources")
    assert sources_resp.status_code == 200
    assert len(sources_resp.json()) >= 10

    threats_resp = client.get("/api/v1/cti/threats?ny_only=true")
    assert threats_resp.status_code == 200
    threats = threats_resp.json()
    assert len(threats) >= 1
    assert all(t["is_new_york"] for t in threats)


def test_emergency_morse_alert_drill():
    resp = client.post("/api/v1/cti/alerts/test-emergency")
    assert resp.status_code == 200
    body = resp.json()
    assert "MORSE-RED-HORIZON" in body["code_word_header"]
    assert "[... --- ...]" in body["morse_priority_tag"]
    assert body["recipient_email"] == "alerts@quantumsol.net"


def test_lookalike_candidates():
    candidates = generate_typosquat_candidates("horizonfamilymedgroup.com")
    assert len(candidates) >= 5


def test_scheduled_cadence_reports_and_sender():
    with TestClient(app) as scoped_client:
        for cadence in ("daily", "weekly", "15day", "monthly"):
            resp = scoped_client.get(f"/api/v1/cti/reports/preview?cadence={cadence}")
            assert resp.status_code == 200
            data = resp.json()
            assert data["sender_email"] == "tulasikrishna@team.cyberprivilege.com"
            assert data["recipient_email"] == "alerts@quantumsol.net"
            assert data["cadence"] == cadence
            assert "Horizon Family Medical Group" in data["html_body"]
            assert len(data["top_threats"]) >= 1

        disp = scoped_client.post("/api/v1/cti/reports/dispatch?cadence=weekly")
        assert disp.status_code == 200
        assert disp.json()["from"] == "tulasikrishna@team.cyberprivilege.com"

        hist = scoped_client.get("/api/v1/cti/reports/history?cadence=weekly")
        assert hist.status_code == 200
        assert len(hist.json()) >= 1
        assert all(item["cadence"] == "weekly" for item in hist.json())
        assert "Horizon Family Medical Group" in hist.json()[0]["html_body"]

        # Verify empty/other cadence filter doesn't leak weekly rows
        monthly_hist = scoped_client.get("/api/v1/cti/reports/history?cadence=monthly")
        assert monthly_hist.status_code == 200
        assert all(item["cadence"] == "monthly" for item in monthly_hist.json())
