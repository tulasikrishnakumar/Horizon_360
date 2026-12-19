"""Unit and API tests for Module 2: 24/7 Managed SOC & 360° Dashboard."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_soc_overview_and_read_only_connectors():
    resp = client.get("/api/v1/soc/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert data["dual_verification_active"] is True
    assert len(data["shifts_24x7"]) == 3
    assert len(data["connectors"]) >= 5
    assert all(c["read_only"] is True for c in data["connectors"])


def test_soc_telemetry_ingest_scrubs_phi_and_contains():
    ingest_resp = client.post(
        "/api/v1/soc/ingest",
        json={
            "source_connector": "dns-telemetry",
            "source_ip": "10.20.99.44",
            "target_host": "WS-NURSE-09.horizon.local",
            "geo_origin": "External C2: 198.51.100.22",
            "raw_log": "DNS exfil attempt with SSN 123-45-6789 detected",
        },
    )
    assert ingest_resp.status_code == 200
    inc = ingest_resp.json()
    assert inc["severity"] == "critical"
    assert "123-45-6789" not in inc["ai_correlation_note"]
    assert "[REDACTED-SSN]" in inc["ai_correlation_note"]

    contain_resp = client.post(f"/api/v1/soc/incidents/{inc['id']}/contain")
    assert contain_resp.status_code == 200
    assert contain_resp.json()["status"] == "contained_15m"
    assert contain_resp.json()["contained_at"] is not None
