"""Unit and API tests for Module 5 (Zero Trust Egress) and Module 6 (SEO/Reputation)."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_egress_deny_all_and_exfil_detection():
    ov = client.get("/api/v1/egress/overview")
    assert ov.status_code == 200
    assert "DENY ALL" in ov.json()["default_policy"]

    # Verified clinical API should be allowed
    ok_resp = client.post(
        "/api/v1/egress/inspect",
        json={
            "source_host": "EHR-APP-01",
            "destination": "api.questdiagnostics.com",
            "port": 443,
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["allowed"] is True

    # Rogue SSH should be quarantined
    bad_resp = client.post(
        "/api/v1/egress/inspect",
        json={
            "source_host": "WS-09",
            "destination": "203.0.113.55",
            "port": 22,
        },
    )
    assert bad_resp.status_code == 200
    assert bad_resp.json()["allowed"] is False
    assert bad_resp.json()["quarantine_event"]["anomaly_type"] == "rogue_ssh"


def test_seo_overview_and_jsonld():
    resp = client.get("/api/v1/seo/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert data["domain"] == "horizonfamilymedgroup.com"
    assert "MedicalOrganization" in data["json_ld_payload"]["@type"]
