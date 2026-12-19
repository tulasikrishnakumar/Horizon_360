"""Unit and API tests for Module 4: Deception Architecture."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_deception_overview_and_passive_boundary():
    resp = client.get("/api/v1/deception/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert "Zero Hack-Back" in data["legal_boundary"]
    assert len(data["decoys"]) >= 4
    assert len(data["canaries"]) >= 2


def test_canary_trigger_updates_blocklist():
    resp = client.post(
        "/api/v1/deception/canary/trigger",
        json={
            "token_id": "can-ad-02",
            "attacker_ip": "203.0.113.77",
            "user_agent": "python-httpx/0.27",
        },
    )
    assert resp.status_code == 200
    evt = resp.json()
    assert evt["ai_bot_fingerprinted"] is True
    assert evt["added_to_blocklist"] is True

    bl_resp = client.get("/api/v1/deception/blocklist")
    assert bl_resp.status_code == 200
    assert "203.0.113.77" in bl_resp.json()
