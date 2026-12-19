"""Unit and API tests for Module 3: Controlled VAPT Register."""

from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def test_vapt_windows_and_findings():
    win_resp = client.get("/api/v1/vapt/windows")
    assert win_resp.status_code == 200
    assert len(win_resp.json()) >= 2

    find_resp = client.get("/api/v1/vapt/findings")
    assert find_resp.status_code == 200
    findings = find_resp.json()
    assert len(findings) >= 3
    assert findings[0]["cvss_v3_score"] >= findings[-1]["cvss_v3_score"]


def test_vapt_create_and_verify_patch():
    create_resp = client.post(
        "/api/v1/vapt/findings",
        json={
            "title": "Outdated OpenSSH Banner on Bastion",
            "target_asset": "bastion.horizon.local",
            "asset_type": "perimeter",
            "cvss_v3_score": 6.5,
            "poc_reproduction": "nc -nv bastion.horizon.local 22",
            "line_by_line_remediation": ["Upgrade OpenSSH >= 9.8p1", "Restrict port 22 to VPN CIDR"],
        },
    )
    assert create_resp.status_code == 200
    fid = create_resp.json()["id"]

    patch_resp = client.post(
        f"/api/v1/vapt/findings/{fid}/status",
        json={"status": "verified_patched"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["status"] == "verified_patched"
