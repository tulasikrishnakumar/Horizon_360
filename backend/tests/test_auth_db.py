"""Tests for Database persistence, JWT Login, and RBAC enforcement."""

from fastapi.testclient import TestClient
from app.main import app


def test_login_and_rbac_enforcement():
    with TestClient(app) as client:
        # 1. Login as Client Exec (Caesar)
        exec_login = client.post(
            "/api/v1/auth/login",
            json={
                "email": "caesar@horizonfamilymedgroup.com",
                "password": "ClientExec@2026!",
            },
        )
        assert exec_login.status_code == 200
        exec_token = exec_login.json()["access_token"]
        assert exec_login.json()["user"]["role"] == "client_exec"

        # 2. Client Exec should be forbidden from reading SOC/Admin audit logs
        forbidden_logs = client.get(
            "/api/v1/auth/audit-logs",
            headers={"Authorization": f"Bearer {exec_token}"},
        )
        assert forbidden_logs.status_code == 403

        # 3. Login as Admin (Roshan)
        admin_login = client.post(
            "/api/v1/auth/login",
            json={
                "email": "roshan@roblocksec.com",
                "password": "Admin@Horizon360!",
            },
        )
        assert admin_login.status_code == 200
        admin_token = admin_login.json()["access_token"]

        # 4. Admin can read audit logs (and login events were persisted!)
        logs_resp = client.get(
            "/api/v1/auth/audit-logs",
            headers={"Authorization": f"Bearer {admin_token}"},
        )
        assert logs_resp.status_code == 200
        assert len(logs_resp.json()) >= 2
