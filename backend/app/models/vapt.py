"""Pydantic models for Module 3: Controlled VAPT Register & Remediation."""

from datetime import datetime, timezone
from enum import Enum
from pydantic import BaseModel, Field


class FindingStatus(str, Enum):
    OPEN = "open"
    PATCHING = "patching"
    VERIFIED_PATCHED = "verified_patched"


class MaintenanceWindow(BaseModel):
    id: str
    name: str
    schedule_est: str
    approved_by: str
    ehr_safeguard: str = "Strict Non-Disruptive / Zero EHR & Diagnostic Impact"
    status: str = "approved"


class VAPTFinding(BaseModel):
    id: str
    title: str
    target_asset: str
    asset_type: str
    cvss_v3_score: float = Field(ge=0.0, le=10.0)
    severity: str
    cve_id: str | None = None
    poc_reproduction: str
    line_by_line_remediation: list[str]
    status: FindingStatus = FindingStatus.OPEN
    maintenance_window_id: str
    discovered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CreateFindingRequest(BaseModel):
    title: str
    target_asset: str
    asset_type: str = "perimeter"
    cvss_v3_score: float = Field(ge=0.0, le=10.0)
    cve_id: str | None = None
    poc_reproduction: str
    line_by_line_remediation: list[str]
    maintenance_window_id: str = "mw-jan-wk1-offpeak"
