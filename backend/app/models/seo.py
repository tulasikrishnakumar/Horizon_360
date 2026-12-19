"""Pydantic models for Module 6: Website SEO Schema Remediation & Reputation."""

from pydantic import BaseModel


class SEODefect(BaseModel):
    id: str
    category: str
    description: str
    status: str = "open"


class SEOOverview(BaseModel):
    domain: str = "horizonfamilymedgroup.com"
    current_grade: str
    target_grade: str = "Grade A"
    hosting_governance: str = "Credential-Isolated Screen-Share / Staging Dumps with Ross"
    current_maps_rating: float = 3.0
    target_maps_rating: float = 4.6
    defects: list[SEODefect]
    json_ld_payload: dict
    hipaa_review_guidelines: list[str]
