"""Module 6 Engine: JSON-LD Medical Schema Generator & 13-Defect Tracker."""

from app.models.seo import SEODefect, SEOOverview

_SEO_DEFECTS: list[SEODefect] = [
    SEODefect(id="seo-01", category="Schema", description="Missing MedicalOrganization JSON-LD root entity", status="ready_for_ross"),
    SEODefect(id="seo-02", category="Schema", description="Missing MedicalBusiness & LocalBusiness multi-clinic markup", status="ready_for_ross"),
    SEODefect(id="seo-03", category="Geo", description="Missing New York postal code & geo-coordinate definitions", status="ready_for_ross"),
    SEODefect(id="seo-04", category="Taxonomy", description="Missing canonical medical specialty & service taxonomy", status="open"),
    SEODefect(id="seo-05", category="Maps", description="Fragmented Google Maps clinic routing & NAP inconsistencies", status="open"),
    SEODefect(id="seo-06", category="Technical", description="Missing XML sitemap & canonical link normalization", status="resolved"),
]

HORIZON_JSON_LD: dict = {
    "@context": "https://schema.org",
    "@type": ["MedicalOrganization", "MedicalBusiness", "LocalBusiness"],
    "name": "Horizon Family Medical Group",
    "url": "https://horizonfamilymedgroup.com",
    "medicalSpecialty": ["FamilyPractice", "PrimaryCare", "InternalMedicine"],
    "address": {
        "@type": "PostalAddress",
        "addressLocality": "New York",
        "addressRegion": "NY",
        "postalCode": "10001",
        "addressCountry": "US",
    },
    "geo": {
        "@type": "GeoCoordinates",
        "latitude": 40.7505,
        "longitude": -73.9934,
    },
    "areaServed": {"@type": "State", "name": "New York"},
}

HIPAA_REVIEW_RULES: list[str] = [
    "Never include patient names, diagnoses, visit dates, or PHI in review requests or public replies.",
    "Send automated post-visit SMS/email feedback links only via opt-in non-clinical templates.",
    "Route low ratings (<4 stars) to internal patient-relations follow-up without disclosing care details.",
]


def get_seo_overview() -> SEOOverview:
    resolved_cnt = sum(1 for d in _SEO_DEFECTS if d.status == "resolved")
    grade = "Grade A" if resolved_cnt == len(_SEO_DEFECTS) else ("Grade B" if resolved_cnt >= 3 else "Grade D")
    return SEOOverview(
        current_grade=grade,
        defects=_SEO_DEFECTS,
        json_ld_payload=HORIZON_JSON_LD,
        hipaa_review_guidelines=HIPAA_REVIEW_RULES,
    )


def resolve_seo_defect(defect_id: str) -> SEODefect | None:
    for d in _SEO_DEFECTS:
        if d.id == defect_id:
            d.status = "resolved"
            return d
    return None
