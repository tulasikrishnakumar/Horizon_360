"""New York regional detection, sector classification, and Horizon asset matching."""

import re
from app.core.config import get_settings
from app.models.cti import Sector

NY_LOCATIONS = {
    "new york",
    "nyc",
    "manhattan",
    "brooklyn",
    "queens",
    "bronx",
    "staten island",
    "long island",
    "albany",
    "buffalo",
    "rochester",
    "syracuse",
    "yonkers",
    "westchester",
    "nassau",
    "suffolk",
    "nydfs",
}

NY_AREA_CODES = {"212", "315", "332", "347", "516", "518", "585", "607", "631", "646", "716", "718", "838", "845", "914", "917", "929", "934"}
_NY_ZIP_RE = re.compile(r"\b1(?:0\d|1\d|2\d|3\d|4\d)\d{2}\b")
_PHONE_AREA_RE = re.compile(r"(?:\+1[-.\s]?)?\(?(\d{3})\)?[-.\s]?\d{3}[-.\s]?\d{4}")
_STATE_NY_RE = re.compile(r",\s*NY\b|\bN\.Y\.\b")

SECTOR_KEYWORDS: dict[Sector, set[str]] = {
    Sector.HEALTHCARE: {"hospital", "clinic", "medical", "healthcare", "ehr", "hipaa", "patient", "pharmacy", "dental", "radiology", "dicom"},
    Sector.FINANCIAL: {"bank", "credit union", "nydfs", "fintech", "trading", "hedge fund", "insurance", "clearinghouse"},
    Sector.MUNICIPAL: {"city of", "municipal", "county", "school district", "transit", "mta", "nyPD", "department of"},
    Sector.COMMERCIAL: {"retail", "corp", "enterprise", "law firm", "logistics", "saas"},
}


def detect_ny_signals(text: str) -> tuple[bool, list[str]]:
    """Checks text for New York State / NYC geographic indicators."""
    lowered = text.lower()
    signals: list[str] = []

    for loc in NY_LOCATIONS:
        if re.search(rf"\b{re.escape(loc)}\b", lowered):
            signals.append(f"location:{loc}")

    if _STATE_NY_RE.search(text):
        signals.append("state:NY")

    for zip_match in _NY_ZIP_RE.findall(text):
        signals.append(f"zip:{zip_match}")

    for area in _PHONE_AREA_RE.findall(text):
        if area in NY_AREA_CODES:
            signals.append(f"area_code:{area}")

    unique_signals = sorted(set(signals))
    return len(unique_signals) > 0, unique_signals


def classify_sector(text: str) -> Sector:
    """Classifies the target industry sector based on contextual terms."""
    lowered = text.lower()
    for sector, keywords in SECTOR_KEYWORDS.items():
        if any(kw.lower() in lowered for kw in keywords):
            return sector
    return Sector.UNKNOWN


def match_horizon_assets(text: str) -> tuple[bool, list[str]]:
    """Matches Horizon Family Medical Group domains and brand keywords."""
    settings = get_settings()
    lowered = text.lower()
    matches: list[str] = []

    for asset in settings.monitored_domains + settings.monitored_keywords:
        if asset.lower() in lowered:
            matches.append(asset)

    return len(matches) > 0, sorted(set(matches))
