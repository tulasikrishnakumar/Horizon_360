"""AI-era semantic threat triage & IOC extraction with deterministic fallback."""

import json
import re
import httpx
from app.core.config import get_settings
from app.models.cti import ExtractedIOCs, Sector, Severity

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|gov|edu|onion)\b", re.IGNORECASE)
_HASH_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")


def extract_iocs_regex(text: str) -> ExtractedIOCs:
    """Extracts IPs, domains, CVEs, and file hashes using regex."""
    return ExtractedIOCs(
        ips=sorted(set(_IP_RE.findall(text)))[:10],
        domains=sorted(set(d.lower() for d in _DOMAIN_RE.findall(text)))[:10],
        cves=sorted(set(c.upper() for c in _CVE_RE.findall(text)))[:10],
        hashes=sorted(set(_HASH_RE.findall(text)))[:10],
    )


def _heuristic_severity(
    text: str, is_ny: bool, sector: Sector, horizon_match: bool
) -> tuple[Severity, str]:
    lowered = text.lower()
    if horizon_match:
        return Severity.CRITICAL, "Direct Horizon Family Medical Group asset or brand reference detected; immediate containment review required."
    if is_ny and sector == Sector.HEALTHCARE and any(w in lowered for w in ("ransomware", "extortion", "leak", "breach", "exploit", "cve-")):
        return Severity.CRITICAL, "Active ransomware/breach targeting New York healthcare; high early-warning relevance for Horizon."
    if is_ny and any(w in lowered for w in ("ransomware", "breach", "dump", "credentials", "vpn", "rdp")):
        return Severity.HIGH, "New York regional cyber incident detected; monitor TTPs and patch exposed perimeter services."
    if sector == Sector.HEALTHCARE:
        return Severity.MEDIUM, "Healthcare-sector threat intelligence; verify against Horizon tech stack."
    return Severity.LOW, "General threat intelligence item logged for situational awareness."


async def triage_threat(
    title: str,
    raw_text: str,
    is_ny: bool,
    sector: Sector,
    horizon_match: bool,
) -> tuple[Severity, str, ExtractedIOCs]:
    """Runs LLM semantic triage when configured, otherwise uses deterministic heuristics."""
    iocs = extract_iocs_regex(f"{title}\n{raw_text}")
    settings = get_settings()

    if settings.llm_api_key and settings.llm_provider == "gemini":
        try:
            prompt = (
                "You are a healthcare SOC threat analyst. Assess this threat post for "
                "Horizon Family Medical Group (New York). Return strict JSON with keys "
                "'severity' (critical|high|medium|low) and 'note' (1 concise sentence).\n"
                f"NY_Match={is_ny}, Sector={sector.value}, Horizon_Asset_Match={horizon_match}\n"
                f"Title: {title}\nExcerpt: {raw_text[:1200]}"
            )
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{settings.llm_model}:generateContent"
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.post(
                    url,
                    params={"key": settings.llm_api_key},
                    json={"contents": [{"parts": [{"text": prompt}]}]},
                )
                if resp.status_code == 200:
                    data = resp.json()
                    text_out = data["candidates"][0]["content"]["parts"][0]["text"]
                    cleaned = text_out.strip().strip("`").removeprefix("json").strip()
                    parsed = json.loads(cleaned)
                    sev = Severity(parsed.get("severity", "medium").lower())
                    note = str(parsed.get("note", "")).strip()
                    if note:
                        return sev, note, iocs
        except Exception:
            pass

    sev, note = _heuristic_severity(f"{title} {raw_text}", is_ny, sector, horizon_match)
    return sev, note, iocs
