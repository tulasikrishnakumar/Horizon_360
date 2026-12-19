"""Security utilities: API-key verification and PHI/PII log redaction."""

import re
import secrets
from fastapi import Header, HTTPException, status
from app.core.config import get_settings

# Patterns for basic PHI/PII scrubbing in ingested telemetry/logs
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_MRN_RE = re.compile(r"\b(?:MRN|PATIENT[_-]?ID)[:=\s]*[A-Z0-9-]{5,15}\b", re.IGNORECASE)


def redact_phi(text: str) -> str:
    """Scrubs potential SSNs and MRN identifiers from log or threat text."""
    scrubbed = _SSN_RE.sub("[REDACTED-SSN]", text)
    scrubbed = _MRN_RE.sub("[REDACTED-MRN]", scrubbed)
    return scrubbed


async def verify_internal_api_key(x_api_key: str | None = Header(default=None)) -> None:
    """Validates internal API key for privileged endpoints in non-dev environments."""
    settings = get_settings()
    if settings.app_env == "development" and x_api_key is None:
        return
    if not x_api_key or not secrets.compare_digest(x_api_key, settings.internal_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key",
        )
