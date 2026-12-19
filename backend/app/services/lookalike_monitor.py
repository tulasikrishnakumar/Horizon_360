"""AI-era lookalike & typosquat domain monitoring for horizonfamilymedgroup.com."""

import socket
from app.models.cti import LookalikeDomain


def generate_typosquat_candidates(base_domain: str = "horizonfamilymedgroup.com") -> list[tuple[str, str, int]]:
    """Generates high-risk typosquat, homoglyph, and phishing lookalike candidates."""
    name, tld = base_domain.rsplit(".", 1)
    candidates: list[tuple[str, str, int]] = [
        (f"{name.replace('o', '0', 1)}.{tld}", "homoglyph-substitution", 92),
        (f"{name.replace('l', '1', 1)}.{tld}", "homoglyph-substitution", 89),
        (f"{name}-portal.{tld}", "phishing-subdomain-lure", 90),
        (f"login-{name}.{tld}", "credential-harvest-lure", 94),
        (f"{name}.co", "tld-swap", 80),
        (f"{name}.org", "tld-swap", 78),
        (f"horiz0nfamilymedgroup.{tld}", "typosquat", 91),
        (f"horizonfamilymedgr0up.{tld}", "typosquat", 91),
    ]
    return candidates


def check_lookalike_domains(base_domain: str = "horizonfamilymedgroup.com") -> list[LookalikeDomain]:
    """Evaluates lookalike domain candidates and checks active DNS resolution."""
    results: list[LookalikeDomain] = []
    for candidate, technique, base_score in generate_typosquat_candidates(base_domain):
        resolves = False
        try:
            socket.gethostbyname(candidate)
            resolves = True
        except OSError:
            resolves = False

        results.append(
            LookalikeDomain(
                domain=candidate,
                base_domain=base_domain,
                technique=technique,
                risk_score=min(100, base_score + (8 if resolves else 0)),
                dns_resolves=resolves,
            )
        )
    return sorted(results, key=lambda x: x.risk_score, reverse=True)
