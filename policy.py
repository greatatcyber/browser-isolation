"""
Policy Engine
-------------
Evaluates URLs and returns a decision: PASS, ISOLATE, BLOCK, or READONLY.

For the PoC, rules are defined in a simple config dict.
In production this would query a threat-intel / URL-category feed.
"""

from urllib.parse import urlparse
import re

# ---------------------------------------------------------------------------
# Rule configuration
# ---------------------------------------------------------------------------

# Sites that are fully trusted — served directly (not isolated).
PASSTHROUGH_DOMAINS = {
    "localhost",
    "127.0.0.1",
    "fsp.co",
}

# Sites/patterns that are blocked entirely.
BLOCKED_PATTERNS = [
    r"malware",
    r"phishing",
    r"exploit",
    r"bbc.co.uk",
]

# Sites rendered in read-only isolated mode (no form submission / uploads).
READONLY_DOMAINS = {
    "pastebin.com",
    "paste.ee",
}

# Everything else is ISOLATE.

# ---------------------------------------------------------------------------
# Decision dataclass
# ---------------------------------------------------------------------------

class Decision:
    PASS     = "PASS"
    ISOLATE  = "ISOLATE"
    BLOCK    = "BLOCK"
    READONLY = "READONLY"


def evaluate(url: str) -> tuple[str, str]:
    """
    Returns (decision, reason) for the given URL.
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
    except Exception:
        return Decision.BLOCK, "Unparseable URL"

    # Passthrough for local / trusted domains
    if hostname in PASSTHROUGH_DOMAINS:
        return Decision.PASS, "Trusted domain"

    # Block check
    for pattern in BLOCKED_PATTERNS:
        if re.search(pattern, url, re.IGNORECASE):
            return Decision.BLOCK, f"Matched blocked pattern: {pattern}"

    # Read-only check
    if hostname in READONLY_DOMAINS or any(hostname.endswith("." + d) for d in READONLY_DOMAINS):
        return Decision.READONLY, "Read-only domain"

    # Default: isolate
    return Decision.ISOLATE, "Default isolation policy"
