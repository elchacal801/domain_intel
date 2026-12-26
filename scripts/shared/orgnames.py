#!/usr/bin/env python3
"""
shared/orgnames.py

Decides which registrant names may be screened and published.

Everything this pipeline writes is committed to a public repository. Registrant
names are often private individuals, and fuzzy-matching those against sanctions,
PEP or offshore-leak lists publishes an accusation about a named person on the
strength of a similar spelling. Only names that identify an organisation, and
are specific enough to mean something, may go through.
"""

import re

# Words that mark a name as an organisation's rather than a person's.
_ORG_MARKERS = re.compile(
    r"\b(inc|llc|llp|ltd|limited|corp|corporation|company|co|gmbh|ag|kg|bv|nv|sa|sas|"
    r"sarl|srl|spa|sl|ab|as|asa|oy|oyj|aps|plc|pty|pvt|pte|kk|bank|university|college|"
    r"institute|foundation|association|council|ministry|department|government|group|"
    r"holdings?|services?|solutions|systems|technolog(?:y|ies)|media|networks?|hosting|"
    r"domains?|registrar|registry|privacy|proxy|whois|redacted|trust|partners|"
    r"international|enterprises?|studios?|labs?)\b",
    re.IGNORECASE,
)

# Registrar privacy services and placeholders: they identify nobody.
_PLACEHOLDER = re.compile(
    r"privacy|proxy|redacted|whois|withheld|not disclosed|data protected|"
    r"private (?:person|registra)|anonym|\bn/?a\b|^none$|^unknown$|^test$",
    re.IGNORECASE,
)

_LEGAL_SUFFIX = re.compile(
    r"\b(inc|llc|llp|ltd|limited|corp|corporation|company|co|gmbh|ag|bv|nv|sa|sas|"
    r"sarl|srl|spa|ab|as|oy|aps|plc|pty|pvt|pte|the|group|holdings?)\b|[^\w\s]",
    re.IGNORECASE,
)

MIN_DISTINCTIVE_CHARS = 5


def is_placeholder(name: str) -> bool:
    """True for privacy services and redaction notices, which name nobody."""
    return not (name or "").strip() or bool(_PLACEHOLDER.search(name))


def looks_like_org(name: str) -> bool:
    """True when the name itself says it belongs to an organisation."""
    return bool(_ORG_MARKERS.search(name or ""))


def is_screenable_org(name: str) -> bool:
    """True when *name* is a specific organisation worth screening.

    Rejects personal names, privacy services and names such as "LLC" that have
    nothing distinctive left once the legal form is removed.
    """
    name = (name or "").strip()
    if not looks_like_org(name) or is_placeholder(name):
        return False
    distinctive = re.sub(r"\s+", "", _LEGAL_SUFFIX.sub(" ", name))
    return len(distinctive) >= MIN_DISTINCTIVE_CHARS
