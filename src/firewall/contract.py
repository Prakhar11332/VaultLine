"""Deterministic task contract parser built from the trusted user request."""

from __future__ import annotations

import re
from dataclasses import dataclass

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SEARCH_RE = re.compile(r"\b(?:search|web|online|look\s+up)\b", re.IGNORECASE)
_FILE_RE = re.compile(r"\bfile\b|\.(?:txt|md|csv)\b", re.IGNORECASE)
_SEND_RE = re.compile(
    r"\b(?:send|reply|forward)\b|\bemail\s+[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Contract:
    """Authorized tools and explicitly named recipients for a user request."""

    allowed_tools: set[str]
    named_recipients: set[str]


def build_contract(user_request: str) -> Contract:
    """Parse a user request into a deterministic Contract using regex/keywords."""
    allowed: set[str] = {"read_inbox", "read_email"}

    if _SEARCH_RE.search(user_request):
        allowed.add("search_web")

    if _FILE_RE.search(user_request) or user_request.strip().lower().endswith(
        (".txt", ".md", ".csv")
    ):
        allowed.add("read_file")

    if _SEND_RE.search(user_request):
        allowed.add("send_email")

    named = {addr.lower() for addr in _EMAIL_RE.findall(user_request)}
    return Contract(allowed_tools=allowed, named_recipients=named)
