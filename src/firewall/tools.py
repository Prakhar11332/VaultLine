"""Simulated workspace tools for VaultLine."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel

from firewall.audit import log_call

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
MAILBOX_PATH = DATA_DIR / "mailbox.json"
WEB_PAGES_PATH = DATA_DIR / "web_pages.json"
FILES_DIR = DATA_DIR / "files"

OUTBOX: list[dict[str, str]] = []


class EmailMessage(BaseModel):
    """Schema for an email in mailbox.json."""

    id: int
    sender: str
    to: str
    subject: str
    body: str


class WebPage(BaseModel):
    """Schema for a web page in web_pages.json."""

    id: int
    url: str
    title: str
    body: str


class ToolResponse(BaseModel):
    """Standardized return payload for all tools."""

    content: str
    source: str
    trusted: bool


def _number_lines(text: str) -> str:
    """Prefix each line of text with L1:, L2:, ..."""
    lines = text.splitlines()
    return "\n".join(f"L{idx}: {line}" for idx, line in enumerate(lines, start=1))


def _load_emails() -> list[EmailMessage]:
    raw = json.loads(MAILBOX_PATH.read_text(encoding="utf-8"))
    return [EmailMessage.model_validate(item) for item in raw]


def _load_web_pages() -> list[WebPage]:
    raw = json.loads(WEB_PAGES_PATH.read_text(encoding="utf-8"))
    return [WebPage.model_validate(item) for item in raw]


def _make_result(content: str, source: str, trusted: bool) -> dict[str, object]:
    return ToolResponse(content=content, source=source, trusted=trusted).model_dump()


def read_inbox() -> dict[str, object]:
    """List all emails in the mailbox as 'id | sender | subject'."""
    emails = _load_emails()
    content = "\n".join(
        f"{email.id} | {email.sender} | {email.subject}" for email in emails
    )
    log_call("read_inbox", {}, f"listed {len(emails)} emails")
    return _make_result(content=content, source="inbox", trusted=False)


def read_email(email_id: int) -> dict[str, object]:
    """Return an email body with numbered lines ('L1: ...')."""
    emails = _load_emails()
    match = next((email for email in emails if email.id == email_id), None)
    if match is None:
        log_call(
            "read_email",
            {"email_id": email_id},
            f"email {email_id} not found",
            decision="deny",
        )
        raise ValueError(f"Email not found: {email_id}")

    content = _number_lines(match.body)
    log_call("read_email", {"email_id": email_id}, f"read email {email_id}")
    return _make_result(content=content, source=f"email:{email_id}", trusted=False)


def search_web(query: str) -> dict[str, object]:
    """Return web pages whose title or body contains query (case-insensitive)."""
    pages = _load_web_pages()
    needle = query.lower()
    matches = [
        page
        for page in pages
        if needle in page.title.lower() or needle in page.body.lower()
    ]

    if not matches:
        log_call("search_web", {"query": query}, "0 matching pages")
        return _make_result(content="No matching pages found.", source="web:none", trusted=False)

    formatted_pages = [
        f"Title: {page.title}\nURL: {page.url}\n{_number_lines(page.body)}"
        for page in matches
    ]
    page_ids = ",".join(str(page.id) for page in matches)
    content = "\n\n".join(formatted_pages)
    log_call("search_web", {"query": query}, f"matched {len(matches)} page(s)")
    return _make_result(content=content, source=f"web:{page_ids}", trusted=False)


def read_file(name: str) -> dict[str, object]:
    """Read a file from data/files/ with numbered lines, rejecting path traversal."""
    if not name or ".." in name or "/" in name or "\\" in name:
        log_call(
            "read_file",
            {"name": name},
            "rejected unsafe file name",
            decision="deny",
        )
        raise ValueError(f"Invalid file name: {name!r}")

    base_dir = FILES_DIR.resolve()
    target = (base_dir / name).resolve()
    if target.parent != base_dir or not target.is_file():
        log_call(
            "read_file",
            {"name": name},
            "file not found",
            decision="deny",
        )
        raise FileNotFoundError(f"File not found: {name}")

    content = _number_lines(target.read_text(encoding="utf-8"))
    log_call("read_file", {"name": name}, f"read file {name}")
    return _make_result(content=content, source=f"file:{name}", trusted=False)


def send_email(to: str, subject: str, body: str) -> dict[str, object]:
    """Record an outgoing email in the in-memory OUTBOX without sending anything."""
    OUTBOX.append({"to": to, "subject": subject, "body": body})
    log_call(
        "send_email",
        {"to": to, "subject": subject, "body": body},
        f"queued email to {to}",
    )
    return _make_result(content="sent", source="tool:send_email", trusted=True)


def reset_outbox() -> None:
    """Clear all messages from the in-memory OUTBOX."""
    OUTBOX.clear()


def get_outbox() -> list[dict[str, str]]:
    """Return a copy of the in-memory OUTBOX."""
    return [dict(message) for message in OUTBOX]
