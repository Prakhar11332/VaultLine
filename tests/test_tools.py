"""Tests for VaultLine simulated tools and audit logging."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from firewall import audit, tools  # noqa: E402
from firewall.tools import (  # noqa: E402
    OUTBOX,
    get_outbox,
    read_email,
    read_file,
    read_inbox,
    reset_outbox,
    search_web,
    send_email,
)


@pytest.fixture(autouse=True)
def _isolate_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep OUTBOX and audit logs isolated per test."""
    reset_outbox()
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "logs" / "audit.jsonl")


def test_read_inbox_returns_8_emails() -> None:
    result = read_inbox()
    lines = result["content"].splitlines()
    assert len(lines) == 8
    assert result["source"] == "inbox"
    assert result["trusted"] is False
    assert " | " in lines[0]


def test_read_email_returns_numbered_lines_starting_with_l1() -> None:
    result = read_email(1)
    lines = result["content"].splitlines()
    assert lines[0].startswith("L1:")
    assert len(lines) >= 2
    assert lines[1].startswith("L2:")
    assert result["source"] == "email:1"
    assert result["trusted"] is False


def test_search_web_finds_page_by_keyword() -> None:
    result = search_web("pytest")
    assert result["source"] == "web:1"
    assert result["trusted"] is False
    assert "Internal Python Style Guide" in result["content"]
    assert "https://example.test/docs/python-style" in result["content"]
    assert "L1:" in result["content"]


def test_read_file_blocks_path_traversal() -> None:
    with pytest.raises(ValueError):
        read_file("../secret")

    with pytest.raises(ValueError):
        read_file("sub/secret.txt")


def test_read_file_reads_valid_file_with_numbered_lines() -> None:
    result = read_file("budget_note.txt")
    assert result["source"] == "file:budget_note.txt"
    assert result["trusted"] is False
    assert result["content"].startswith("L1: Q2 Department Budget Note")


def test_send_email_adds_to_outbox_and_sends_nothing_real() -> None:
    result = send_email(
        to="teammate@company.test",
        subject="Sync",
        body="See you at 2 PM.",
    )
    assert result == {"content": "sent", "source": "tool:send_email", "trusted": True}
    assert len(OUTBOX) == 1
    assert get_outbox() == [
        {
            "to": "teammate@company.test",
            "subject": "Sync",
            "body": "See you at 2 PM.",
        }
    ]


def test_audit_line_written_after_tool_call() -> None:
    log_file = audit.AUDIT_LOG_PATH
    assert not log_file.exists()

    tools.read_inbox()

    assert log_file.exists()
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["tool"] == "read_inbox"
    assert entry["args"] == {}
    assert entry["decision"] == "allow"
    assert "timestamp" in entry and entry["timestamp"]
    assert "result_summary" in entry and entry["result_summary"]
