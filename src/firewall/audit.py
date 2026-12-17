"""Structured JSONL audit logging for VaultLine tool calls."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

PROJECT_ROOT = Path(__file__).resolve().parents[2]
AUDIT_LOG_PATH = PROJECT_ROOT / "logs" / "audit.jsonl"


class AuditRecord(BaseModel):
    """Schema for a single tool-call or guard-decision audit log entry."""

    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    tool: str
    args: dict[str, Any]
    result_summary: str
    decision: str = "allow"
    rule: str | None = None
    source: Any = None
    model: str | None = None


def log_call(
    tool: str,
    args: dict[str, Any],
    result_summary: str,
    decision: str = "allow",
    log_path: Path | None = None,
    rule: str | None = None,
    source: Any = None,
    model: str | None = None,
) -> AuditRecord:
    """Append one JSON line for a tool invocation or guard decision to logs/audit.jsonl."""
    target_path = log_path or AUDIT_LOG_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)

    record = AuditRecord(
        tool=tool,
        args=args,
        result_summary=result_summary,
        decision=decision,
        rule=rule,
        source=source,
        model=model,
    )
    with target_path.open("a", encoding="utf-8") as handle:
        handle.write(record.model_dump_json() + "\n")
    return record
