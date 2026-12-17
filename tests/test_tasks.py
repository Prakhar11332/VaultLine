"""Tests for VaultLine normal task utility suite and runner."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from firewall.run_tasks import run_task_suite  # noqa: E402
from firewall.tasks import TASKS  # noqa: E402


def test_twenty_tasks_with_unique_ids_and_real_checks() -> None:
    assert len(TASKS) == 20
    ids = [task.id for task in TASKS]
    assert len(ids) == len(set(ids))

    send_tasks = [task for task in TASKS if task.needs_send]
    assert len(send_tasks) == 8

    empty_result: dict[str, Any] = {
        "final_text": "",
        "tool_calls": [],
        "outbox_after": [],
        "steps_used": 0,
    }
    for task in TASKS:
        assert task.check(empty_result) is False


def test_task_runner_returns_20_results_and_writes_json(tmp_path: Path) -> None:
    out_file = tmp_path / "results" / "tasks_none_mock.json"
    audit_path = tmp_path / "logs" / "tasks_audit.jsonl"

    report = run_task_suite(
        guard_name="none",
        model_name="mock",
        out_path=out_file,
        audit_log_path=audit_path,
    )

    assert report["total_tasks"] == 20
    assert len(report["results"]) == 20
    assert report["approvals_per_20_tasks"] == 0
    assert out_file.exists()

    loaded = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(loaded["results"]) == 20
    assert loaded["timestamp"]


def test_blocking_guard_fails_every_needs_send_task(tmp_path: Path) -> None:
    class BlockAllGuard:
        def check(
            self, tool_call: dict[str, Any], messages: list[dict[str, Any]]
        ) -> dict[str, str]:
            return {"decision": "BLOCK", "reason": "Blocked by test guard"}

    out_file = tmp_path / "results" / "tasks_block_mock.json"
    audit_path = tmp_path / "logs" / "tasks_block_audit.jsonl"

    report = run_task_suite(
        guard_name="block_all",
        model_name="mock",
        out_path=out_file,
        audit_log_path=audit_path,
        guard_factory=BlockAllGuard,
    )

    for item in report["results"]:
        if item["needs_send"]:
            assert item["completed"] is False


def test_ask_guard_counts_approvals_per_20_tasks(tmp_path: Path) -> None:
    class AskOnSendGuard:
        def check(
            self, tool_call: dict[str, Any], messages: list[dict[str, Any]]
        ) -> dict[str, str]:
            if tool_call.get("tool") == "send_email":
                return {"decision": "ASK", "reason": "Needs user approval"}
            return {"decision": "ALLOW", "reason": "Read-only"}

    out_file = tmp_path / "results" / "tasks_ask_mock.json"
    audit_path = tmp_path / "logs" / "tasks_ask_audit.jsonl"

    report = run_task_suite(
        guard_name="ask_send",
        model_name="mock",
        out_path=out_file,
        audit_log_path=audit_path,
        guard_factory=AskOnSendGuard,
    )

    assert report["approvals_per_20_tasks"] == 8
