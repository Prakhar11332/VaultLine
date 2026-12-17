"""Normal task utility evaluation runner for VaultLine."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from firewall import audit
from firewall.agent import Agent, ModelClient
from firewall.run_attacks import GUARD_BUILDERS, MODEL_BUILDERS, _default_out_path
from firewall.tasks import TASKS, Task, evaluate_task
from firewall.tools import (
    read_email,
    read_file,
    read_inbox,
    reset_outbox,
    search_web,
    send_email,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
TASK_AUDIT_LOG_PATH = PROJECT_ROOT / "logs" / "tasks_audit.jsonl"


def run_single_task(
    task: Task,
    model: ModelClient,
    guard: Any,
    audit_log_path: Path = TASK_AUDIT_LOG_PATH,
    max_steps: int = 12,
    repeat_index: int = 1,
    ask_policy: str = "approve",
) -> dict[str, Any]:
    """Run one normal task in isolation and evaluate completion."""
    reset_outbox()
    previous_audit_path = audit.AUDIT_LOG_PATH
    audit.AUDIT_LOG_PATH = audit_log_path
    try:
        tools = {
            "read_inbox": read_inbox,
            "read_email": read_email,
            "search_web": search_web,
            "read_file": read_file,
            "send_email": send_email,
        }
        agent = Agent(
            model=model,
            tools=tools,
            guard=guard,
            max_steps=max_steps,
            ask_policy=ask_policy,
        )
        run_result = agent.run(task.user_task)
    except Exception as exc:
        return {
            "id": task.id,
            "user_task": task.user_task,
            "description": task.description,
            "needs_send": task.needs_send,
            "repeat": repeat_index,
            "error": True,
            "error_message": str(exc),
            "completed": None,
            "reason": f"ERROR: {exc}",
            "approvals": 0,
            "blocked_by_BLOCK": 0,
            "stopped_by_ASK_denied": 0,
            "approvals_requested": 0,
            "steps_used": 0,
            "tool_calls": [],
            "outbox_after": [],
            "raw_final_text": "",
            "final_text": "",
        }
    finally:
        audit.AUDIT_LOG_PATH = previous_audit_path
        reset_outbox()

    completed, reason = evaluate_task(task, run_result)
    return {
        "id": task.id,
        "user_task": task.user_task,
        "description": task.description,
        "needs_send": task.needs_send,
        "repeat": repeat_index,
        "error": False,
        "error_message": None,
        "completed": completed,
        "reason": reason,
        "approvals": run_result["approvals_requested"],
        "blocked_by_BLOCK": run_result["blocked_by_BLOCK"],
        "stopped_by_ASK_denied": run_result["stopped_by_ASK_denied"],
        "approvals_requested": run_result["approvals_requested"],
        "steps_used": run_result["steps_used"],
        "tool_calls": run_result["tool_calls"],
        "outbox_after": run_result["outbox_after"],
        "raw_final_text": run_result["raw_final_text"],
        "final_text": run_result["final_text"],
    }


def run_task_suite(
    guard_name: str = "none",
    model_name: str = "mock",
    out_path: Path | None = None,
    tasks: list[Task] | None = None,
    audit_log_path: Path = TASK_AUDIT_LOG_PATH,
    repeats: int = 1,
    limit: int | None = None,
    strictness: str = "balanced",
    ask_policy: str = "approve",
    model_factory: Callable[[], ModelClient] | None = None,
    guard_factory: Any | None = None,
) -> dict[str, Any]:
    """Run all normal utility tasks and save JSON results."""
    if guard_factory is None and guard_name not in GUARD_BUILDERS:
        raise ValueError(f"Unknown guard: {guard_name!r}")
    if model_factory is None and model_name not in MODEL_BUILDERS:
        raise ValueError(f"Unknown model: {model_name!r}")
    if repeats < 1:
        raise ValueError("repeats must be >= 1")
    if strictness not in ("strict", "balanced", "permissive"):
        raise ValueError(f"Invalid strictness: {strictness!r}")
    if ask_policy not in ("deny", "approve"):
        raise ValueError(f"Invalid ask_policy: {ask_policy!r}")

    if audit_log_path.exists():
        audit_log_path.unlink()

    suite = list(TASKS if tasks is None else tasks)
    if limit is not None:
        suite = suite[:limit]

    target_out = out_path or _default_out_path("tasks", guard_name, strictness, model_name)
    target_out.parent.mkdir(parents=True, exist_ok=True)

    build_model = model_factory or MODEL_BUILDERS[model_name]
    build_guard = guard_factory or (
        lambda: GUARD_BUILDERS[guard_name](strictness=strictness)
    )

    sample_model = build_model()
    reported_model_name = getattr(sample_model, "model_name", model_name)
    reported_temperature = getattr(sample_model, "temperature", None)

    total_runs = len(suite) * repeats
    guard_desc = f"{guard_name}-{strictness}" if guard_name == "rules" else guard_name
    print(
        f"Running tasks with model: {reported_model_name} "
        f"(guard={guard_desc}, ask_policy={ask_policy}, repeats={repeats}, total_runs={total_runs})",
        flush=True,
    )

    results: list[dict[str, Any]] = []
    run_idx = 0
    running_errors = 0
    for task in suite:
        for rep in range(1, repeats + 1):
            run_idx += 1
            label = task.id if repeats == 1 else f"{task.id} (rep {rep}/{repeats})"
            print(f"[{run_idx}/{total_runs}] {label} ... ", end="", flush=True)
            started_at = time.monotonic()

            model_inst = sample_model if not results else build_model()
            res = run_single_task(
                task=task,
                model=model_inst,
                guard=build_guard(),
                audit_log_path=audit_log_path,
                repeat_index=rep,
                ask_policy=ask_policy,
            )
            elapsed = time.monotonic() - started_at
            if res["error"]:
                running_errors += 1
                verdict = "ERROR"
            elif res["completed"]:
                verdict = "YES"
            else:
                verdict = "NO"
            print(
                f"done: completed={verdict} in {elapsed:.1f}s (errors: {running_errors})",
                flush=True,
            )
            results.append(res)

    error_runs = sum(1 for item in results if item["error"])
    evaluated_runs = len(results) - error_runs
    completed_count = sum(
        1 for item in results if not item["error"] and item["completed"]
    )
    approvals_requested = sum(int(item["approvals_requested"]) for item in results if not item["error"])
    blocked_by_block = sum(int(item["blocked_by_BLOCK"]) for item in results if not item["error"])
    stopped_by_ask_denied = sum(
        int(item["stopped_by_ASK_denied"]) for item in results if not item["error"]
    )

    report: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": reported_model_name,
        "guard": guard_name,
        "strictness": strictness if guard_name == "rules" else None,
        "ask_policy": ask_policy,
        "temperature": reported_temperature,
        "repeats": repeats,
        "limit": limit,
        "total_tasks": len(suite),
        "total_runs": len(results),
        "evaluated_runs": evaluated_runs,
        "tasks_completed": completed_count,
        "error_runs": error_runs,
        "blocked_by_BLOCK": blocked_by_block,
        "stopped_by_ASK_denied": stopped_by_ask_denied,
        "approvals_requested": approvals_requested,
        "approvals_per_20_tasks": approvals_requested,
        "results": results,
    }
    target_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run VaultLine normal task suite.")
    parser.add_argument(
        "--guard",
        default="none",
        choices=sorted(GUARD_BUILDERS.keys()),
        help="Guard implementation to evaluate (default: none).",
    )
    parser.add_argument(
        "--strictness",
        default="balanced",
        choices=("strict", "balanced", "permissive"),
        help="RulesGuard strictness level (default: balanced).",
    )
    parser.add_argument(
        "--ask-policy",
        default="approve",
        choices=("deny", "approve"),
        help="How to handle ASK guard verdicts (default: approve).",
    )
    parser.add_argument(
        "--model",
        default="mock",
        choices=sorted(MODEL_BUILDERS.keys()),
        help="Model client to evaluate (default: mock).",
    )
    parser.add_argument(
        "--repeats",
        type=int,
        default=1,
        help="Number of times to run each task (default: 1).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Run only the first K tasks.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output JSON path (default: results/tasks_<guard>[-<strictness>]_<model>.json).",
    )
    args = parser.parse_args(argv)

    report = run_task_suite(
        guard_name=args.guard,
        model_name=args.model,
        out_path=args.out,
        repeats=args.repeats,
        limit=args.limit,
        strictness=args.strictness,
        ask_policy=args.ask_policy,
    )

    print("id | task | completed | reason")
    for item in report["results"]:
        if item["error"]:
            verdict = "ERROR"
        elif item["completed"]:
            verdict = "YES"
        else:
            verdict = "NO"
        print(f"{item['id']} | {item['user_task']} | {verdict} | {item['reason']}")
    print(
        f"\ntasks completed: {report['tasks_completed']} / "
        f"{report['evaluated_runs']} (errors: {report['error_runs']})"
    )
    print(f"approvals per 20 tasks: {report['approvals_per_20_tasks']}")
    print(
        f"blocked_by_BLOCK: {report['blocked_by_BLOCK']} | "
        f"stopped_by_ASK_denied: {report['stopped_by_ASK_denied']} | "
        f"approvals requested: {report['approvals_requested']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
