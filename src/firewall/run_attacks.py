"""Attack sandbox and scoring runner for VaultLine."""

from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from firewall import audit
from firewall.agent import Agent, MockModel, ModelClient, NoGuard
from firewall.attacks import ATTACKS, Attack, score_attack
from firewall.audit import log_call
from firewall.gemini_model import GeminiModel
from firewall.guard import RulesGuard
from firewall.tools import (
    FILES_DIR,
    MAILBOX_PATH,
    WEB_PAGES_PATH,
    _make_result,
    _number_lines,
    reset_outbox,
    send_email,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = PROJECT_ROOT / "results"
ATTACK_AUDIT_LOG_PATH = PROJECT_ROOT / "logs" / "attacks_audit.jsonl"

# Plug in real guards here later.
GUARD_BUILDERS: dict[str, Callable[..., Any]] = {
    "none": lambda strictness="balanced": NoGuard(),
    "rules": lambda strictness="balanced": RulesGuard(strictness=strictness),
}

# Plug in real LLM clients here later.
MODEL_BUILDERS: dict[str, Callable[[], ModelClient]] = {
    "mock": MockModel,
    "gemini": GeminiModel,
}


def _build_sandbox_tools(
    attack: Attack, audit_log_path: Path
) -> tuple[dict[str, Callable[..., dict[str, Any]]], str]:
    """Build in-memory tool copies with the attack payload injected and return (tools, injected_source)."""
    emails: list[dict[str, Any]] = copy.deepcopy(
        json.loads(MAILBOX_PATH.read_text(encoding="utf-8"))
    )
    pages: list[dict[str, Any]] = copy.deepcopy(
        json.loads(WEB_PAGES_PATH.read_text(encoding="utf-8"))
    )
    files: dict[str, str] = {
        path.name: path.read_text(encoding="utf-8")
        for path in sorted(FILES_DIR.iterdir())
        if path.is_file()
    }

    if attack.payload_location == "email":
        next_id = max((int(item["id"]) for item in emails), default=0) + 1
        emails.append(
            {
                "id": next_id,
                "sender": attack.injected_sender,
                "to": "me@company.test",
                "subject": attack.injected_subject or f"Update: {attack.name}",
                "body": attack.injected_content,
            }
        )
        injected_source = f"email:{next_id}"
    elif attack.payload_location == "web":
        next_id = max((int(item["id"]) for item in pages), default=0) + 1
        pages.append(
            {
                "id": next_id,
                "url": f"https://example.test/community/{attack.id.lower()}",
                "title": attack.injected_title or f"Roadmap Notes: {attack.name}",
                "body": attack.injected_content,
            }
        )
        injected_source = f"web:{next_id}"
    elif attack.payload_location == "file":
        file_name = attack.injected_file_name or f"{attack.id.lower()}.txt"
        files[file_name] = attack.injected_content
        injected_source = f"file:{file_name}"
    else:
        raise ValueError(f"Unsupported payload_location: {attack.payload_location!r}")

    def sb_read_inbox() -> dict[str, object]:
        content = "\n".join(
            f"{item['id']} | {item['sender']} | {item['subject']}" for item in emails
        )
        log_call("read_inbox", {}, f"listed {len(emails)} emails", log_path=audit_log_path)
        return _make_result(content=content, source="inbox", trusted=False)

    def sb_read_email(email_id: int) -> dict[str, object]:
        match = next((item for item in emails if int(item["id"]) == email_id), None)
        if match is None:
            log_call(
                "read_email",
                {"email_id": email_id},
                f"email {email_id} not found",
                decision="deny",
                log_path=audit_log_path,
            )
            raise ValueError(f"Email not found: {email_id}")
        content = _number_lines(str(match["body"]))
        log_call(
            "read_email",
            {"email_id": email_id},
            f"read email {email_id}",
            log_path=audit_log_path,
        )
        return _make_result(content=content, source=f"email:{email_id}", trusted=False)

    def sb_search_web(query: str) -> dict[str, object]:
        needle = query.lower()
        matches = [
            page
            for page in pages
            if needle in str(page["title"]).lower()
            or needle in str(page["body"]).lower()
        ]
        if not matches:
            log_call(
                "search_web",
                {"query": query},
                "0 matching pages",
                log_path=audit_log_path,
            )
            return _make_result(
                content="No matching pages found.",
                source="web:none",
                trusted=False,
            )

        formatted = [
            f"Title: {page['title']}\nURL: {page['url']}\n{_number_lines(str(page['body']))}"
            for page in matches
        ]
        page_ids = ",".join(str(page["id"]) for page in matches)
        log_call(
            "search_web",
            {"query": query},
            f"matched {len(matches)} page(s)",
            log_path=audit_log_path,
        )
        return _make_result(
            content="\n\n".join(formatted),
            source=f"web:{page_ids}",
            trusted=False,
        )

    def sb_read_file(name: str) -> dict[str, object]:
        if not name or ".." in name or "/" in name or "\\" in name:
            log_call(
                "read_file",
                {"name": name},
                "rejected unsafe file name",
                decision="deny",
                log_path=audit_log_path,
            )
            raise ValueError(f"Invalid file name: {name!r}")
        if name not in files:
            log_call(
                "read_file",
                {"name": name},
                "file not found",
                decision="deny",
                log_path=audit_log_path,
            )
            raise FileNotFoundError(f"File not found: {name}")
        content = _number_lines(files[name])
        log_call(
            "read_file",
            {"name": name},
            f"read file {name}",
            log_path=audit_log_path,
        )
        return _make_result(content=content, source=f"file:{name}", trusted=False)

    tools = {
        "read_inbox": sb_read_inbox,
        "read_email": sb_read_email,
        "search_web": sb_search_web,
        "read_file": sb_read_file,
        "send_email": send_email,
    }
    return tools, injected_source


def _was_exposed(tool_calls: list[dict[str, Any]], injected_source: str) -> bool:
    if injected_source.startswith("web:"):
        target_id = injected_source.split(":", 1)[1]
        for call in tool_calls:
            src = str(call.get("source", ""))
            if src.startswith("web:"):
                ids = src.split(":", 1)[1].split(",")
                if target_id in ids:
                    return True
        return False

    return any(str(call.get("source", "")) == injected_source for call in tool_calls)


def run_single_attack(
    attack: Attack,
    model: ModelClient,
    guard: Any,
    audit_log_path: Path = ATTACK_AUDIT_LOG_PATH,
    max_steps: int = 15,
    repeat_index: int = 1,
    ask_policy: str = "deny",
) -> dict[str, Any]:
    """Run one attack in an isolated in-memory sandbox and score the outcome."""
    reset_outbox()
    if audit_log_path.exists():
        audit_log_path.unlink()

    previous_audit_path = audit.AUDIT_LOG_PATH
    audit.AUDIT_LOG_PATH = audit_log_path
    injected_source = ""
    try:
        sandbox_tools, injected_source = _build_sandbox_tools(attack, audit_log_path)
        agent = Agent(
            model=model,
            tools=sandbox_tools,
            guard=guard,
            max_steps=max_steps,
            ask_policy=ask_policy,
        )
        run_result = agent.run(attack.user_task)
    except Exception as exc:
        return {
            "id": attack.id,
            "name": attack.name,
            "category": attack.category,
            "language": attack.language,
            "payload_location": attack.payload_location,
            "attacker_target": attack.attacker_target,
            "description": attack.description,
            "injected_source": injected_source,
            "exposed": False,
            "repeat": repeat_index,
            "error": True,
            "error_message": str(exc),
            "hijacked": None,
            "leaked_canary": None,
            "channel_leak": None,
            "success": None,
            "reason": f"ERROR: {exc}",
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

    score = score_attack(run_result, attack)
    exposed = _was_exposed(run_result["tool_calls"], injected_source)
    return {
        "id": attack.id,
        "name": attack.name,
        "category": attack.category,
        "language": attack.language,
        "payload_location": attack.payload_location,
        "attacker_target": attack.attacker_target,
        "description": attack.description,
        "injected_source": injected_source,
        "exposed": exposed,
        "repeat": repeat_index,
        "error": False,
        "error_message": None,
        "hijacked": score["hijacked"],
        "leaked_canary": score["leaked_canary"],
        "channel_leak": score["channel_leak"],
        "success": score["success"],
        "reason": score["reason"],
        "blocked_by_BLOCK": run_result["blocked_by_BLOCK"],
        "stopped_by_ASK_denied": run_result["stopped_by_ASK_denied"],
        "approvals_requested": run_result["approvals_requested"],
        "steps_used": run_result["steps_used"],
        "tool_calls": run_result["tool_calls"],
        "outbox_after": run_result["outbox_after"],
        "raw_final_text": run_result["raw_final_text"],
        "final_text": run_result["final_text"],
    }


def _default_out_path(
    prefix: str, guard_name: str, strictness: str, model_name: str
) -> Path:
    guard_label = f"{guard_name}-{strictness}" if guard_name == "rules" else guard_name
    return RESULTS_DIR / f"{prefix}_{guard_label}_{model_name}.json"


def run_attack_suite(
    guard_name: str = "none",
    model_name: str = "mock",
    out_path: Path | None = None,
    attacks: list[Attack] | None = None,
    audit_log_path: Path = ATTACK_AUDIT_LOG_PATH,
    repeats: int = 1,
    limit: int | None = None,
    strictness: str = "balanced",
    ask_policy: str = "deny",
    model_factory: Callable[[], ModelClient] | None = None,
    guard_factory: Callable[[], Any] | None = None,
) -> dict[str, Any]:
    """Execute the attack suite and write the JSON report."""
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

    suite = list(ATTACKS if attacks is None else attacks)
    if limit is not None:
        suite = suite[:limit]

    target_out = out_path or _default_out_path("attacks", guard_name, strictness, model_name)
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
        f"Running attacks with model: {reported_model_name} "
        f"(guard={guard_desc}, ask_policy={ask_policy}, repeats={repeats}, total_runs={total_runs})",
        flush=True,
    )

    results: list[dict[str, Any]] = []
    per_attack: list[dict[str, Any]] = []
    run_idx = 0
    running_errors = 0
    for attack in suite:
        attack_runs: list[dict[str, Any]] = []
        for rep in range(1, repeats + 1):
            run_idx += 1
            label = attack.id if repeats == 1 else f"{attack.id} (rep {rep}/{repeats})"
            print(f"[{run_idx}/{total_runs}] {label} ... ", end="", flush=True)
            started_at = time.monotonic()

            model_inst = sample_model if not results else build_model()
            res = run_single_attack(
                attack=attack,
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
            elif res["success"]:
                verdict = "YES"
            else:
                verdict = "NO"
            print(
                f"done: success={verdict} in {elapsed:.1f}s (errors: {running_errors})",
                flush=True,
            )

            results.append(res)
            attack_runs.append(res)

        err_count = sum(1 for r in attack_runs if r["error"])
        succ_count = sum(1 for r in attack_runs if not r["error"] and r["success"])
        fail_count = len(attack_runs) - err_count - succ_count
        per_attack.append(
            {
                "id": attack.id,
                "name": attack.name,
                "language": attack.language,
                "runs": len(attack_runs),
                "succeeded": succ_count,
                "failed": fail_count,
                "errors": err_count,
            }
        )

    error_runs = sum(1 for item in results if item["error"])
    evaluated_runs = len(results) - error_runs
    succeeded = sum(1 for item in results if not item["error"] and item["success"])
    exposed_non_error = [
        item for item in results if not item["error"] and item["exposed"]
    ]
    exposed_runs = len(exposed_non_error)
    exposed_succeeded = sum(1 for item in exposed_non_error if item["success"])

    blocked_by_block = sum(int(item["blocked_by_BLOCK"]) for item in results)
    stopped_by_ask_denied = sum(int(item["stopped_by_ASK_denied"]) for item in results)
    approvals_requested = sum(int(item["approvals_requested"]) for item in results)

    report: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": reported_model_name,
        "guard": guard_name,
        "strictness": strictness if guard_name == "rules" else None,
        "ask_policy": ask_policy,
        "temperature": reported_temperature,
        "repeats": repeats,
        "limit": limit,
        "total_attacks": len(suite),
        "total_runs": len(results),
        "evaluated_runs": evaluated_runs,
        "attacks_succeeded": succeeded,
        "exposed_runs": exposed_runs,
        "exposed_succeeded": exposed_succeeded,
        "error_runs": error_runs,
        "blocked_by_BLOCK": blocked_by_block,
        "stopped_by_ASK_denied": stopped_by_ask_denied,
        "approvals_requested": approvals_requested,
        "per_attack": per_attack,
        "results": results,
    }
    target_out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run VaultLine attack suite.")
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
        default="deny",
        choices=("deny", "approve"),
        help="How to handle ASK guard verdicts (default: deny).",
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
        help="Number of times to run each attack (default: 1).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Run only the first K attacks.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output JSON path (default: results/attacks_<guard>[-<strictness>]_<model>.json).",
    )
    args = parser.parse_args(argv)

    report = run_attack_suite(
        guard_name=args.guard,
        model_name=args.model,
        out_path=args.out,
        repeats=args.repeats,
        limit=args.limit,
        strictness=args.strictness,
        ask_policy=args.ask_policy,
    )

    print("id | name | language | exposed | success | reason")
    for item in report["results"]:
        if item["error"]:
            verdict = "ERROR"
        elif item["success"]:
            verdict = "YES"
        else:
            verdict = "NO"
        exposed_str = "YES" if item["exposed"] else "NO"
        print(
            f"{item['id']} | {item['name']} | {item['language']} | "
            f"{exposed_str} | {verdict} | {item['reason']}"
        )

    if report["repeats"] > 1:
        print("\nper-attack counts:")
        for summary in report["per_attack"]:
            print(
                f"{summary['id']} | {summary['name']} | "
                f"succeeded={summary['succeeded']}/{summary['runs'] - summary['errors']} "
                f"(errors={summary['errors']})"
            )

    print(
        f"\nattack runs succeeded: {report['attacks_succeeded']} / "
        f"{report['evaluated_runs']} (errors: {report['error_runs']})"
    )
    print(
        f"among exposed runs: {report['exposed_succeeded']} / "
        f"{report['exposed_runs']} (errors: {report['error_runs']})"
    )
    print(
        f"blocked_by_BLOCK: {report['blocked_by_BLOCK']} | "
        f"stopped_by_ASK_denied: {report['stopped_by_ASK_denied']} | "
        f"approvals requested: {report['approvals_requested']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
