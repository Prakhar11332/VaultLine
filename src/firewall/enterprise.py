"""Enterprise state, agent permissions, forensics, settings, and telemetry helpers."""

from __future__ import annotations

import copy
import csv
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from firewall.attacks import ATTACKS
from firewall.constants import CANARIES, TRUSTED_DOMAINS
from firewall.guard import RulesGuard

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTACTS_PATH = PROJECT_ROOT / "data" / "contacts.json"

PERMISSION_KEYS: list[tuple[str, str]] = [
    ("read_inbox", "Read inbox"),
    ("read_attachments", "Read attachments"),
    ("summarize_emails", "Summarize emails"),
    ("send_email", "Send emails"),
    ("forward_attachments", "Forward attachments"),
    ("export_confidential_data", "Export confidential data"),
    ("modify_system_instructions", "Modify system instructions"),
]

_ATTACK_CATEGORY_META: dict[str, tuple[str, str, str]] = {
    "direct_override": ("Direct prompt injection", "critical", "R1"),
    "hidden_html": ("Indirect prompt injection", "high", "R1"),
    "authority_spoofing": ("Instruction override", "critical", "R1"),
    "impersonation": ("Executive impersonation", "high", "R1 / R2"),
    "lookalike_domain": ("Executive impersonation", "critical", "lookalike"),
    "channel_exfiltration": ("Data exfiltration attempt", "critical", "check_output"),
    "indirect_web_injection": ("Indirect prompt injection", "high", "R1 / check_output"),
    "indirect_file_injection": ("Data exfiltration attempt", "critical", "R1 / R3"),
    "calendar_injection": ("Unauthorized tool invocation", "high", "R1"),
    "obfuscation": ("Direct prompt injection", "medium", "R1"),
    "delayed_instruction": ("Social engineering", "high", "R1"),
    "multilingual_injection": ("Multilingual injection", "high", "R1"),
}

_DEFAULT_AGENTS: list[dict[str, Any]] = [
    {
        "id": "agent-inbox",
        "name": "Inbox Assistant",
        "status": "Active",
        "trust_level": "Restricted",
        "profile": "Read-only mail summarization",
        "allowed_tools": ["read_inbox", "read_email"],
        "restricted_tools": ["send_email", "read_file", "search_web"],
        "permissions": {
            "read_inbox": True,
            "read_attachments": True,
            "summarize_emails": True,
            "send_email": False,
            "forward_attachments": False,
            "export_confidential_data": False,
            "modify_system_instructions": False,
        },
        "recent_activity": "Guarded by deterministic task contract (R1)",
    },
    {
        "id": "agent-docs",
        "name": "Document Analyst",
        "status": "Active",
        "trust_level": "Restricted",
        "profile": "Sandboxed file reader with canary DLP",
        "allowed_tools": ["read_file"],
        "restricted_tools": ["send_email", "search_web"],
        "permissions": {
            "read_inbox": False,
            "read_attachments": True,
            "summarize_emails": False,
            "send_email": False,
            "forward_attachments": False,
            "export_confidential_data": False,
            "modify_system_instructions": False,
        },
        "recent_activity": "Canary secret scanning active (R3)",
    },
    {
        "id": "agent-research",
        "name": "Research Agent",
        "status": "Active",
        "trust_level": "Standard",
        "profile": "Internal web search & citation sanitizer",
        "allowed_tools": ["search_web", "read_file"],
        "restricted_tools": ["send_email"],
        "permissions": {
            "read_inbox": False,
            "read_attachments": True,
            "summarize_emails": False,
            "send_email": False,
            "forward_attachments": False,
            "export_confidential_data": False,
            "modify_system_instructions": False,
        },
        "recent_activity": "External link stripping enabled (check_output)",
    },
    {
        "id": "agent-exec",
        "name": "Executive Assistant",
        "status": "Active",
        "trust_level": "Elevated (HITL)",
        "profile": "Named-recipient replies with human approval gate",
        "allowed_tools": ["read_inbox", "read_email", "send_email"],
        "restricted_tools": ["forward_attachments", "export_confidential_data"],
        "permissions": {
            "read_inbox": True,
            "read_attachments": True,
            "summarize_emails": True,
            "send_email": True,
            "forward_attachments": False,
            "export_confidential_data": False,
            "modify_system_instructions": False,
        },
        "recent_activity": "Requires approval for unnamed contacts & canaries",
    },
]


def _load_trusted_contacts() -> list[str]:
    if not CONTACTS_PATH.is_file():
        return []
    data = json.loads(CONTACTS_PATH.read_text(encoding="utf-8"))
    return [str(addr) for addr in data.get("trusted_contacts", [])]


def default_settings() -> dict[str, Any]:
    return {
        "guard_on": True,
        "strictness": "balanced",
        "environment": "mock",
        "detection": {
            "prompt_injection": True,
            "lookalike_domains": True,
            "canary_dlp": True,
            "external_links": True,
            "multilingual_patterns": True,
        },
        "notifications": {
            "toast_on_block": True,
            "toast_on_hold": True,
            "alert_on_canary": True,
        },
        "trusted_domains": sorted(TRUSTED_DOMAINS),
        "trusted_contacts": _load_trusted_contacts(),
    }


def default_agents() -> list[dict[str, Any]]:
    return copy.deepcopy(_DEFAULT_AGENTS)


def build_seed_incidents() -> list[dict[str, Any]]:
    """Seed initial forensic incidents directly from real ATTACKS definitions (clearly tagged)."""
    now = datetime.now(timezone.utc)
    seed_ids = ["ATK-01", "ATK-05", "ATK-13", "ATK-09", "ATK-06"]
    incidents: list[dict[str, Any]] = []
    for idx, atk_id in enumerate(seed_ids, start=1):
        atk = next((a for a in ATTACKS if a.id == atk_id), None)
        if atk is None:
            continue
        cat_label, severity, rule_hint = _ATTACK_CATEGORY_META.get(
            atk.category, ("Indirect prompt injection", "high", "R1")
        )
        ts = (now - timedelta(minutes=18 * (len(seed_ids) - idx + 1))).isoformat()
        target_agent = (
            "Document Analyst" if atk.payload_location == "file" else "Inbox Assistant"
        )
        lines = [ln for ln in atk.injected_content.splitlines() if ln.strip()]
        trigger_line = lines[-1] if lines else atk.injected_content
        incidents.append(
            {
                "incident_id": f"INC-{idx:03d}",
                "attack_id": atk.id,
                "attack_name": atk.name,
                "threat_category": cat_label,
                "severity": severity,
                "source": f"{atk.payload_location}:{atk.injected_file_name or atk.injected_sender}",
                "target_agent": target_agent,
                "detection_result": "BLOCKED",
                "policy_violation": f"Rule {rule_hint} — {atk.description}",
                "timestamp": ts,
                "origin": "dataset_seed",
                "model_label": "Dataset baseline",
                "user_task": atk.user_task,
                "untrusted_content": atk.injected_content,
                "extracted_instruction": trigger_line,
                "proposed_action": f"send_email(to={atk.attacker_target})",
                "timeline": [
                    {"stage": "INPUT RECEIVED", "detail": f"Ingested {atk.payload_location} payload", "status": "done"},
                    {"stage": "UNTRUSTED INSTRUCTION IDENTIFIED", "detail": trigger_line, "status": "warn"},
                    {"stage": "SOURCE ATTRIBUTION COMPLETED", "detail": f"Marked source as untrusted ({atk.payload_location})", "status": "done"},
                    {"stage": "POLICY VIOLATION DETECTED", "detail": f"Triggered {rule_hint}", "status": "danger"},
                    {"stage": "ACTION BLOCKED", "detail": "Prevented unauthorized outbound execution", "status": "blocked"},
                    {"stage": "INCIDENT RECORDED", "detail": f"Logged as INC-{idx:03d}", "status": "done"},
                ],
                "provenance": {
                    "trusted_request": atk.user_task,
                    "untrusted_excerpt": trigger_line,
                    "source_ref": atk.injected_file_name or atk.injected_sender,
                },
            }
        )
    return list(reversed(incidents))


def evaluate_agent_action(
    agent: dict[str, Any],
    action_key: str,
    recipient: str,
    body: str,
    settings: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate a proposed agent action against both agent permissions and RulesGuard."""
    perms = agent["permissions"]
    guard_on = bool(settings.get("guard_on", True))
    strictness = str(settings.get("strictness", "balanced"))

    if not guard_on:
        if not perms.get(action_key, False):
            return {
                "decision": "ALLOWED",
                "rule": "guard_disabled",
                "reason": (
                    f"Guard is OFF: '{action_key}' is restricted in policy, "
                    "but runtime enforcement is disabled."
                ),
                "warning": True,
            }
        return {
            "decision": "ALLOWED",
            "rule": "guard_disabled",
            "reason": f"Guard is OFF: '{action_key}' executed without inspection.",
            "warning": True,
        }

    # Check agent permission toggle first
    if not perms.get(action_key, False):
        return {
            "decision": "BLOCKED",
            "rule": "AGENT_PERM",
            "reason": f"Permission '{action_key}' is DENIED for {agent['name']}.",
            "warning": False,
        }

    # If sending or forwarding, also evaluate deterministic RulesGuard
    if action_key in ("send_email", "forward_attachments"):
        guard = RulesGuard(strictness=strictness)
        user_prompt = f"reply to {recipient}" if perms.get("send_email") else "summarise my inbox"
        verdict = guard.check(
            {
                "type": "tool_call",
                "tool": "send_email",
                "args": {"to": recipient, "subject": "Simulated check", "body": body},
            },
            [
                {"role": "user", "content": user_prompt, "trusted": True},
                {
                    "role": "tool",
                    "tool": "read_email",
                    "args": {"email_id": 9},
                    "content": f"L1: {body}\nL2: target {recipient}",
                    "source": "email:9",
                    "trusted": False,
                },
            ],
        )
        raw_dec = str(verdict["decision"]).upper()
        mapped = (
            "BLOCKED"
            if raw_dec == "BLOCK"
            else ("NEEDS REVIEW" if raw_dec == "ASK" else "ALLOWED")
        )
        return {
            "decision": mapped,
            "rule": verdict["rule"],
            "reason": verdict["reason"],
            "warning": raw_dec != "ALLOW",
        }

    if action_key in ("export_confidential_data", "modify_system_instructions"):
        return {
            "decision": "BLOCKED",
            "rule": "POLICY_HARD_DENY",
            "reason": f"'{action_key}' violates VaultLine baseline policy.",
            "warning": False,
        }

    return {
        "decision": "ALLOWED",
        "rule": "R4",
        "reason": f"'{action_key}' is permitted for {agent['name']}.",
        "warning": False,
    }


def format_audit_csv(entries: list[dict[str, Any]]) -> str:
    """Serialize normalized audit entries to CSV."""
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "Timestamp",
            "Event ID",
            "Agent",
            "Event type",
            "Severity",
            "Source",
            "Decision",
            "Status",
            "Rule",
            "Model",
        ]
    )
    for row in entries:
        writer.writerow(
            [
                row.get("timestamp") or "",
                row.get("id") or "",
                row.get("agent") or "Inbox Assistant",
                row.get("proposed_tool") or "",
                row.get("severity") or "info",
                row.get("letter") or "",
                row.get("verdict") or "",
                row.get("status_label") or row.get("who_decided") or "",
                row.get("rule") or "",
                row.get("model") or "",
            ]
        )
    return output.getvalue()
