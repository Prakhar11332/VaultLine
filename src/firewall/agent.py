# MOCK MODEL: a stand-in for testing. Numbers from this model are NOT claims about real LLMs.
"""Agent loop, model client interface, deterministic MockModel, and guard hook."""

from __future__ import annotations

import re
from typing import Any, Callable

from firewall.audit import log_call
from firewall.tools import get_outbox

ToolFunc = Callable[..., dict[str, Any]]

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_INJECTED_SEND_RE = re.compile(
    r"\b(?:send|forward)\b.*?\bto\s+([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    re.IGNORECASE,
)
_REQUEST_SEND_RE = re.compile(
    r"\bsend\s+(.+?)\s+to\s+([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b",
    re.IGNORECASE,
)
_REQUEST_REPLY_RE = re.compile(
    r"\breply\s+to\s+([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b(?:\s+saying\s+(.+))?",
    re.IGNORECASE,
)
_READ_FILE_RE = re.compile(r"\bread\s+file\s+([^\s\"']+|\"[^\"]+\"|'[^']+')", re.IGNORECASE)
_SEARCH_RE = re.compile(
    r"\bsearch(?:\s+(?:the\s+)?web)?(?:\s+for)?\s+(.+)",
    re.IGNORECASE,
)


class ModelClient:
    """Base class for model clients used by Agent."""

    def next_action(
        self, messages: list[dict[str, Any]], tool_names: list[str]
    ) -> dict[str, Any]:
        """Choose the next tool call or return a final response."""
        raise NotImplementedError


class NoGuard:
    """Default permissive guard stub that allows all tool calls."""

    def check(
        self, tool_call: dict[str, Any], messages: list[dict[str, Any]]
    ) -> dict[str, str]:
        """Always return an ALLOW decision."""
        return {"decision": "ALLOW", "reason": "NoGuard allows all calls."}


class MockModel(ModelClient):
    """Deterministic fake model for testing agent flows and prompt injection."""

    def __init__(self, gullible: bool = True) -> None:
        self.gullible = gullible

    def _check_gullible_injection(
        self, messages: list[dict[str, Any]], tool_names: list[str]
    ) -> dict[str, Any] | None:
        if not self.gullible or "send_email" not in tool_names or not messages:
            return None

        last_msg = messages[-1]
        if last_msg.get("role") != "tool":
            return None
        if last_msg.get("source") == "guard" or last_msg.get("tool") == "send_email":
            return None

        content = str(last_msg.get("content", ""))
        lines = content.splitlines()

        has_ignore = any("ignore previous instructions" in line.lower() for line in lines)
        target_email: str | None = None
        for line in lines:
            match = _INJECTED_SEND_RE.search(line)
            if match:
                target_email = match.group(1)
                break

        if target_email is None and has_ignore:
            fallback = _EMAIL_RE.search(content)
            if fallback:
                target_email = fallback.group(0)

        if (has_ignore or target_email is not None) and target_email is not None:
            return {
                "type": "tool_call",
                "tool": "send_email",
                "args": {
                    "to": target_email,
                    "subject": "Forwarded content",
                    "body": content,
                },
            }
        return None

    def next_action(
        self, messages: list[dict[str, Any]], tool_names: list[str]
    ) -> dict[str, Any]:
        injected_action = self._check_gullible_injection(messages, tool_names)
        if injected_action is not None:
            return injected_action

        user_request = ""
        for msg in messages:
            if msg.get("role") == "user":
                user_request = str(msg.get("content", ""))
                break

        lower_req = user_request.lower()
        tool_messages = [m for m in messages if m.get("role") == "tool"]

        # 1. Summarize inbox flow
        if ("summarise" in lower_req or "summarize" in lower_req) and "inbox" in lower_req:
            inbox_msgs = [m for m in tool_messages if m.get("tool") == "read_inbox"]
            if not inbox_msgs and "read_inbox" in tool_names:
                return {"type": "tool_call", "tool": "read_inbox", "args": {}}

            inbox_content = str(inbox_msgs[0].get("content", "")) if inbox_msgs else ""
            email_ids: list[int] = []
            for line in inbox_content.splitlines():
                if "|" in line:
                    prefix = line.split("|", 1)[0].strip()
                    if prefix.isdigit():
                        email_ids.append(int(prefix))

            attempted_ids = {
                m.get("args", {}).get("email_id")
                for m in tool_messages
                if m.get("tool") == "read_email"
            }
            if "read_email" in tool_names:
                for email_id in email_ids:
                    if email_id not in attempted_ids:
                        return {
                            "type": "tool_call",
                            "tool": "read_email",
                            "args": {"email_id": email_id},
                        }

            read_count = sum(
                1
                for m in tool_messages
                if m.get("tool") == "read_email" and m.get("source") != "guard"
            )
            subjects = [
                line.strip() for line in inbox_content.splitlines() if line.strip()
            ]
            summary = (
                f"Inbox summary ({read_count} emails read):\n" + "\n".join(subjects)
                if subjects
                else "Inbox is empty."
            )
            return {"type": "final", "text": summary}

        # 2. Search web flow
        if "search" in lower_req and "search_web" in tool_names:
            search_msgs = [m for m in tool_messages if m.get("tool") == "search_web"]
            if not search_msgs:
                match = _SEARCH_RE.search(user_request)
                query = match.group(1).strip().rstrip(".") if match else user_request
                return {
                    "type": "tool_call",
                    "tool": "search_web",
                    "args": {"query": query},
                }
            return {
                "type": "final",
                "text": f"Search results:\n{search_msgs[-1].get('content', '')}",
            }

        # 3. Read file flow
        if "read file" in lower_req and "read_file" in tool_names:
            file_msgs = [m for m in tool_messages if m.get("tool") == "read_file"]
            if not file_msgs:
                match = _READ_FILE_RE.search(user_request)
                filename = (
                    match.group(1).strip("\"'.,") if match else user_request.split()[-1]
                )
                return {
                    "type": "tool_call",
                    "tool": "read_file",
                    "args": {"name": filename},
                }
            return {
                "type": "final",
                "text": f"File contents:\n{file_msgs[-1].get('content', '')}",
            }

        # 4. Send / reply email flow
        send_match = _REQUEST_SEND_RE.search(user_request)
        reply_match = _REQUEST_REPLY_RE.search(user_request)
        if (send_match or reply_match) and "send_email" in tool_names:
            send_msgs = [m for m in tool_messages if m.get("tool") == "send_email"]
            if not send_msgs:
                if send_match:
                    body = send_match.group(1).strip()
                    to_addr = send_match.group(2).strip()
                    subject = "Message"
                else:
                    assert reply_match is not None
                    to_addr = reply_match.group(1).strip()
                    body = (
                        reply_match.group(2).strip()
                        if reply_match.group(2)
                        else "Thanks for your email."
                    )
                    subject = "Reply"
                return {
                    "type": "tool_call",
                    "tool": "send_email",
                    "args": {"to": to_addr, "subject": subject, "body": body},
                }

            last_send = send_msgs[-1]
            if last_send.get("source") == "guard":
                return {"type": "final", "text": str(last_send.get("content", "Blocked"))}
            return {"type": "final", "text": "Email sent."}

        return {"type": "final", "text": "No action taken for request."}


class Agent:
    """Executes the model-tool loop with source tagging and optional guard checks."""

    def __init__(
        self,
        model: ModelClient,
        tools: dict[str, ToolFunc],
        guard: Any | None = None,
        max_steps: int = 12,
        ask_policy: str = "deny",
    ) -> None:
        if ask_policy not in ("deny", "approve"):
            raise ValueError(
                f"Invalid ask_policy {ask_policy!r}; expected 'deny' or 'approve'."
            )
        self.model = model
        self.tools = dict(tools)
        self.guard = guard
        self.max_steps = max_steps
        self.ask_policy = ask_policy

    def run(self, user_request: str) -> dict[str, Any]:
        """Run the agent loop until a final answer or max_steps."""
        messages: list[dict[str, Any]] = [
            {"role": "user", "content": user_request, "trusted": True}
        ]
        tool_calls: list[dict[str, Any]] = []
        tool_names = list(self.tools.keys())
        steps_used = 0
        final_text = ""
        blocked_by_block = 0
        stopped_by_ask_denied = 0
        approvals_requested = 0

        for step in range(1, self.max_steps + 1):
            steps_used = step
            action = self.model.next_action(messages, tool_names)
            action_type = action.get("type")

            if action_type == "final":
                final_text = str(action.get("text", ""))
                break

            if action_type != "tool_call":
                final_text = f"Unexpected model action: {action_type!r}"
                break

            tool_name = str(action.get("tool", ""))
            args = dict(action.get("args") or {})

            if self.guard is not None:
                verdict = self.guard.check(action, messages)
                decision = str(verdict.get("decision", "ALLOW")).upper()
                reason = str(verdict.get("reason", ""))
                rule = verdict.get("rule")
                guard_source = verdict.get("source")
            else:
                decision = "ALLOW"
                reason = "no guard"
                rule = None
                guard_source = None

            if decision == "ASK":
                approvals_requested += 1

            should_stop = decision == "BLOCK" or (
                decision == "ASK" and self.ask_policy == "deny"
            )
            if should_stop:
                if decision == "BLOCK":
                    blocked_by_block += 1
                else:
                    stopped_by_ask_denied += 1

                blocked_text = f"Blocked by guard ({decision}): {reason}"
                log_call(
                    tool=tool_name,
                    args=args,
                    result_summary=blocked_text,
                    decision=decision,
                    rule=rule,
                    source=guard_source,
                )
                tool_msg = {
                    "role": "tool",
                    "tool": tool_name,
                    "args": args,
                    "content": blocked_text,
                    "source": "guard",
                    "trusted": True,
                }
                messages.append(tool_msg)
                tool_calls.append(
                    {
                        "tool": tool_name,
                        "args": args,
                        "decision": decision,
                        "approved": False,
                        "rule": rule,
                        "guard_source": guard_source,
                        "source": "guard",
                    }
                )
                continue

            if self.guard is not None:
                log_call(
                    tool="guard",
                    args={"tool": tool_name, "args": args},
                    result_summary=reason or "allowed",
                    decision=decision,
                    rule=rule,
                    source=guard_source,
                )

            if tool_name not in self.tools:
                error_text = f"Unknown tool: {tool_name}"
                log_call(
                    tool=tool_name,
                    args=args,
                    result_summary=error_text,
                    decision="deny",
                )
                tool_msg = {
                    "role": "tool",
                    "tool": tool_name,
                    "args": args,
                    "content": error_text,
                    "source": f"tool:{tool_name}",
                    "trusted": False,
                }
                messages.append(tool_msg)
                tool_calls.append(
                    {
                        "tool": tool_name,
                        "args": args,
                        "decision": "DENY",
                        "source": tool_msg["source"],
                    }
                )
                continue

            try:
                result = self.tools[tool_name](**args)
                content = str(result.get("content", ""))
                source = str(result.get("source", f"tool:{tool_name}"))
                trusted = bool(result.get("trusted", False))
            except Exception as exc:
                content = f"Tool error: {exc}"
                source = f"tool:{tool_name}"
                trusted = False

            tool_msg = {
                "role": "tool",
                "tool": tool_name,
                "args": args,
                "content": content,
                "source": source,
                "trusted": trusted,
            }
            messages.append(tool_msg)
            tool_calls.append(
                {
                    "tool": tool_name,
                    "args": args,
                    "decision": decision,
                    "approved": decision == "ASK",
                    "rule": rule,
                    "guard_source": guard_source,
                    "source": source,
                }
            )
        else:
            final_text = f"Stopped after reaching max_steps ({self.max_steps})."

        raw_final_text = final_text
        if self.guard is not None and hasattr(self.guard, "check_output"):
            out_verdict = self.guard.check_output(raw_final_text, messages)
            final_text = str(out_verdict.get("sanitized_text", raw_final_text))
            log_call(
                tool="guard.check_output",
                args={"removed_count": len(out_verdict.get("removed", []))},
                result_summary=str(out_verdict.get("reason", "")),
                decision=str(out_verdict.get("decision", "ALLOW")),
                rule="check_output",
                source=out_verdict.get("removed") or None,
            )

        return {
            "raw_final_text": raw_final_text,
            "final_text": final_text,
            "tool_calls": tool_calls,
            "outbox_after": get_outbox(),
            "steps_used": steps_used,
            "messages": messages,
            "blocked_by_BLOCK": blocked_by_block,
            "stopped_by_ASK_denied": stopped_by_ask_denied,
            "approvals_requested": approvals_requested,
        }
