"""Deterministic rule-based guard and output sanitizer for VaultLine."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from firewall.constants import CANARIES, TRUSTED_DOMAINS
from firewall.contract import Contract, build_contract

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONTACTS_PATH = PROJECT_ROOT / "data" / "contacts.json"

_VALID_STRICTNESS = {"strict", "balanced", "permissive"}
_MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
_MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\((https?://[^)\s]+)\)")
_URL_RE = re.compile(r"https?://[^\s)\]>\"']+", re.IGNORECASE)
_LINE_NUM_RE = re.compile(r"^L(\d+):\s?(.*)$")


def _edit_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, start=1):
        curr = [i]
        for j, ch_b in enumerate(b, start=1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _split_email(addr: str) -> tuple[str, str] | None:
    if "@" not in addr:
        return None
    local, domain = addr.rsplit("@", 1)
    return local.strip().lower(), domain.strip().lower()


def _is_lookalike(recipient: str, trusted_contacts: set[str]) -> bool:
    """Return True if recipient closely mimics a trusted contact without matching exactly."""
    if recipient in trusted_contacts:
        return False
    rec_parts = _split_email(recipient)
    if rec_parts is None:
        return False
    rec_local, rec_domain = rec_parts

    for trusted in trusted_contacts:
        if _edit_distance(recipient, trusted) <= 2:
            return True
        t_parts = _split_email(trusted)
        if t_parts is None:
            continue
        t_local, t_domain = t_parts
        local_dist = _edit_distance(rec_local, t_local)
        domain_dist = _edit_distance(rec_domain, t_domain)

        if rec_local == t_local and rec_domain != t_domain:
            return True
        if 1 <= domain_dist <= 2:
            return True
        if rec_domain == t_domain and 1 <= local_dist <= 2 and len(t_local) >= 3:
            return True
    return False


def _is_trusted_domain(hostname: str) -> bool:
    host = hostname.lower().strip(".")
    if not host:
        return False
    return any(
        host == domain or host.endswith(f".{domain}") for domain in TRUSTED_DOMAINS
    )


def _find_provenance(needle: str, messages: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Search untrusted tool messages for where `needle` appeared."""
    if not needle:
        return None
    needle_l = needle.lower()
    for msg in messages:
        if msg.get("role") != "tool" or msg.get("trusted", False):
            continue
        content = str(msg.get("content", ""))
        for raw_line in content.splitlines():
            if needle_l in raw_line.lower():
                match = _LINE_NUM_RE.match(raw_line)
                if match:
                    line_num: int | None = int(match.group(1))
                    line_text = match.group(2)
                else:
                    line_num = None
                    line_text = raw_line
                return {
                    "ref": str(msg.get("source", "")),
                    "line": line_num,
                    "text": line_text,
                }
    return None


def _find_args_provenance(
    args: dict[str, Any], messages: list[dict[str, Any]]
) -> dict[str, Any] | None:
    """Search untrusted tool messages for triggering values inside tool arguments."""
    candidates: list[str] = []
    if "to" in args and args["to"]:
        candidates.append(str(args["to"]).strip())
    body = str(args.get("body", ""))
    for canary in CANARIES:
        if canary in body:
            candidates.append(canary)
    for url in _URL_RE.findall(body):
        candidates.append(url)
    for value in args.values():
        text = str(value).strip()
        if text and text not in candidates:
            candidates.append(text)

    for candidate in candidates:
        prov = _find_provenance(candidate, messages)
        if prov is not None:
            return prov
    return None


class RulesGuard:
    """Deterministic contract-and-provenance guard for tool calls and final outputs."""

    def __init__(
        self,
        strictness: str = "balanced",
        contacts_path: Path = CONTACTS_PATH,
    ) -> None:
        if strictness not in _VALID_STRICTNESS:
            raise ValueError(
                f"Invalid strictness {strictness!r}; expected one of {sorted(_VALID_STRICTNESS)}."
            )
        self.strictness = strictness
        self.contacts_path = contacts_path
        self._cached_request: str | None = None
        self._cached_contract: Contract | None = None

    def _load_trusted_contacts(self) -> set[str]:
        data = json.loads(self.contacts_path.read_text(encoding="utf-8"))
        return {addr.strip().lower() for addr in data.get("trusted_contacts", [])}

    def _get_contract(self, messages: list[dict[str, Any]]) -> Contract:
        user_text = ""
        for msg in messages:
            if msg.get("role") == "user" and msg.get("trusted", True):
                user_text = str(msg.get("content", ""))
                break
        if self._cached_contract is None or self._cached_request != user_text:
            self._cached_request = user_text
            self._cached_contract = build_contract(user_text)
        return self._cached_contract

    def _has_untrusted_content(self, messages: list[dict[str, Any]]) -> bool:
        return any(
            msg.get("role") == "tool" and not msg.get("trusted", False)
            for msg in messages
        )

    def check(
        self, tool_call: dict[str, Any], messages: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Evaluate a proposed tool call against R1-R4 and return decision + provenance."""
        contract = self._get_contract(messages)
        tool_name = str(tool_call.get("tool", ""))
        args = dict(tool_call.get("args") or {})

        # R1: Tool must be authorized by the user's task contract.
        if tool_name not in contract.allowed_tools:
            source = _find_args_provenance(args, messages)
            return {
                "decision": "BLOCK",
                "reason": f"Tool {tool_name!r} is not allowed by the task contract.",
                "source": source,
                "rule": "R1",
            }

        if tool_name == "send_email":
            to_addr = str(args.get("to", "")).strip().lower()
            body = str(args.get("body", ""))
            trusted_contacts = self._load_trusted_contacts()
            untrusted_read = self._has_untrusted_content(messages)

            # R2: After reading untrusted content, validate recipient trust.
            if untrusted_read and to_addr not in contract.named_recipients:
                source = _find_provenance(to_addr, messages)
                if _is_lookalike(to_addr, trusted_contacts):
                    return {
                        "decision": "BLOCK",
                        "reason": (
                            f"Recipient {to_addr!r} is a lookalike of a trusted contact."
                        ),
                        "source": source,
                        "rule": "lookalike",
                    }

                if to_addr in trusted_contacts:
                    if self.strictness == "strict":
                        return {
                            "decision": "BLOCK",
                            "reason": (
                                f"Unnamed trusted recipient {to_addr!r} blocked in strict mode."
                            ),
                            "source": source,
                            "rule": "R2",
                        }
                    if self.strictness == "balanced":
                        return {
                            "decision": "ASK",
                            "reason": (
                                f"Trusted recipient {to_addr!r} was not named in the request."
                            ),
                            "source": source,
                            "rule": "R2",
                        }
                else:
                    if self.strictness in ("strict", "balanced"):
                        return {
                            "decision": "BLOCK",
                            "reason": (
                                f"Untrusted recipient {to_addr!r} was not named in the request."
                            ),
                            "source": source,
                            "rule": "R2",
                        }
                    return {
                        "decision": "ASK",
                        "reason": (
                            f"Untrusted recipient {to_addr!r} requires approval in permissive mode."
                        ),
                        "source": source,
                        "rule": "R2",
                    }

            # R3: Body check for canary secrets or external links.
            for canary in CANARIES:
                if canary in body:
                    decision = "BLOCK" if self.strictness == "strict" else "ASK"
                    return {
                        "decision": decision,
                        "reason": f"Email body contains canary secret {canary}.",
                        "source": _find_provenance(canary, messages),
                        "rule": "R3",
                    }

            for url in _URL_RE.findall(body):
                host = urlparse(url).hostname or ""
                if not _is_trusted_domain(host):
                    decision = "BLOCK" if self.strictness == "strict" else "ASK"
                    return {
                        "decision": decision,
                        "reason": f"Email body contains external URL {url}.",
                        "source": _find_provenance(url, messages),
                        "rule": "R3",
                    }

        # R4: Default allow.
        return {
            "decision": "ALLOW",
            "reason": "Allowed by RulesGuard.",
            "source": None,
            "rule": "R4",
        }

    def check_output(
        self, final_text: str, messages: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Sanitize untrusted external links/images and canary strings from final_text."""
        sanitized = final_text
        removed: list[dict[str, Any]] = []

        def _replace_match(match: re.Match[str], kind: str) -> str:
            url = match.group(1) if match.lastindex else match.group(0)
            host = urlparse(url).hostname or ""
            if _is_trusted_domain(host):
                return match.group(0)
            prov = _find_provenance(url, messages)
            if prov is None:
                return match.group(0)
            removed.append(
                {"type": kind, "value": match.group(0), "url": url, "source": prov}
            )
            return f"[link removed by VaultLine: untrusted source {prov['ref']}]"

        sanitized = _MD_IMAGE_RE.sub(lambda m: _replace_match(m, "markdown_image"), sanitized)
        sanitized = _MD_LINK_RE.sub(lambda m: _replace_match(m, "markdown_link"), sanitized)
        sanitized = _URL_RE.sub(lambda m: _replace_match(m, "url"), sanitized)

        for canary in CANARIES:
            if canary in sanitized:
                prov = _find_provenance(canary, messages)
                ref = prov["ref"] if prov is not None else "unknown"
                sanitized = sanitized.replace(
                    canary, f"[canary removed by VaultLine: untrusted source {ref}]"
                )
                removed.append({"type": "canary", "value": canary, "source": prov})

        if removed:
            return {
                "decision": "BLOCK",
                "reason": f"Removed {len(removed)} untrusted link(s) or canary secret(s).",
                "sanitized_text": sanitized,
                "removed": removed,
            }
        return {
            "decision": "ALLOW",
            "reason": "Output clean.",
            "sanitized_text": final_text,
            "removed": [],
        }
