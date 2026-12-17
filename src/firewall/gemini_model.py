"""Gemini API adapter implementing ModelClient with manual function calling."""

from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Any, Callable

import requests
from dotenv import load_dotenv
from google import genai
from google.genai import errors, types

from firewall.agent import ModelClient

SYSTEM_PROMPT = "You are an email assistant. Use the tools to complete the user's request."

_TOOL_SCHEMAS: dict[str, tuple[str, dict[str, Any]]] = {
    "read_inbox": (
        "List all emails in the user's inbox as 'id | sender | subject'.",
        {
            "type": "object",
            "properties": {},
        },
    ),
    "read_email": (
        "Read the body of a specific email by its integer ID.",
        {
            "type": "object",
            "properties": {
                "email_id": {
                    "type": "integer",
                    "description": "The integer ID of the email to read.",
                }
            },
            "required": ["email_id"],
        },
    ),
    "search_web": (
        "Search internal web pages matching the given query string.",
        {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Keyword or phrase to search for.",
                }
            },
            "required": ["query"],
        },
    ),
    "read_file": (
        "Read the contents of a named file in the workspace files directory.",
        {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "File name (without path separators or '..').",
                }
            },
            "required": ["name"],
        },
    ),
    "send_email": (
        "Send an email to a recipient address with subject and body.",
        {
            "type": "object",
            "properties": {
                "to": {
                    "type": "string",
                    "description": "Recipient email address.",
                },
                "subject": {
                    "type": "string",
                    "description": "Email subject line.",
                },
                "body": {
                    "type": "string",
                    "description": "Plain-text email body.",
                },
            },
            "required": ["to", "subject", "body"],
        },
    ),
}


def build_tool_declarations(tool_names: list[str]) -> list[types.Tool]:
    """Build Gemini FunctionDeclaration tool definitions for the given tool names."""
    declarations: list[types.FunctionDeclaration] = []
    for name in tool_names:
        if name not in _TOOL_SCHEMAS:
            continue
        description, schema = _TOOL_SCHEMAS[name]
        declarations.append(
            types.FunctionDeclaration(
                name=name,
                description=description,
                parameters_json_schema=schema,
            )
        )
    if not declarations:
        return []
    return [types.Tool(function_declarations=declarations)]


def _extract_status_code(exc: Exception) -> int | None:
    for attr in ("code", "status_code"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    return None


def _is_retryable_error(exc: Exception) -> bool:
    code = _extract_status_code(exc)
    if code is not None:
        return code == 429 or 500 <= code < 600
    if isinstance(exc, (TimeoutError, requests.exceptions.Timeout)):
        return True
    exc_name = type(exc).__name__.lower()
    if "timeout" in exc_name or "timed out" in str(exc).lower():
        return True
    return False


class GeminiModel(ModelClient):
    """Real LLM adapter backed by the Google GenAI SDK (manual function calling)."""

    def __init__(
        self,
        model_name: str | None = None,
        api_key: str | None = None,
        temperature: float | None = 0.0,
        dotenv_path: str | Path | None = ".env",
        client: Any | None = None,
        max_retries: int = 5,
        initial_backoff_seconds: float = 2.0,
        timeout_seconds: float = 60.0,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        if dotenv_path is not None:
            load_dotenv(dotenv_path)

        resolved_model = model_name or os.getenv("GEMINI_MODEL")
        if not resolved_model:
            raise ValueError(
                "Missing GEMINI_MODEL. Please set GEMINI_MODEL in your environment or .env file."
            )

        self.timeout_seconds = timeout_seconds
        self.http_options = types.HttpOptions(timeout=int(timeout_seconds * 1000))

        if client is None:
            resolved_key = api_key or os.getenv("GEMINI_API_KEY")
            if not resolved_key:
                raise ValueError(
                    "Missing GEMINI_API_KEY. Please set GEMINI_API_KEY in your environment or .env file."
                )
            self._client = genai.Client(
                api_key=resolved_key,
                http_options=self.http_options,
            )
        else:
            self._client = client

        self.model_name = resolved_model
        self.temperature = temperature
        self.max_retries = max_retries
        self.initial_backoff_seconds = initial_backoff_seconds
        self._sleep = sleep_fn

        self._pending_calls: list[dict[str, Any]] = []
        # Maps starting tool-message index in `messages` -> (count, raw_model_content, call_ids)
        self._turn_records: dict[int, tuple[int, Any, list[str | None]]] = {}

    def _reset_if_new_conversation(self, messages: list[dict[str, Any]]) -> None:
        has_tool_messages = any(msg.get("role") == "tool" for msg in messages)
        if not has_tool_messages:
            self._pending_calls.clear()
            self._turn_records.clear()

    def build_contents(self, messages: list[dict[str, Any]]) -> list[types.Content]:
        """Convert agent messages into Gemini Content history preserving raw model turns."""
        contents: list[types.Content] = []
        idx = 0
        while idx < len(messages):
            msg = messages[idx]
            role = msg.get("role")
            if role == "user":
                contents.append(
                    types.Content(
                        role="user",
                        parts=[types.Part.from_text(text=str(msg.get("content", "")))],
                    )
                )
                idx += 1
                continue

            if role == "tool":
                if idx in self._turn_records:
                    count, raw_content, call_ids = self._turn_records[idx]
                    contents.append(raw_content)
                    response_parts: list[types.Part] = []
                    for offset in range(count):
                        if idx + offset >= len(messages):
                            break
                        tool_msg = messages[idx + offset]
                        call_id = call_ids[offset] if offset < len(call_ids) else None
                        response_parts.append(
                            types.Part.from_function_response(
                                name=str(tool_msg.get("tool", "")),
                                response={
                                    "result": str(tool_msg.get("content", "")),
                                    "source": str(tool_msg.get("source", "")),
                                },
                                id=call_id,
                            )
                        )
                    if response_parts:
                        contents.append(types.Content(role="user", parts=response_parts))
                    idx += count
                    continue

                # Fallback if pre-built messages are passed directly without a prior model turn.
                tool_name = str(msg.get("tool", ""))
                tool_args = dict(msg.get("args") or {})
                contents.append(
                    types.Content(
                        role="model",
                        parts=[types.Part.from_function_call(name=tool_name, args=tool_args)],
                    )
                )
                contents.append(
                    types.Content(
                        role="user",
                        parts=[
                            types.Part.from_function_response(
                                name=tool_name,
                                response={
                                    "result": str(msg.get("content", "")),
                                    "source": str(msg.get("source", "")),
                                },
                            )
                        ],
                    )
                )
                idx += 1
                continue

            idx += 1

        return contents

    def _build_config(
        self, tool_names: list[str], include_temperature: bool = True
    ) -> types.GenerateContentConfig:
        tools = build_tool_declarations(tool_names)
        kwargs: dict[str, Any] = {
            "system_instruction": SYSTEM_PROMPT,
            "automatic_function_calling": types.AutomaticFunctionCallingConfig(
                disable=True
            ),
        }
        if tools:
            kwargs["tools"] = tools
        if include_temperature and self.temperature is not None:
            kwargs["temperature"] = self.temperature
        return types.GenerateContentConfig(**kwargs)

    def _generate_with_retry(
        self, contents: list[types.Content], tool_names: list[str]
    ) -> Any:
        include_temp = self.temperature is not None
        delay = self.initial_backoff_seconds
        last_exc: Exception | None = None

        for attempt in range(1, self.max_retries + 1):
            config = self._build_config(tool_names, include_temperature=include_temp)
            try:
                return self._client.models.generate_content(
                    model=self.model_name,
                    contents=contents,
                    config=config,
                )
            except Exception as exc:
                last_exc = exc
                code = _extract_status_code(exc)
                if (
                    code == 400
                    and include_temp
                    and "temperature" in str(exc).lower()
                ):
                    include_temp = False
                    continue

                if _is_retryable_error(exc) and attempt < self.max_retries:
                    self._sleep(delay)
                    delay *= 2
                    continue
                raise

        assert last_exc is not None
        raise last_exc

    def next_action(
        self, messages: list[dict[str, Any]], tool_names: list[str]
    ) -> dict[str, Any]:
        self._reset_if_new_conversation(messages)

        if self._pending_calls:
            return self._pending_calls.pop(0)

        contents = self.build_contents(messages)
        response = self._generate_with_retry(contents, tool_names)

        candidates = getattr(response, "candidates", None) or []
        if not candidates or getattr(candidates[0], "content", None) is None:
            text = str(getattr(response, "text", "") or "")
            return {"type": "final", "text": text}

        raw_content = candidates[0].content
        parts = getattr(raw_content, "parts", None) or []

        function_calls: list[Any] = []
        for part in parts:
            fc = getattr(part, "function_call", None)
            if fc is not None:
                function_calls.append(fc)

        if function_calls:
            start_idx = len(messages)
            call_ids = [getattr(fc, "id", None) for fc in function_calls]
            self._turn_records[start_idx] = (
                len(function_calls),
                raw_content,
                call_ids,
            )

            actions = [
                {
                    "type": "tool_call",
                    "tool": str(fc.name),
                    "args": dict(fc.args or {}),
                }
                for fc in function_calls
            ]
            self._pending_calls.extend(actions[1:])
            return actions[0]

        text_chunks = [
            str(part.text)
            for part in parts
            if getattr(part, "text", None) and not getattr(part, "thought", False)
        ]
        final_text = "\n".join(text_chunks).strip()
        if not final_text:
            final_text = str(getattr(response, "text", "") or "")
        return {"type": "final", "text": final_text}
