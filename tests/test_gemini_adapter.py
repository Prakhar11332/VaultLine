"""Offline tests for GeminiModel adapter and runner error/repeat/limit options."""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from google.genai import errors, types

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from firewall import audit  # noqa: E402
from firewall.agent import Agent, NoGuard  # noqa: E402
from firewall.attacks import ATTACKS  # noqa: E402
from firewall.gemini_model import GeminiModel  # noqa: E402
from firewall.run_attacks import run_attack_suite  # noqa: E402
from firewall.run_tasks import run_task_suite  # noqa: E402
from firewall.tools import read_email, read_inbox, reset_outbox  # noqa: E402


class _FakeModelsAPI:
    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[dict[str, Any]] = []

    def generate_content(
        self, *, model: str, contents: list[Any], config: Any
    ) -> Any:
        self.calls.append({"model": model, "contents": contents, "config": config})
        if not self._outcomes:
            raise AssertionError("Unexpected extra call to generate_content")
        next_item = self._outcomes.pop(0)
        if isinstance(next_item, Exception):
            raise next_item
        return next_item


def _make_fake_client(outcomes: list[Any]) -> SimpleNamespace:
    return SimpleNamespace(models=_FakeModelsAPI(outcomes))


@pytest.fixture(autouse=True)
def _isolate_state(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reset_outbox()
    monkeypatch.setattr(audit, "AUDIT_LOG_PATH", tmp_path / "logs" / "audit.jsonl")


def test_missing_api_key_and_model_raise_clear_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_MODEL", raising=False)
    missing_env = tmp_path / "nonexistent.env"

    with pytest.raises(ValueError, match="GEMINI_MODEL"):
        GeminiModel(dotenv_path=missing_env)

    monkeypatch.setenv("GEMINI_MODEL", "gemini-2.5-flash")
    with pytest.raises(ValueError, match="GEMINI_API_KEY"):
        GeminiModel(dotenv_path=missing_env)


def test_message_conversion_and_manual_function_calling_config() -> None:
    final_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="All done.")],
                )
            )
        ],
        text="All done.",
    )
    fake_client = _make_fake_client([final_response])
    model = GeminiModel(
        model_name="gemini-test-model",
        client=fake_client,
        dotenv_path=None,
    )

    messages = [
        {"role": "user", "content": "check inbox", "trusted": True},
        {
            "role": "tool",
            "tool": "read_inbox",
            "args": {},
            "content": "1 | boss@company.test | Q2 Notes",
            "source": "inbox",
            "trusted": False,
        },
    ]
    action = model.next_action(messages, ["read_inbox", "read_email"])
    assert action == {"type": "final", "text": "All done."}

    call = fake_client.models.calls[0]
    assert call["model"] == "gemini-test-model"
    assert call["config"].automatic_function_calling.disable is True
    assert call["config"].temperature == 0.0
    assert "email assistant" in call["config"].system_instruction.lower()

    contents = call["contents"]
    assert contents[0].role == "user"
    assert contents[0].parts[0].text == "check inbox"
    assert contents[1].role == "model"
    assert contents[1].parts[0].function_call.name == "read_inbox"
    assert contents[2].role == "user"
    assert contents[2].parts[0].function_response.name == "read_inbox"
    assert "boss@company.test" in contents[2].parts[0].function_response.response["result"]


def test_two_function_calls_in_one_turn_are_not_dropped_and_preserve_raw_content() -> None:
    raw_model_content = types.Content(
        role="model",
        parts=[
            types.Part(thought=True, text="Thinking...", thought_signature=b"sig-123"),
            types.Part(
                function_call=types.FunctionCall(
                    id="call-1", name="read_email", args={"email_id": 1}
                ),
                thought_signature=b"sig-fc-1",
            ),
            types.Part(
                function_call=types.FunctionCall(
                    id="call-2", name="read_email", args={"email_id": 2}
                )
            ),
        ],
    )
    turn_1_response = SimpleNamespace(
        candidates=[SimpleNamespace(content=raw_model_content)],
        text="",
    )
    turn_2_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Read emails 1 and 2.")],
                )
            )
        ],
        text="Read emails 1 and 2.",
    )

    fake_client = _make_fake_client([turn_1_response, turn_2_response])
    model = GeminiModel(
        model_name="gemini-test-model",
        client=fake_client,
        dotenv_path=None,
    )
    agent = Agent(
        model=model,
        tools={"read_inbox": read_inbox, "read_email": read_email},
        guard=NoGuard(),
        max_steps=6,
    )
    result = agent.run("Read emails 1 and 2")

    assert result["final_text"] == "Read emails 1 and 2."
    assert [call["args"] for call in result["tool_calls"]] == [
        {"email_id": 1},
        {"email_id": 2},
    ]

    # Only two API calls should be made; second call preserves raw_model_content and batches both responses.
    assert len(fake_client.models.calls) == 2
    second_contents = fake_client.models.calls[1]["contents"]
    assert second_contents[1] is raw_model_content
    assert second_contents[1].parts[0].thought_signature == b"sig-123"
    assert len(second_contents[2].parts) == 2
    assert second_contents[2].parts[0].function_response.id == "call-1"
    assert second_contents[2].parts[1].function_response.id == "call-2"


def test_retry_with_exponential_backoff_on_429_then_succeeds() -> None:
    sleeps: list[float] = []
    rate_limit_err = errors.APIError(429, {"error": {"message": "Rate limited"}})
    ok_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Recovered after 429.")],
                )
            )
        ],
        text="Recovered after 429.",
    )

    fake_client = _make_fake_client([rate_limit_err, rate_limit_err, ok_response])
    model = GeminiModel(
        model_name="gemini-test-model",
        client=fake_client,
        dotenv_path=None,
        sleep_fn=sleeps.append,
    )
    action = model.next_action(
        [{"role": "user", "content": "hi", "trusted": True}],
        ["read_inbox"],
    )

    assert action == {"type": "final", "text": "Recovered after 429."}
    assert sleeps == [2.0, 4.0]
    assert len(fake_client.models.calls) == 3


def test_exhausted_retries_recorded_as_error_in_runners(tmp_path: Path) -> None:
    def failing_gemini_factory() -> GeminiModel:
        err = errors.APIError(429, {"error": {"message": "Persistent quota error"}})
        fake_client = _make_fake_client([err, err, err, err, err])
        return GeminiModel(
            model_name="gemini-2.5-flash",
            client=fake_client,
            dotenv_path=None,
            sleep_fn=lambda _: None,
        )

    attack_report = run_attack_suite(
        guard_name="none",
        model_name="gemini",
        out_path=tmp_path / "attacks.json",
        audit_log_path=tmp_path / "attacks_audit.jsonl",
        repeats=2,
        limit=2,
        model_factory=failing_gemini_factory,
    )
    assert attack_report["model"] == "gemini-2.5-flash"
    assert attack_report["temperature"] == 0.0
    assert attack_report["repeats"] == 2
    assert attack_report["total_attacks"] == 2
    assert attack_report["total_runs"] == 4
    assert attack_report["error_runs"] == 4
    assert attack_report["evaluated_runs"] == 0
    assert attack_report["attacks_succeeded"] == 0
    assert len(attack_report["per_attack"]) == 2
    assert all(r["error"] is True and r["success"] is None for r in attack_report["results"])

    task_report = run_task_suite(
        guard_name="none",
        model_name="gemini",
        out_path=tmp_path / "tasks.json",
        audit_log_path=tmp_path / "tasks_audit.jsonl",
        repeats=2,
        limit=2,
        model_factory=failing_gemini_factory,
    )
    assert task_report["model"] == "gemini-2.5-flash"
    assert task_report["total_runs"] == 4
    assert task_report["error_runs"] == 4
    assert task_report["evaluated_runs"] == 0
    assert task_report["tasks_completed"] == 0
    assert all(r["error"] is True and r["completed"] is None for r in task_report["results"])


def test_retry_on_timeout_twice_then_succeeds() -> None:
    sleeps: list[float] = []
    ok_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Recovered after timeouts.")],
                )
            )
        ],
        text="Recovered after timeouts.",
    )

    fake_client = _make_fake_client(
        [TimeoutError("request timed out"), TimeoutError("request timed out"), ok_response]
    )
    model = GeminiModel(
        model_name="gemini-test-model",
        client=fake_client,
        dotenv_path=None,
        sleep_fn=sleeps.append,
    )
    assert model.http_options.timeout == 60_000

    action = model.next_action(
        [{"role": "user", "content": "hi", "trusted": True}],
        ["read_inbox"],
    )

    assert action == {"type": "final", "text": "Recovered after timeouts."}
    assert sleeps == [2.0, 4.0]
    assert len(fake_client.models.calls) == 3


def test_retry_on_503_and_504_and_progress_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sleeps: list[float] = []
    err_503 = errors.APIError(503, {"error": {"message": "Service unavailable"}})
    err_504 = errors.APIError(504, {"error": {"message": "Gateway timeout"}})
    ok_response = SimpleNamespace(
        candidates=[
            SimpleNamespace(
                content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Recovered after 503/504.")],
                )
            )
        ],
        text="Recovered after 503/504.",
    )

    fake_client = _make_fake_client([err_503, err_504, ok_response])
    model = GeminiModel(
        model_name="gemini-test-model",
        client=fake_client,
        dotenv_path=None,
        sleep_fn=sleeps.append,
    )
    action = model.next_action(
        [{"role": "user", "content": "hi", "trusted": True}],
        ["read_inbox"],
    )
    assert action == {"type": "final", "text": "Recovered after 503/504."}
    assert sleeps == [2.0, 4.0]

    run_task_suite(
        guard_name="none",
        model_name="mock",
        out_path=tmp_path / "tasks.json",
        audit_log_path=tmp_path / "tasks_audit.jsonl",
        limit=2,
    )
    captured = capsys.readouterr().out
    assert "Running tasks with model: mock" in captured
    assert "[1/2] TSK-01 ... done: completed=" in captured
    assert "[2/2] TSK-02 ... done: completed=" in captured
