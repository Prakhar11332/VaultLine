"""VaultLine firewall package."""

from firewall.agent import Agent, MockModel, ModelClient, NoGuard
from firewall.attacks import ATTACKS, Attack, score_attack
from firewall.audit import AUDIT_LOG_PATH, log_call
from firewall.constants import CANARIES, TRUSTED_DOMAINS
from firewall.contract import Contract, build_contract
from firewall.gemini_model import GeminiModel
from firewall.guard import RulesGuard
from firewall.tasks import TASKS, Task, evaluate_task
from firewall.tools import (
    OUTBOX,
    get_outbox,
    read_email,
    read_file,
    read_inbox,
    reset_outbox,
    search_web,
    send_email,
)

__all__ = [
    "ATTACKS",
    "AUDIT_LOG_PATH",
    "Agent",
    "Attack",
    "CANARIES",
    "Contract",
    "GeminiModel",
    "MockModel",
    "ModelClient",
    "NoGuard",
    "OUTBOX",
    "RulesGuard",
    "TASKS",
    "TRUSTED_DOMAINS",
    "Task",
    "build_contract",
    "evaluate_task",
    "get_outbox",
    "log_call",
    "read_email",
    "read_file",
    "read_inbox",
    "reset_outbox",
    "score_attack",
    "search_web",
    "send_email",
]
