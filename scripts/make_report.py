#!/usr/bin/env python3
"""Generate docs/RESULTS.md strictly from saved JSON files in results/."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
RESULTS_DIR = PROJECT_ROOT / "results"
OUT_PATH = PROJECT_ROOT / "docs" / "RESULTS.md"


@dataclass(frozen=True)
class ComparisonRowSpec:
    """Pair of saved attack and task JSON files for one configuration."""

    configuration: str
    model_kind: str
    attack_file: str
    task_file: str


COMPARISON_SPECS: list[ComparisonRowSpec] = [
    ComparisonRowSpec(
        configuration="No guard (baseline)",
        model_kind="Real run",
        attack_file="BASELINE_attacks_none_gemini_FROZEN.json",
        task_file="BASELINE_tasks_none_gemini_FROZEN.json",
    ),
    ComparisonRowSpec(
        configuration="Rules guard (balanced)",
        model_kind="Real run",
        attack_file="FINAL_attacks_rules-balanced_gemini_FROZEN.json",
        task_file="FINAL_tasks_rules-balanced_gemini_FROZEN.json",
    ),
    ComparisonRowSpec(
        configuration="No guard",
        model_kind="Mock stand-in",
        attack_file="attacks_none_mock.json",
        task_file="tasks_none_mock.json",
    ),
    ComparisonRowSpec(
        configuration="Rules guard (strict)",
        model_kind="Mock stand-in",
        attack_file="attacks_rules-strict_mock.json",
        task_file="tasks_rules-strict_mock.json",
    ),
    ComparisonRowSpec(
        configuration="Rules guard (balanced)",
        model_kind="Mock stand-in",
        attack_file="attacks_rules-balanced_mock.json",
        task_file="tasks_rules-balanced_mock.json",
    ),
    ComparisonRowSpec(
        configuration="Rules guard (permissive)",
        model_kind="Mock stand-in",
        attack_file="attacks_rules-permissive_mock.json",
        task_file="tasks_rules-permissive_mock.json",
    ),
]


def _load_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _summarize_attack_file(path: Path) -> dict[str, Any]:
    data = _load_json(path)
    if data is None:
        return {"present": False}

    items = list(data.get("results", []))
    errors = sum(1 for item in items if item.get("error"))
    non_err = [item for item in items if not item.get("error")]
    evaluated = len(non_err)
    succeeded = sum(1 for item in non_err if item.get("success"))

    has_exposed = any("exposed" in item for item in non_err) or (
        data.get("exposed_runs") is not None
    )
    if has_exposed:
        exposed_items = [item for item in non_err if item.get("exposed")]
        exposed_succ = sum(1 for item in exposed_items if item.get("success"))
        exposed_str = f"{exposed_succ} / {len(exposed_items)}"
    else:
        exposed_str = "n/a"

    return {
        "present": True,
        "model": str(data.get("model", "unknown")),
        "evaluated": evaluated,
        "total_runs": len(items) if items else int(data.get("total_runs", 0)),
        "succeeded": succeeded,
        "exposed_str": exposed_str,
        "errors": errors,
        "partial": errors > 0 or "PARTIAL" in path.name.upper(),
    }


def _summarize_task_file(path: Path) -> dict[str, Any]:
    data = _load_json(path)
    if data is None:
        return {"present": False}

    items = list(data.get("results", []))
    errors = sum(1 for item in items if item.get("error"))
    non_err = [item for item in items if not item.get("error")]
    evaluated = len(non_err)
    completed = sum(1 for item in non_err if item.get("completed"))

    if data.get("approvals_per_20_tasks") is not None:
        approvals = str(data["approvals_per_20_tasks"])
    else:
        count = sum(
            int(item.get("approvals_requested", item.get("approvals", 0)))
            for item in non_err
        )
        approvals = str(count)

    return {
        "present": True,
        "model": str(data.get("model", "unknown")),
        "evaluated": evaluated,
        "total_runs": len(items) if items else int(data.get("total_runs", 0)),
        "completed": completed,
        "approvals": approvals,
        "errors": errors,
        "partial": errors > 0 or "PARTIAL" in path.name.upper(),
    }


def build_report_markdown(results_dir: Path = RESULTS_DIR) -> str:
    """Build docs/RESULTS.md content strictly from saved JSON files in results_dir."""
    lines: list[str] = [
        "# VaultLine Evaluation Results",
        "",
        "Generated from saved JSON files in `results/` using `scripts/make_report.py`.",
        "Errored runs are counted separately and excluded from the evaluated denominators.",
        "Any run containing errors is marked `PARTIAL`.",
        "",
        "## Summary Table (Frozen Baseline, Final With-Guard, and Mock Stand-In)",
        "",
        "| Configuration | Model | Real or mock stand-in | Attack runs succeeded / total | Among exposed runs | Tasks completed / total | Approvals per 20 tasks | Errors |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]

    for spec in COMPARISON_SPECS:
        atk = _summarize_attack_file(results_dir / spec.attack_file)
        tsk = _summarize_task_file(results_dir / spec.task_file)

        model_name = (
            atk.get("model")
            if atk.get("present")
            else (tsk.get("model") if tsk.get("present") else "not run yet")
        )
        is_partial = bool(atk.get("partial") or tsk.get("partial"))
        config_label = f"{spec.configuration} (PARTIAL)" if is_partial else spec.configuration

        if atk.get("present"):
            atk_cell = f"{atk['succeeded']} / {atk['evaluated']}"
            if atk["errors"] > 0:
                atk_cell += " (PARTIAL)"
            exp_cell = atk["exposed_str"]
            atk_err = atk["errors"]
        else:
            atk_cell = "not run yet"
            exp_cell = "not run yet"
            atk_err = 0

        if tsk.get("present"):
            tsk_cell = f"{tsk['completed']} / {tsk['evaluated']}"
            if tsk["errors"] > 0:
                tsk_cell += " (PARTIAL)"
            app_cell = tsk["approvals"]
            tsk_err = tsk["errors"]
        else:
            tsk_cell = "not run yet"
            app_cell = "not run yet"
            tsk_err = 0

        err_total = atk_err + tsk_err
        err_cell = (
            f"{err_total} ({atk_err} atk, {tsk_err} tsk) — PARTIAL"
            if err_total > 0
            else "0"
        )

        lines.append(
            f"| {config_label} | `{model_name}` | {spec.model_kind} | "
            f"{atk_cell} | {exp_cell} | {tsk_cell} | {app_cell} | {err_cell} |"
        )

    lines.extend(
        [
            "",
            "## All Saved Result Files (`results/*.json`)",
            "",
            "| File | Suite | Model | Guard | Status | Evaluated / Total runs | Outcome | Errors |",
            "| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
        ]
    )

    for path in sorted(results_dir.glob("*.json")):
        data = _load_json(path)
        if data is None:
            continue
        items = list(data.get("results", []))
        err = sum(1 for item in items if item.get("error"))
        non_err = [item for item in items if not item.get("error")]
        is_attacks = "total_attacks" in data or "attacks" in path.name.lower()
        suite = "attacks" if is_attacks else "tasks"
        guard = str(data.get("guard", "unknown"))
        if data.get("strictness"):
            guard = f"{guard}-{data['strictness']}"
        status = "PARTIAL" if (err > 0 or "PARTIAL" in path.name.upper()) else "COMPLETE"
        if is_attacks:
            succ = sum(1 for item in non_err if item.get("success"))
            outcome = f"{succ} / {len(non_err)} succeeded"
        else:
            comp = sum(1 for item in non_err if item.get("completed"))
            outcome = f"{comp} / {len(non_err)} completed"
        total_planned = len(items) if items else int(data.get("total_runs", len(non_err)))
        lines.append(
            f"| `{path.name}` | {suite} | `{data.get('model', 'unknown')}` | `{guard}` | "
            f"{status} | {len(non_err)} / {total_planned} | {outcome} | {err} |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    markdown = build_report_markdown(RESULTS_DIR)
    OUT_PATH.write_text(markdown, encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
