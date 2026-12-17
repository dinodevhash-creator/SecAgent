"""Tier 2 guarded custom shell fallback tool."""

from __future__ import annotations

from typing import Any

from secagent.approval import RiskTier
from secagent.tools.registry import (
    CommandPlan,
    RegisteredTool,
    ToolContext,
    ToolRegistry,
    execute_command_plan,
)


def _run_shell(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    command = str(args["command"]).strip()
    rationale = str(args.get("rationale", "Custom shell command")).strip()
    if not command:
        return {"status": "error", "reason": "Command cannot be empty."}

    plan = CommandPlan(
        tool_name="run_shell",
        command=command,
        targets=[],  # Validated dynamically via ScopeGate.validate_command
        risk_tier=RiskTier.TIER_2_INTRUSIVE,
        rationale=rationale,
    )
    return execute_command_plan(ctx, plan)


def register_shell_tool(registry: ToolRegistry) -> None:
    registry.register(
        RegisteredTool(
            name="run_shell",
            description=(
                "Guarded custom bash command fallback (Tier 2 — always requires explicit user approval "
                "and passes through the Programmatic Scope Gate). Use only when structured wrappers "
                "cannot perform the required authorized check or local data processing."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Exact bash command to execute."},
                    "rationale": {"type": "string", "description": "Why this custom command is needed."},
                },
                "required": ["command", "rationale"],
            },
            handler=_run_shell,
        )
    )
