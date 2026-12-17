"""Tool registry and unified Scope -> Approval -> Execute -> Audit pipeline."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from secagent.approval import ApprovalGate, ApprovalRequest, RiskTier
from secagent.executor.base import CommandExecutor, ExecutionResult
from secagent.scope import ScopeGate
from secagent.storage.db import AuditLogEntry, EngagementDB, FindingRecord


@dataclass
class ToolContext:
    """Shared runtime dependencies injected into every tool call."""

    session_id: str
    scope_gate: ScopeGate
    approval_gate: ApprovalGate
    executor: CommandExecutor
    db: EngagementDB
    timeout: int = 180


@dataclass
class CommandPlan:
    """Prepared shell command returned by a structured tool builder."""

    tool_name: str
    command: str
    targets: list[str]
    risk_tier: RiskTier
    rationale: str = ""
    artifact_ext: str = "txt"
    summarizer: Callable[[str, str], str] | None = None


def truncate_output(text: str, max_chars: int = 4000, max_lines: int = 80) -> str:
    """Compact raw tool output for LLM context efficiency."""
    lines = text.splitlines()
    if len(lines) > max_lines:
        head = lines[: max_lines // 2]
        tail = lines[-(max_lines // 2) :]
        text = "\n".join(head + [f"... ({len(lines) - max_lines} lines omitted; see artifact) ..."] + tail)
    if len(text) > max_chars:
        text = text[:max_chars] + f"\n... (truncated at {max_chars} chars; see artifact)"
    return text


def execute_command_plan(ctx: ToolContext, plan: CommandPlan) -> dict[str, Any]:
    """Run a CommandPlan through ScopeGate -> ApprovalGate -> Executor -> Artifact -> AuditLog."""
    # 1. Programmatic Scope Gate (deterministic, never bypassed)
    if plan.targets:
        scope_decision = ctx.scope_gate.validate_targets(plan.targets)
    else:
        scope_decision = ctx.scope_gate.validate_command(plan.command)

    if not scope_decision.allowed:
        ctx.db.log_audit(
            AuditLogEntry(
                session_id=ctx.session_id,
                tool_name=plan.tool_name,
                command=plan.command,
                risk_tier=plan.risk_tier.value,
                scope_allowed=False,
                scope_reason=scope_decision.reason,
                approval_decision="blocked_out_of_scope",
            )
        )
        return {
            "status": "blocked_out_of_scope",
            "reason": scope_decision.reason,
            "blocked_targets": scope_decision.blocked_targets,
        }

    # 2. Tiered HITL Approval Gate
    approval = ctx.approval_gate.request_approval(
        ApprovalRequest(
            tool_name=plan.tool_name,
            command=plan.command,
            risk_tier=plan.risk_tier,
            targets=scope_decision.evaluated_targets,
            rationale=plan.rationale,
        )
    )

    if not approval.approved:
        ctx.db.log_audit(
            AuditLogEntry(
                session_id=ctx.session_id,
                tool_name=plan.tool_name,
                command=plan.command,
                risk_tier=plan.risk_tier.value,
                scope_allowed=True,
                scope_reason=scope_decision.reason,
                approval_decision=approval.decision,
            )
        )
        return {
            "status": "denied_by_user",
            "reason": "Operator declined command execution.",
        }

    final_command = approval.command

    # 3. Re-validate scope if operator edited the command
    if approval.decision == "user_edited":
        recheck = ctx.scope_gate.validate_command(final_command)
        if not recheck.allowed:
            ctx.db.log_audit(
                AuditLogEntry(
                    session_id=ctx.session_id,
                    tool_name=plan.tool_name,
                    command=final_command,
                    risk_tier=plan.risk_tier.value,
                    scope_allowed=False,
                    scope_reason=f"Edited command out of scope: {recheck.reason}",
                    approval_decision="blocked_out_of_scope",
                )
            )
            return {
                "status": "blocked_out_of_scope",
                "reason": f"Edited command violates scope: {recheck.reason}",
                "blocked_targets": recheck.blocked_targets,
            }

    # 4. Execute via configured backend (Docker sandbox or local fallback)
    exec_result: ExecutionResult = ctx.executor.execute(
        command=final_command,
        workspace_dir=ctx.db.workspace_dir,
        timeout=ctx.timeout,
    )

    # 5. Persist full raw output as an engagement artifact
    artifact_path = ctx.db.next_artifact_path(plan.tool_name, ext=plan.artifact_ext)
    raw_blob = (
        f"# Command: {final_command}\n"
        f"# Executor: {exec_result.executor_name}\n"
        f"# Exit Code: {exec_result.exit_code}\n"
        f"# Duration: {exec_result.duration_sec}s\n\n"
        f"--- STDOUT ---\n{exec_result.stdout}\n\n"
        f"--- STDERR ---\n{exec_result.stderr}\n"
    )
    artifact_path.write_text(raw_blob, encoding="utf-8")

    # 6. Log audit trail in SQLite
    ctx.db.log_audit(
        AuditLogEntry(
            session_id=ctx.session_id,
            tool_name=plan.tool_name,
            command=final_command,
            risk_tier=plan.risk_tier.value,
            scope_allowed=True,
            scope_reason=scope_decision.reason,
            approval_decision=approval.decision,
            exit_code=exec_result.exit_code,
            duration_sec=exec_result.duration_sec,
            artifact_path=str(artifact_path),
        )
    )

    # 7. Produce compact summary for LLM context
    if plan.summarizer is not None:
        summary = plan.summarizer(exec_result.stdout, exec_result.stderr)
    else:
        combined = exec_result.stdout.strip() or exec_result.stderr.strip()
        summary = truncate_output(combined) if combined else "(no output)"

    return {
        "status": "timed_out" if exec_result.timed_out else "executed",
        "exit_code": exec_result.exit_code,
        "duration_sec": exec_result.duration_sec,
        "executor": exec_result.executor_name,
        "artifact": str(artifact_path.relative_to(ctx.db.workspace_dir)),
        "summary": summary,
    }


@dataclass
class RegisteredTool:
    name: str
    description: str
    parameters: dict[str, Any]
    handler: Callable[[ToolContext, dict[str, Any]], dict[str, Any]]

    def to_openai_schema(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


class ToolRegistry:
    """Registry holding all structured security and state tools."""

    def __init__(self) -> None:
        self._tools: dict[str, RegisteredTool] = {}

    def register(self, tool: RegisteredTool) -> None:
        self._tools[tool.name] = tool

    def list_names(self) -> list[str]:
        return list(self._tools.keys())

    def openai_schemas(self) -> list[dict[str, Any]]:
        return [tool.to_openai_schema() for tool in self._tools.values()]

    def dispatch(self, name: str, raw_args: str | dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
        tool = self._tools.get(name)
        if tool is None:
            return {"status": "error", "reason": f"Unknown tool: {name}"}

        if isinstance(raw_args, str):
            try:
                args = json.loads(raw_args) if raw_args.strip() else {}
            except json.JSONDecodeError as exc:
                return {"status": "error", "reason": f"Invalid JSON arguments: {exc}"}
        else:
            args = raw_args

        try:
            return tool.handler(ctx, args)
        except Exception as exc:
            return {"status": "error", "reason": f"Tool execution error: {exc}"}


def _handle_record_finding(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    target = str(args.get("target", "")).strip()
    severity = str(args.get("severity", "info")).strip().lower()
    if severity not in {"critical", "high", "medium", "low", "info"}:
        severity = "info"

    finding = FindingRecord(
        session_id=ctx.session_id,
        title=str(args.get("title", "Untitled Finding")).strip(),
        severity=severity,
        target=target,
        cwe=str(args.get("cwe", "")).strip(),
        summary=str(args.get("summary", "")).strip(),
        evidence_artifact=str(args.get("evidence_artifact", "")).strip(),
        reproduction_steps=str(args.get("reproduction_steps", "")).strip(),
        remediation=str(args.get("remediation", "")).strip(),
    )
    finding_id = ctx.db.add_finding(finding)
    return {
        "status": "recorded",
        "finding_id": finding_id,
        "severity": finding.severity,
        "title": finding.title,
    }


def _handle_set_phase(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    phase = str(args.get("phase", "")).strip().lower()
    valid = {"recon", "enum", "validate", "report"}
    if phase not in valid:
        return {"status": "error", "reason": f"Invalid phase '{phase}'. Choose from {sorted(valid)}."}
    ctx.db.update_phase(ctx.session_id, phase)
    return {"status": "updated", "phase": phase}


def _handle_read_artifact(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    rel_path = str(args.get("artifact_path", "")).strip()
    start_line = max(1, int(args.get("start_line", 1)))
    max_lines = min(200, max(10, int(args.get("max_lines", 80))))

    resolved = (ctx.db.workspace_dir / rel_path).resolve()
    artifacts_root = ctx.db.artifacts_dir.resolve()
    if not str(resolved).startswith(str(artifacts_root)):
        return {"status": "error", "reason": "Access denied: artifact must be inside artifacts/."}
    if not resolved.exists() or not resolved.is_file():
        return {"status": "error", "reason": f"Artifact not found: {rel_path}"}

    lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    chunk = lines[start_line - 1 : start_line - 1 + max_lines]
    return {
        "status": "ok",
        "artifact": rel_path,
        "total_lines": len(lines),
        "start_line": start_line,
        "content": "\n".join(chunk),
    }


def build_default_registry() -> ToolRegistry:
    """Create the default SecAgent tool registry with recon, scan, shell, and state tools."""
    from secagent.tools.recon import register_recon_tools
    from secagent.tools.scan import register_scan_tools
    from secagent.tools.shell import register_shell_tool

    registry = ToolRegistry()
    register_recon_tools(registry)
    register_scan_tools(registry)
    register_shell_tool(registry)

    registry.register(
        RegisteredTool(
            name="record_finding",
            description="Record a verified security finding into the engagement SQLite database for reporting.",
            parameters={
                "type": "object",
                "properties": {
                    "title": {"type": "string", "description": "Clear, concise vulnerability title."},
                    "severity": {
                        "type": "string",
                        "enum": ["critical", "high", "medium", "low", "info"],
                    },
                    "target": {"type": "string", "description": "Affected host, endpoint, or IP."},
                    "cwe": {"type": "string", "description": "Optional CWE identifier (e.g., CWE-79)."},
                    "summary": {"type": "string", "description": "Technical explanation and security impact."},
                    "evidence_artifact": {
                        "type": "string",
                        "description": "Relative artifact path containing supporting evidence.",
                    },
                    "reproduction_steps": {
                        "type": "string",
                        "description": "Minimal, safe steps to reproduce and verify the issue.",
                    },
                    "remediation": {
                        "type": "string",
                        "description": "Recommended fix or hardening measure.",
                    },
                },
                "required": ["title", "severity", "target", "summary"],
            },
            handler=_handle_record_finding,
        )
    )

    registry.register(
        RegisteredTool(
            name="set_phase",
            description="Update the current engagement workflow phase (recon, enum, validate, report).",
            parameters={
                "type": "object",
                "properties": {
                    "phase": {
                        "type": "string",
                        "enum": ["recon", "enum", "validate", "report"],
                    }
                },
                "required": ["phase"],
            },
            handler=_handle_set_phase,
        )
    )

    registry.register(
        RegisteredTool(
            name="read_artifact",
            description="Read lines from a saved raw output artifact in artifacts/ when deeper inspection is needed.",
            parameters={
                "type": "object",
                "properties": {
                    "artifact_path": {
                        "type": "string",
                        "description": "Relative path such as 'artifacts/001_nmap.txt'.",
                    },
                    "start_line": {"type": "integer", "default": 1},
                    "max_lines": {"type": "integer", "default": 80},
                },
                "required": ["artifact_path"],
            },
            handler=_handle_read_artifact,
        )
    )

    return registry
