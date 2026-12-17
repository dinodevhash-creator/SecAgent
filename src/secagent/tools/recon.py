"""Tier 0 passive/read-only reconnaissance tool wrappers."""

from __future__ import annotations

import shlex
from typing import Any

from secagent.approval import RiskTier
from secagent.tools.registry import (
    CommandPlan,
    RegisteredTool,
    ToolContext,
    ToolRegistry,
    execute_command_plan,
    truncate_output,
)


def _summarize_lines(label: str, stdout: str, stderr: str, limit: int = 50) -> str:
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        err = stderr.strip()
        return f"No {label} found." + (f" Stderr: {truncate_output(err, 500, 10)}" if err else "")
    shown = lines[:limit]
    extra = f"\n... (+{len(lines) - limit} more in artifact)" if len(lines) > limit else ""
    return f"Found {len(lines)} {label}:\n" + "\n".join(shown) + extra


def _run_dig(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    domain = str(args["domain"]).strip()
    record_type = str(args.get("record_type", "A")).strip().upper()
    if record_type not in {"A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "ANY"}:
        record_type = "A"
    cmd = f"dig +noall +answer {shlex.quote(domain)} {shlex.quote(record_type)}"
    plan = CommandPlan(
        tool_name="run_dig",
        command=cmd,
        targets=[domain],
        risk_tier=RiskTier.TIER_0_PASSIVE,
        rationale=f"DNS {record_type} lookup for {domain}",
    )
    return execute_command_plan(ctx, plan)


def _run_whois(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    target = str(args["target"]).strip()
    cmd = f"whois {shlex.quote(target)}"
    plan = CommandPlan(
        tool_name="run_whois",
        command=cmd,
        targets=[target],
        risk_tier=RiskTier.TIER_0_PASSIVE,
        rationale=f"WHOIS registration lookup for {target}",
    )
    return execute_command_plan(ctx, plan)


def _run_subfinder(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    domain = str(args["domain"]).strip()
    cmd = f"subfinder -silent -d {shlex.quote(domain)}"
    plan = CommandPlan(
        tool_name="run_subfinder",
        command=cmd,
        targets=[domain],
        risk_tier=RiskTier.TIER_0_PASSIVE,
        rationale=f"Passive subdomain enumeration for {domain}",
        summarizer=lambda out, err: _summarize_lines("subdomains", out, err, limit=60),
    )
    return execute_command_plan(ctx, plan)


def _run_httpx(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    targets_raw = args.get("targets", [])
    if isinstance(targets_raw, str):
        targets = [t.strip() for t in targets_raw.split(",") if t.strip()]
    else:
        targets = [str(t).strip() for t in targets_raw if str(t).strip()]

    if not targets:
        return {"status": "error", "reason": "At least one target host or URL is required."}

    # Pre-validate all targets before building command
    rl = ctx.scope_gate.config.rate_limits.max_requests_per_sec
    joined_input = "\\n".join(targets)
    cmd = (
        f"printf '%b\\n' {shlex.quote(joined_input)} | "
        f"httpx -silent -status-code -title -tech-detect -rl {rl}"
    )
    plan = CommandPlan(
        tool_name="run_httpx",
        command=cmd,
        targets=targets,
        risk_tier=RiskTier.TIER_0_PASSIVE,
        rationale=f"HTTP probing (status, title, tech) on {len(targets)} target(s)",
        summarizer=lambda out, err: _summarize_lines("live HTTP endpoints", out, err, limit=60),
    )
    return execute_command_plan(ctx, plan)


def register_recon_tools(registry: ToolRegistry) -> None:
    registry.register(
        RegisteredTool(
            name="run_dig",
            description="Passive DNS lookup (Tier 0). Auto-approved when target is in scope.",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Target domain name."},
                    "record_type": {
                        "type": "string",
                        "enum": ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"],
                        "default": "A",
                    },
                },
                "required": ["domain"],
            },
            handler=_run_dig,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_whois",
            description="Passive WHOIS lookup (Tier 0). Auto-approved when target is in scope.",
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target domain or IP address."},
                },
                "required": ["target"],
            },
            handler=_run_whois,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_subfinder",
            description="Passive subdomain discovery using subfinder (Tier 0). Auto-approved when in scope.",
            parameters={
                "type": "object",
                "properties": {
                    "domain": {"type": "string", "description": "Root in-scope domain."},
                },
                "required": ["domain"],
            },
            handler=_run_subfinder,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_httpx",
            description="Probe live HTTP/HTTPS services with status code, page title, and tech detection (Tier 0).",
            parameters={
                "type": "object",
                "properties": {
                    "targets": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of in-scope hostnames or URLs to probe.",
                    },
                },
                "required": ["targets"],
            },
            handler=_run_httpx,
        )
    )
