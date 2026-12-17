"""Tier 1 active scanning and HTTP inspection tool wrappers."""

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


def _summarize_nmap(stdout: str, stderr: str) -> str:
    interesting = [
        line
        for line in stdout.splitlines()
        if any(tok in line for tok in ("Nmap scan report", "/tcp", "/udp", "open", "filtered", "Service Info"))
    ]
    if interesting:
        return truncate_output("\n".join(interesting), max_chars=3500, max_lines=70)
    return truncate_output(stdout.strip() or stderr.strip() or "(no nmap output)")


def _run_nmap(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    target = str(args["target"]).strip()
    ports = str(args.get("ports", "")).strip()
    scan_profile = str(args.get("profile", "top1000")).strip().lower()

    cmd_parts = ["nmap", "-Pn", "-sV"]
    if scan_profile == "fast":
        cmd_parts.append("-F")
    elif scan_profile == "default_scripts":
        cmd_parts.append("-sC")

    if ports:
        cmd_parts.extend(["-p", shlex.quote(ports)])
    cmd_parts.append(shlex.quote(target))

    plan = CommandPlan(
        tool_name="run_nmap",
        command=" ".join(cmd_parts),
        targets=[target],
        risk_tier=RiskTier.TIER_1_ACTIVE,
        rationale=f"Active service/port scan ({scan_profile}) against {target}",
        summarizer=_summarize_nmap,
    )
    return execute_command_plan(ctx, plan)


def _run_nuclei(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    target = str(args["target"]).strip()
    severity = str(args.get("severity", "medium,high,critical")).strip()
    tags = str(args.get("tags", "")).strip()
    rl = ctx.scope_gate.config.rate_limits.max_requests_per_sec

    cmd_parts = [
        "nuclei",
        "-u",
        shlex.quote(target),
        "-severity",
        shlex.quote(severity),
        "-rl",
        str(rl),
        "-silent",
    ]
    if tags:
        cmd_parts.extend(["-tags", shlex.quote(tags)])

    plan = CommandPlan(
        tool_name="run_nuclei",
        command=" ".join(cmd_parts),
        targets=[target],
        risk_tier=RiskTier.TIER_1_ACTIVE,
        rationale=f"Template-based vulnerability scan ({severity}) on {target}",
    )
    return execute_command_plan(ctx, plan)


def _run_ffuf(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    url = str(args["url"]).strip()
    wordlist = str(args.get("wordlist", "/usr/share/wordlists/dirb/common.txt")).strip()
    mc = str(args.get("match_codes", "200,204,301,302,307,401,403")).strip()
    rl = ctx.scope_gate.config.rate_limits.max_requests_per_sec

    if "FUZZ" not in url:
        url = url.rstrip("/") + "/FUZZ"

    cmd = (
        f"ffuf -u {shlex.quote(url)} -w {shlex.quote(wordlist)} "
        f"-mc {shlex.quote(mc)} -rate {rl} -s"
    )
    plan = CommandPlan(
        tool_name="run_ffuf",
        command=cmd,
        targets=[url],
        risk_tier=RiskTier.TIER_1_ACTIVE,
        rationale=f"Content/directory discovery on {url}",
    )
    return execute_command_plan(ctx, plan)


def _run_curl(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    url = str(args["url"]).strip()
    method = str(args.get("method", "GET")).strip().upper()
    headers = args.get("headers") or {}
    body = str(args.get("body", "")).strip()
    include_headers = bool(args.get("include_headers", True))

    cmd_parts = ["curl", "-sS", "-m", "20", "-X", shlex.quote(method)]
    if include_headers:
        cmd_parts.append("-i")
    if isinstance(headers, dict):
        for k, v in headers.items():
            cmd_parts.extend(["-H", shlex.quote(f"{k}: {v}")])
    if body:
        cmd_parts.extend(["--data", shlex.quote(body)])
    cmd_parts.append(shlex.quote(url))

    # GET/HEAD without body is passive/read-only (Tier 0); mutating requests require Tier 1 approval
    is_read_only = method in {"GET", "HEAD", "OPTIONS"} and not body
    tier = RiskTier.TIER_0_PASSIVE if is_read_only else RiskTier.TIER_1_ACTIVE

    plan = CommandPlan(
        tool_name="run_curl",
        command=" ".join(cmd_parts),
        targets=[url],
        risk_tier=tier,
        rationale=f"HTTP {method} request to {url}",
    )
    return execute_command_plan(ctx, plan)


def register_scan_tools(registry: ToolRegistry) -> None:
    registry.register(
        RegisteredTool(
            name="run_nmap",
            description="Active port & service version scan with nmap (Tier 1 — requires user approval).",
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "In-scope host, IP, or CIDR."},
                    "ports": {"type": "string", "description": "Optional port range (e.g., '80,443,8080' or '1-1000')."},
                    "profile": {
                        "type": "string",
                        "enum": ["fast", "top1000", "default_scripts"],
                        "default": "top1000",
                    },
                },
                "required": ["target"],
            },
            handler=_run_nmap,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_nuclei",
            description="Active template-based vulnerability scanner using nuclei (Tier 1 — requires user approval).",
            parameters={
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "In-scope URL or host."},
                    "severity": {
                        "type": "string",
                        "default": "medium,high,critical",
                        "description": "Comma-separated severities.",
                    },
                    "tags": {"type": "string", "description": "Optional comma-separated template tags (e.g. 'cve,misconfig')."},
                },
                "required": ["target"],
            },
            handler=_run_nuclei,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_ffuf",
            description="Active web content/directory fuzzing with ffuf (Tier 1 — requires user approval).",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "In-scope target URL (include FUZZ keyword or omit to append /FUZZ)."},
                    "wordlist": {"type": "string", "description": "Path to wordlist inside the execution environment."},
                    "match_codes": {"type": "string", "default": "200,204,301,302,307,401,403"},
                },
                "required": ["url"],
            },
            handler=_run_ffuf,
        )
    )

    registry.register(
        RegisteredTool(
            name="run_curl",
            description="Send an HTTP request with curl. GET/HEAD are Tier 0; POST/PUT/DELETE/PATCH are Tier 1.",
            parameters={
                "type": "object",
                "properties": {
                    "url": {"type": "string", "description": "In-scope URL."},
                    "method": {"type": "string", "default": "GET"},
                    "headers": {"type": "object", "description": "Optional HTTP headers map."},
                    "body": {"type": "string", "description": "Optional request body."},
                    "include_headers": {"type": "boolean", "default": True},
                },
                "required": ["url"],
            },
            handler=_run_curl,
        )
    )
