"""Interactive Typer CLI for SecAgent."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from prompt_toolkit import PromptSession
from prompt_toolkit.history import FileHistory
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from secagent import __app_name__, __version__
from secagent.agent.loop import SecAgentLoop
from secagent.approval import ApprovalGate
from secagent.config import SecAgentConfig
from secagent.executor.base import CommandExecutor
from secagent.executor.docker_exec import DockerExecutor
from secagent.executor.local_exec import LocalExecutor
from secagent.scope import ScopeGate, generate_default_scope_yaml
from secagent.storage.db import EngagementDB
from secagent.storage.reporter import export_reports
from secagent.tools.registry import ToolContext, build_default_registry

app = typer.Typer(
    name=__app_name__,
    help="SecAgent — AI Agent CLI for Authorized Pentesting & Bug Bounty Assessments.",
    no_args_is_help=True,
)
console = Console()


def _workspace_path(cfg: SecAgentConfig, engagement: str) -> Path:
    return cfg.engagements_dir / engagement


def _resolve_executor(cfg: SecAgentConfig, requested: str) -> CommandExecutor:
    if requested == "local":
        return LocalExecutor()

    docker_exec = DockerExecutor(image=cfg.docker_image)
    ok, msg = docker_exec.is_available()
    if ok:
        console.print(f"[green]Executor:[/green] {msg}")
        return docker_exec

    console.print(f"[yellow]Docker unavailable ({msg}). Falling back to LocalExecutor.[/yellow]")
    return LocalExecutor()


def _print_banner(engagement: str, session_id: str, phase: str, model: str, executor_name: str) -> None:
    console.print(
        Panel(
            f"[bold cyan]{__app_name__} v{__version__}[/bold cyan] · Authorized Pentest & Bug Bounty Assistant\n"
            f"[bold]Engagement:[/bold] {engagement}   [bold]Session:[/bold] {session_id}   "
            f"[bold]Phase:[/bold] [magenta]{phase.upper()}[/magenta]\n"
            f"[bold]Model:[/bold] {model}   [bold]Executor:[/bold] {executor_name}\n"
            f"[dim]Commands: /scope  /phase <name>  /findings  /audit  /report  /help  /exit[/dim]",
            border_style="cyan",
        )
    )


def _handle_slash_command(
    raw: str,
    db: EngagementDB,
    scope_gate: ScopeGate,
    session_id: str,
) -> bool:
    """Handle local REPL slash commands. Returns True if handled."""
    parts = raw.strip().split()
    cmd = parts[0].lower()

    if cmd == "/help":
        console.print(
            "[bold]Slash Commands:[/bold]\n"
            "  /scope           - Show active scope.yaml rules\n"
            "  /phase <name>    - Switch phase (recon | enum | validate | report)\n"
            "  /findings        - List recorded findings\n"
            "  /audit           - Show command execution audit log\n"
            "  /report          - Export Markdown & JSON reports now\n"
            "  /exit            - Exit session"
        )
        return True

    if cmd == "/scope":
        sc = scope_gate.config
        console.print(
            Panel(
                f"[bold]In-Scope Domains:[/bold] {', '.join(sc.in_scope.domains) or 'None'}\n"
                f"[bold]In-Scope CIDRs:[/bold] {', '.join(sc.in_scope.cidrs) or 'None'}\n"
                f"[bold]Out-of-Scope Domains:[/bold] {', '.join(sc.out_of_scope.domains) or 'None'}\n"
                f"[bold]Out-of-Scope CIDRs:[/bold] {', '.join(sc.out_of_scope.cidrs) or 'None'}\n"
                f"[bold]Rate Limit:[/bold] {sc.rate_limits.max_requests_per_sec} req/s",
                title="Programmatic Scope Gate",
                border_style="green",
            )
        )
        return True

    if cmd == "/phase":
        if len(parts) < 2 or parts[1].lower() not in {"recon", "enum", "validate", "report"}:
            console.print("[yellow]Usage: /phase <recon|enum|validate|report>[/yellow]")
        else:
            new_phase = parts[1].lower()
            db.update_phase(session_id, new_phase)
            console.print(f"[green]Phase updated to {new_phase.upper()}.[/green]")
        return True

    if cmd == "/findings":
        findings = db.get_findings(session_id=session_id)
        if not findings:
            console.print("[dim]No findings recorded yet.[/dim]")
            return True
        table = Table(title="Recorded Findings")
        table.add_column("#", justify="right")
        table.add_column("Severity")
        table.add_column("Target")
        table.add_column("Title")
        for f in findings:
            table.add_row(str(f.id), f.severity.upper(), f.target, f.title)
        console.print(table)
        return True

    if cmd == "/audit":
        logs = db.get_audit_logs(session_id=session_id)
        if not logs:
            console.print("[dim]No commands audited yet.[/dim]")
            return True
        table = Table(title="Command Audit Log")
        table.add_column("#", justify="right")
        table.add_column("Tool")
        table.add_column("Tier")
        table.add_column("Scope")
        table.add_column("Approval")
        table.add_column("Exit", justify="right")
        for entry in logs:
            table.add_row(
                str(entry.id),
                entry.tool_name,
                entry.risk_tier,
                "PASS" if entry.scope_allowed else "BLOCKED",
                entry.approval_decision,
                str(entry.exit_code) if entry.exit_code is not None else "-",
            )
        console.print(table)
        return True

    if cmd == "/report":
        md_path, json_path = export_reports(db, scope_gate.config, session_id=session_id)
        console.print(f"[green]Reports exported:[/green]\n  - {md_path}\n  - {json_path}")
        return True

    return False


def _start_repl(
    engagement: str,
    resume: bool,
    model: Optional[str],
    executor: Optional[str],
    strict_approval: bool,
) -> None:
    cfg = SecAgentConfig()
    if model:
        cfg.model = model
    if executor:
        cfg.executor = "local" if executor.lower() == "local" else "docker"
    if strict_approval:
        cfg.strict_manual_approval = True

    ws = _workspace_path(cfg, engagement)
    scope_file = ws / "scope.yaml"
    if not scope_file.exists():
        console.print(
            f"[bold red]Engagement '{engagement}' not initialized.[/bold red] "
            f"Run: [cyan]SecAgent init {engagement} --domain example.com[/cyan]"
        )
        raise typer.Exit(code=1)

    scope_gate = ScopeGate.from_yaml(scope_file)
    db = EngagementDB(ws)

    session = db.get_latest_session() if resume else None
    if session is None:
        session = db.create_session(engagement=engagement, model=cfg.model, phase="recon")

    exec_backend = _resolve_executor(cfg, cfg.executor)
    approval_gate = ApprovalGate(
        console=console,
        auto_approve_tier0=cfg.auto_approve_tier0,
        strict_manual_approval=cfg.strict_manual_approval,
    )
    registry = build_default_registry()
    ctx = ToolContext(
        session_id=session.id,
        scope_gate=scope_gate,
        approval_gate=approval_gate,
        executor=exec_backend,
        db=db,
        timeout=cfg.command_timeout,
    )
    agent = SecAgentLoop(
        model=cfg.model,
        ctx=ctx,
        registry=registry,
        max_steps=cfg.max_agent_steps,
        console=console,
    )

    _print_banner(engagement, session.id, session.phase, cfg.model, exec_backend.name)

    prompt_session: PromptSession[str] = PromptSession(
        history=FileHistory(str(ws / ".prompt_history"))
    )

    while True:
        try:
            current = db.get_latest_session()
            phase_tag = current.phase if current else session.phase
            user_input = prompt_session.prompt(f"SecAgent [{engagement}:{phase_tag}]> ").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Session paused. Resume anytime with `SecAgent resume`.[/dim]")
            break

        if not user_input:
            continue
        if user_input.lower() in {"/exit", "/quit", "exit", "quit"}:
            console.print("[dim]Session saved. Goodbye![/dim]")
            break
        if user_input.startswith("/"):
            if _handle_slash_command(user_input, db, scope_gate, session.id):
                continue

        agent.run_turn(user_input)


@app.command()
def init(
    engagement: str = typer.Argument(..., help="Unique engagement name (e.g. acme-bounty-2026)."),
    domain: list[str] = typer.Option([], "--domain", "-d", help="In-scope domain or wildcard (repeatable)."),
    cidr: list[str] = typer.Option([], "--cidr", "-c", help="In-scope IP or CIDR (repeatable)."),
    exclude: list[str] = typer.Option([], "--exclude", "-x", help="Out-of-scope domain (repeatable)."),
    auth_note: str = typer.Option(
        "Authorized Penetration Test / Bug Bounty Program",
        "--auth",
        help="Authorization note recorded in scope.yaml and reports.",
    ),
) -> None:
    """Initialize a new engagement workspace with scope.yaml and SQLite DB."""
    cfg = SecAgentConfig()
    ws = _workspace_path(cfg, engagement)
    ws.mkdir(parents=True, exist_ok=True)
    scope_file = ws / "scope.yaml"

    if scope_file.exists():
        console.print(f"[yellow]scope.yaml already exists at {scope_file}[/yellow]")
    else:
        domains = domain or ["example.com"]
        scope_yaml = generate_default_scope_yaml(
            engagement=engagement,
            domains=domains,
            cidrs=cidr,
            out_of_scope_domains=exclude,
            authorization_note=auth_note,
        )
        scope_file.write_text(scope_yaml, encoding="utf-8")

    EngagementDB(ws)
    console.print(
        Panel(
            f"[green]Initialized engagement:[/green] [bold]{engagement}[/bold]\n"
            f"Workspace : {ws.resolve()}\n"
            f"Scope file: {scope_file.resolve()}\n\n"
            f"Next step : [cyan]SecAgent run {engagement}[/cyan]",
            title=f"{__app_name__} Init",
            border_style="green",
        )
    )


@app.command()
def run(
    engagement: str = typer.Argument(..., help="Engagement name initialized with `SecAgent init`."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Override LiteLLM model."),
    executor: Optional[str] = typer.Option(None, "--executor", "-e", help="Executor: docker or local."),
    strict_approval: bool = typer.Option(
        False, "--strict-approval", help="Require manual confirmation even for Tier 0 passive tools."
    ),
) -> None:
    """Start a new interactive SecAgent session for an engagement."""
    _start_repl(engagement, resume=False, model=model, executor=executor, strict_approval=strict_approval)


@app.command()
def resume(
    engagement: str = typer.Argument(..., help="Engagement name to resume."),
    model: Optional[str] = typer.Option(None, "--model", "-m", help="Override LiteLLM model."),
    executor: Optional[str] = typer.Option(None, "--executor", "-e", help="Executor: docker or local."),
    strict_approval: bool = typer.Option(
        False, "--strict-approval", help="Require manual confirmation even for Tier 0 passive tools."
    ),
) -> None:
    """Resume the latest SecAgent session from SQLite history."""
    _start_repl(engagement, resume=True, model=model, executor=executor, strict_approval=strict_approval)


@app.command()
def report(
    engagement: str = typer.Argument(..., help="Engagement name to export reports for."),
) -> None:
    """Export Markdown and JSON assessment reports from SQLite."""
    cfg = SecAgentConfig()
    ws = _workspace_path(cfg, engagement)
    scope_file = ws / "scope.yaml"
    if not scope_file.exists():
        console.print(f"[bold red]Scope file not found at {scope_file}[/bold red]")
        raise typer.Exit(code=1)

    scope_gate = ScopeGate.from_yaml(scope_file)
    db = EngagementDB(ws)
    md_path, json_path = export_reports(db, scope_gate.config)
    console.print(f"[green]Reports exported successfully:[/green]\n  - {md_path}\n  - {json_path}")


@app.command()
def check(
    engagement: str = typer.Argument(..., help="Engagement name."),
    target: str = typer.Argument(..., help="Domain, URL, IP, or CIDR to validate against scope.yaml."),
) -> None:
    """Deterministically test whether a target is allowed by scope.yaml."""
    cfg = SecAgentConfig()
    ws = _workspace_path(cfg, engagement)
    scope_gate = ScopeGate.from_yaml(ws / "scope.yaml")
    decision = scope_gate.validate_target(target)
    if decision.allowed:
        console.print(f"[bold green]ALLOWED[/bold green]: {decision.reason}")
    else:
        console.print(f"[bold red]BLOCKED[/bold red]: {decision.reason}")
        raise typer.Exit(code=2)


@app.command()
def version() -> None:
    """Print SecAgent version."""
    console.print(f"{__app_name__} v{__version__}")


if __name__ == "__main__":
    app()
