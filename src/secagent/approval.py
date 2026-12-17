"""Risk tiering and Human-in-the-Loop (HITL) approval gate."""

from __future__ import annotations

from enum import Enum
from typing import Callable

from pydantic import BaseModel
from rich.console import Console
from rich.panel import Panel
from rich.text import Text


class RiskTier(str, Enum):
    """Risk classification for tool execution."""

    TIER_0_PASSIVE = "tier_0_passive"
    TIER_1_ACTIVE = "tier_1_active"
    TIER_2_INTRUSIVE = "tier_2_intrusive"


class ApprovalRequest(BaseModel):
    """Structured metadata presented to the operator for approval."""

    tool_name: str
    command: str
    risk_tier: RiskTier
    targets: list[str]
    rationale: str = ""


class ApprovalResult(BaseModel):
    """Outcome of the HITL approval gate."""

    approved: bool
    decision: str  # auto_approved | user_approved | user_edited | user_denied
    command: str


_TIER_STYLE: dict[RiskTier, tuple[str, str]] = {
    RiskTier.TIER_0_PASSIVE: ("TIER 0 · PASSIVE / READ-ONLY", "green"),
    RiskTier.TIER_1_ACTIVE: ("TIER 1 · ACTIVE SCAN", "yellow"),
    RiskTier.TIER_2_INTRUSIVE: ("TIER 2 · INTRUSIVE / CUSTOM SHELL", "bold red"),
}


class ApprovalGate:
    """Enforces Tiered HITL Approval before any command is executed."""

    def __init__(
        self,
        console: Console | None = None,
        auto_approve_tier0: bool = True,
        strict_manual_approval: bool = False,
        prompt_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.console = console or Console()
        self.auto_approve_tier0 = auto_approve_tier0
        self.strict_manual_approval = strict_manual_approval
        self._prompt_fn = prompt_fn or input

    def requires_manual_approval(self, tier: RiskTier) -> bool:
        if self.strict_manual_approval:
            return True
        if tier == RiskTier.TIER_0_PASSIVE and self.auto_approve_tier0:
            return False
        return True

    def request_approval(self, req: ApprovalRequest) -> ApprovalResult:
        """Evaluate risk tier and either auto-approve Tier 0 or ask the user."""
        label, color = _TIER_STYLE[req.risk_tier]

        if not self.requires_manual_approval(req.risk_tier):
            self.console.print(
                f"[dim][[/dim][{color}]{label}[/{color}][dim]][/dim] "
                f"[bold]{req.tool_name}[/bold] auto-approved -> [cyan]{req.command}[/cyan]"
            )
            return ApprovalResult(
                approved=True,
                decision="auto_approved",
                command=req.command,
            )

        body = Text()
        body.append("Tool     : ", style="bold")
        body.append(f"{req.tool_name}\n")
        body.append("Targets  : ", style="bold")
        body.append(f"{', '.join(req.targets) if req.targets else '(local/workspace)'}\n")
        if req.rationale:
            body.append("Reason   : ", style="bold")
            body.append(f"{req.rationale}\n")
        body.append("Command  : ", style="bold")
        body.append(req.command, style="bold cyan")

        if req.risk_tier == RiskTier.TIER_2_INTRUSIVE:
            body.append(
                "\n\nWARNING: Custom shell / intrusive action. Review flags & target carefully.",
                style="bold red",
            )

        self.console.print(
            Panel(
                body,
                title=f"[{color}]Approval Required · {label}[/{color}]",
                border_style=color,
            )
        )

        try:
            choice = self._prompt_fn("Execute this command? [y]es / [N]o / [e]dit: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            return ApprovalResult(approved=False, decision="user_denied", command=req.command)

        if choice in ("y", "yes"):
            return ApprovalResult(approved=True, decision="user_approved", command=req.command)

        if choice in ("e", "edit"):
            try:
                edited = self._prompt_fn("Enter modified command: ").strip()
            except (EOFError, KeyboardInterrupt):
                return ApprovalResult(approved=False, decision="user_denied", command=req.command)
            if not edited:
                return ApprovalResult(approved=False, decision="user_denied", command=req.command)
            return ApprovalResult(approved=True, decision="user_edited", command=edited)

        return ApprovalResult(approved=False, decision="user_denied", command=req.command)
