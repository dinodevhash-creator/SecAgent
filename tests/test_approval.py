"""Unit tests for Tiered HITL Approval and pipeline enforcement."""

from pathlib import Path

from rich.console import Console

from secagent.approval import ApprovalGate, ApprovalRequest, RiskTier
from secagent.executor.local_exec import LocalExecutor
from secagent.scope import ScopeConfig, ScopeGate, ScopeTargets
from secagent.storage.db import EngagementDB
from secagent.tools.registry import CommandPlan, ToolContext, execute_command_plan


def test_tier0_auto_approval_and_strict_override() -> None:
    console = Console(quiet=True)
    gate = ApprovalGate(console=console, auto_approve_tier0=True, strict_manual_approval=False)
    req = ApprovalRequest(
        tool_name="run_dig",
        command="dig example.com A",
        risk_tier=RiskTier.TIER_0_PASSIVE,
        targets=["example.com"],
    )
    res = gate.request_approval(req)
    assert res.approved is True
    assert res.decision == "auto_approved"

    strict_gate = ApprovalGate(
        console=console,
        auto_approve_tier0=True,
        strict_manual_approval=True,
        prompt_fn=lambda _: "n",
    )
    strict_res = strict_gate.request_approval(req)
    assert strict_res.approved is False
    assert strict_res.decision == "user_denied"


def test_tier1_manual_approve_deny_and_edit_revalidation(tmp_path: Path) -> None:
    console = Console(quiet=True)
    scope = ScopeGate(
        ScopeConfig(
            engagement="unit-test",
            in_scope=ScopeTargets(domains=["app.example.com"]),
            out_of_scope=ScopeTargets(domains=["forbidden.example.com"]),
        )
    )
    db = EngagementDB(tmp_path)
    session = db.create_session("unit-test", "gemini/gemini-2.5-flash")

    # Simulate operator editing command to point to an out-of-scope target -> must be blocked!
    responses = iter(["e", "echo https://forbidden.example.com"])
    approval_gate = ApprovalGate(console=console, prompt_fn=lambda _: next(responses))
    ctx = ToolContext(
        session_id=session.id,
        scope_gate=scope,
        approval_gate=approval_gate,
        executor=LocalExecutor(),
        db=db,
    )
    plan = CommandPlan(
        tool_name="run_nmap",
        command="echo app.example.com",
        targets=["app.example.com"],
        risk_tier=RiskTier.TIER_1_ACTIVE,
    )
    result = execute_command_plan(ctx, plan)
    assert result["status"] == "blocked_out_of_scope"
    logs = db.get_audit_logs(session.id)
    assert len(logs) == 1
    assert logs[0].scope_allowed is False
