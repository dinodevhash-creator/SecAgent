"""Unit tests for SQLite storage, report generation, and SecAgent ReAct loop."""

import json
from pathlib import Path

from rich.console import Console

from secagent.agent.loop import SecAgentLoop
from secagent.approval import ApprovalGate
from secagent.executor.local_exec import LocalExecutor
from secagent.scope import ScopeConfig, ScopeGate, ScopeTargets
from secagent.storage.db import EngagementDB
from secagent.storage.reporter import export_reports
from secagent.tools.registry import ToolContext, build_default_registry


def test_end_to_end_agent_loop_and_reporting(tmp_path: Path) -> None:
    console = Console(quiet=True)
    scope_cfg = ScopeConfig(
        engagement="demo-bounty",
        in_scope=ScopeTargets(domains=["api.demo.example.com"]),
        out_of_scope=ScopeTargets(domains=["billing.demo.example.com"]),
    )
    scope_gate = ScopeGate(scope_cfg)
    db = EngagementDB(tmp_path)
    session = db.create_session("demo-bounty", "mock/model")

    # Approve Tier 2 shell if asked, auto-approve Tier 0
    approval_gate = ApprovalGate(console=console, auto_approve_tier0=True, prompt_fn=lambda _: "y")
    ctx = ToolContext(
        session_id=session.id,
        scope_gate=scope_gate,
        approval_gate=approval_gate,
        executor=LocalExecutor(),
        db=db,
    )
    registry = build_default_registry()

    # Scripted 3-turn mock LLM:
    # 1) Calls run_shell (in-scope echo) + run_dig (out-of-scope billing -> must be blocked!)
    # 2) Calls record_finding
    # 3) Returns final assistant summary
    scripted_responses = iter(
        [
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Checking targets...",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "run_shell",
                                        "arguments": json.dumps(
                                            {
                                                "command": "echo 'HTTP/1.1 200 OK - api.demo.example.com'",
                                                "rationale": "Verify local executor artifact capture",
                                            }
                                        ),
                                    },
                                },
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "run_dig",
                                        "arguments": json.dumps({"domain": "billing.demo.example.com"}),
                                    },
                                },
                            ],
                        }
                    }
                ]
            },
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "",
                            "tool_calls": [
                                {
                                    "id": "call_3",
                                    "type": "function",
                                    "function": {
                                        "name": "record_finding",
                                        "arguments": json.dumps(
                                            {
                                                "title": "Exposed Debug Header",
                                                "severity": "low",
                                                "target": "api.demo.example.com",
                                                "cwe": "CWE-200",
                                                "summary": "Server leaks internal version header.",
                                                "evidence_artifact": "artifacts/001_run_shell.txt",
                                                "reproduction_steps": "Send GET request to api.demo.example.com.",
                                                "remediation": "Strip server debug headers at reverse proxy.",
                                            }
                                        ),
                                    },
                                }
                            ],
                        }
                    }
                ]
            },
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Recon selesai dan 1 temuan telah dicatat.",
                        }
                    }
                ]
            },
        ]
    )

    loop = SecAgentLoop(
        model="mock/model",
        ctx=ctx,
        registry=registry,
        console=console,
        completion_fn=lambda **_: next(scripted_responses),
    )

    reply = loop.run_turn("Mulai recon untuk api.demo.example.com")
    assert "Recon selesai" in reply

    # Verify audit logs captured both the executed in-scope command and the blocked out-of-scope attempt
    logs = db.get_audit_logs(session.id)
    assert len(logs) == 2
    assert logs[0].scope_allowed is True
    assert logs[0].exit_code == 0
    assert logs[1].scope_allowed is False
    assert logs[1].approval_decision == "blocked_out_of_scope"

    # Verify findings & report export
    findings = db.get_findings(session.id)
    assert len(findings) == 1
    assert findings[0].title == "Exposed Debug Header"

    md_path, json_path = export_reports(db, scope_cfg, session_id=session.id)
    assert md_path.exists()
    assert json_path.exists()
    md_text = md_path.read_text(encoding="utf-8")
    assert "Exposed Debug Header" in md_text
    assert "BLOCKED" in md_text
