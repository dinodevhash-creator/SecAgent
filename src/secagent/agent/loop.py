"""Single ReAct agent loop powered by LiteLLM."""

from __future__ import annotations

import json
from typing import Any, Callable

import litellm
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from secagent.agent.prompts import build_system_prompt
from secagent.tools.registry import ToolContext, ToolRegistry


class SecAgentLoop:
    """Orchestrates LLM reasoning, tool calls, and SQLite message persistence."""

    def __init__(
        self,
        model: str,
        ctx: ToolContext,
        registry: ToolRegistry,
        max_steps: int = 15,
        console: Console | None = None,
        completion_fn: Callable[..., Any] | None = None,
    ) -> None:
        self.model = model
        self.ctx = ctx
        self.registry = registry
        self.max_steps = max_steps
        self.console = console or Console()
        self._completion_fn = completion_fn or litellm.completion

    def _load_messages(self) -> list[dict[str, Any]]:
        session = self.ctx.db.get_latest_session()
        phase = session.phase if session else "recon"
        system_msg = {
            "role": "system",
            "content": build_system_prompt(self.ctx.scope_gate.config, phase=phase),
        }
        history = self.ctx.db.get_messages(self.ctx.session_id)
        return [system_msg] + history

    @staticmethod
    def _extract_message(response: Any) -> dict[str, Any]:
        """Normalize LiteLLM response object or dict into a standard assistant message dict."""
        if isinstance(response, dict):
            msg = response["choices"][0]["message"]
        else:
            msg = response.choices[0].message

        if isinstance(msg, dict):
            content = msg.get("content")
            raw_calls = msg.get("tool_calls") or []
        else:
            content = getattr(msg, "content", None)
            raw_calls = getattr(msg, "tool_calls", None) or []

        tool_calls: list[dict[str, Any]] = []
        for tc in raw_calls:
            if isinstance(tc, dict):
                tool_calls.append(
                    {
                        "id": tc["id"],
                        "type": "function",
                        "function": {
                            "name": tc["function"]["name"],
                            "arguments": tc["function"]["arguments"],
                        },
                    }
                )
            else:
                tool_calls.append(
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                        },
                    }
                )

        normalized: dict[str, Any] = {"role": "assistant", "content": content or ""}
        if tool_calls:
            normalized["tool_calls"] = tool_calls
        return normalized

    def run_turn(self, user_input: str) -> str:
        """Process one user prompt through the ReAct tool-calling loop."""
        user_msg = {"role": "user", "content": user_input}
        self.ctx.db.add_message(self.ctx.session_id, user_msg)

        schemas = self.registry.openai_schemas()
        final_text = ""

        for _step in range(self.max_steps):
            messages = self._load_messages()
            try:
                response = self._completion_fn(
                    model=self.model,
                    messages=messages,
                    tools=schemas,
                    tool_choice="auto",
                )
            except Exception as exc:
                err_text = f"LLM call failed ({self.model}): {exc}"
                self.console.print(Panel(err_text, title="[bold red]LLM Error[/bold red]", border_style="red"))
                return err_text

            assistant_msg = self._extract_message(response)
            self.ctx.db.add_message(self.ctx.session_id, assistant_msg)

            tool_calls = assistant_msg.get("tool_calls") or []
            if not tool_calls:
                final_text = assistant_msg.get("content") or ""
                if final_text:
                    self.console.print(
                        Panel(
                            Markdown(final_text),
                            title="[bold cyan]SecAgent[/bold cyan]",
                            border_style="cyan",
                        )
                    )
                return final_text

            # Show intermediate thought if the model included text alongside tool calls
            if assistant_msg.get("content"):
                self.console.print(f"[dim]SecAgent:[/dim] {assistant_msg['content']}")

            for tc in tool_calls:
                fn_name = tc["function"]["name"]
                fn_args = tc["function"]["arguments"]
                result = self.registry.dispatch(fn_name, fn_args, self.ctx)

                status = result.get("status", "ok")
                artifact = result.get("artifact")
                if status == "blocked_out_of_scope":
                    self.console.print(
                        f"[bold red]SCOPE BLOCKED[/bold red] ({fn_name}): {result.get('reason')}"
                    )
                elif status == "denied_by_user":
                    self.console.print(f"[yellow]DENIED[/yellow] ({fn_name}): Operator declined.")
                elif status in ("executed", "timed_out"):
                    self.console.print(
                        f"[green]DONE[/green] ({fn_name}) exit={result.get('exit_code')} "
                        f"in {result.get('duration_sec')}s -> [dim]{artifact}[/dim]"
                    )
                elif status == "recorded":
                    self.console.print(
                        f"[bold magenta]FINDING RECORDED[/bold magenta]: "
                        f"[{result.get('severity', '').upper()}] {result.get('title')}"
                    )

                tool_msg = {
                    "role": "tool",
                    "tool_call_id": tc["id"],
                    "name": fn_name,
                    "content": json.dumps(result, ensure_ascii=False),
                }
                self.ctx.db.add_message(self.ctx.session_id, tool_msg)

        final_text = f"Reached max_agent_steps ({self.max_steps}). Send another prompt to continue."
        self.console.print(f"[yellow]{final_text}[/yellow]")
        return final_text
