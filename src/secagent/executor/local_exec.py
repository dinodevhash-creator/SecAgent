"""Local host subprocess fallback executor."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

from .base import CommandExecutor, ExecutionResult


class LocalExecutor(CommandExecutor):
    """Executes commands directly on the local host via bash subprocess."""

    name = "local"

    def is_available(self) -> tuple[bool, str]:
        return True, "Local subprocess executor is available."

    def execute(self, command: str, workspace_dir: Path, timeout: int = 180) -> ExecutionResult:
        workspace_dir.mkdir(parents=True, exist_ok=True)
        start = time.monotonic()
        try:
            proc = subprocess.run(
                ["bash", "-lc", command],
                cwd=str(workspace_dir),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            duration = round(time.monotonic() - start, 3)
            return ExecutionResult(
                command=command,
                executor_name=self.name,
                exit_code=proc.returncode,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
                duration_sec=duration,
                timed_out=False,
            )
        except subprocess.TimeoutExpired as exc:
            duration = round(time.monotonic() - start, 3)
            stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return ExecutionResult(
                command=command,
                executor_name=self.name,
                exit_code=124,
                stdout=stdout,
                stderr=f"{stderr}\n[SecAgent] Command timed out after {timeout}s.".strip(),
                duration_sec=duration,
                timed_out=True,
            )
