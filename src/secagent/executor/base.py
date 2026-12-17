"""Abstract executor interface and execution result model."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from pydantic import BaseModel


class ExecutionResult(BaseModel):
    """Normalized result of executing a command."""

    command: str
    executor_name: str
    exit_code: int
    stdout: str
    stderr: str
    duration_sec: float
    timed_out: bool = False


class CommandExecutor(ABC):
    """Base interface for executing security tool commands."""

    name: str = "base"

    @abstractmethod
    def is_available(self) -> tuple[bool, str]:
        """Check whether this executor is ready to run commands."""

    @abstractmethod
    def execute(self, command: str, workspace_dir: Path, timeout: int = 180) -> ExecutionResult:
        """Execute a shell command within the configured environment."""
