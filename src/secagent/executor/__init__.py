"""Execution backends (Docker sandbox and local host fallback)."""

from .base import CommandExecutor, ExecutionResult
from .docker_exec import DockerExecutor
from .local_exec import LocalExecutor

__all__ = ["CommandExecutor", "ExecutionResult", "DockerExecutor", "LocalExecutor"]
