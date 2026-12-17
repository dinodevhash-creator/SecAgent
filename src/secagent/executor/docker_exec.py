"""Docker sandbox command executor."""

from __future__ import annotations

import shutil
import subprocess
import time
from pathlib import Path

from .base import CommandExecutor, ExecutionResult


class DockerExecutor(CommandExecutor):
    """Runs commands inside an isolated ephemeral Docker container."""

    name = "docker"

    def __init__(self, image: str = "secagent-sandbox:latest") -> None:
        self.image = image

    def is_available(self) -> tuple[bool, str]:
        if shutil.which("docker") is None:
            return False, "Docker CLI is not installed on this machine."
        try:
            info = subprocess.run(
                ["docker", "info"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if info.returncode != 0:
                return False, f"Docker daemon is not reachable: {info.stderr.strip()}"
            img = subprocess.run(
                ["docker", "image", "inspect", self.image],
                capture_output=True,
                text=True,
                timeout=10,
            )
            if img.returncode != 0:
                return (
                    False,
                    f"Docker image '{self.image}' not found. Build it with: docker build -t {self.image} .",
                )
            return True, f"Docker sandbox ready ({self.image})."
        except Exception as exc:
            return False, f"Docker availability check failed: {exc}"

    def execute(self, command: str, workspace_dir: Path, timeout: int = 180) -> ExecutionResult:
        workspace_dir.mkdir(parents=True, exist_ok=True)
        resolved_ws = str(workspace_dir.resolve())
        docker_cmd = [
            "docker",
            "run",
            "--rm",
            "--security-opt",
            "no-new-privileges:true",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_RAW",
            "-v",
            f"{resolved_ws}:/workspace",
            "-w",
            "/workspace",
            self.image,
            "bash",
            "-lc",
            command,
        ]
        start = time.monotonic()
        try:
            proc = subprocess.run(
                docker_cmd,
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
                stderr=f"{stderr}\n[SecAgent] Docker command timed out after {timeout}s.".strip(),
                duration_sec=duration,
                timed_out=True,
            )
