"""Configuration management for SecAgent."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from dotenv import load_dotenv
from pydantic import BaseModel, Field

load_dotenv()

ExecutorType = Literal["docker", "local"]


class SecAgentConfig(BaseModel):
    """Runtime configuration for SecAgent."""

    model: str = Field(
        default_factory=lambda: os.getenv("SECAGENT_MODEL", "gemini/gemini-2.5-flash"),
        description="LiteLLM model identifier (e.g., gemini/gemini-2.5-flash, openai/gpt-4o, ollama/llama3.1).",
    )
    executor: ExecutorType = Field(
        default_factory=lambda: (
            "local" if os.getenv("SECAGENT_EXECUTOR", "docker").lower() == "local" else "docker"
        ),
        description="Execution backend: 'docker' (default) or 'local' fallback.",
    )
    docker_image: str = Field(
        default_factory=lambda: os.getenv("SECAGENT_DOCKER_IMAGE", "secagent-sandbox:latest"),
        description="Docker image containing preinstalled pentest tools.",
    )
    command_timeout: int = Field(
        default_factory=lambda: int(os.getenv("SECAGENT_COMMAND_TIMEOUT", "180")),
        ge=5,
        le=3600,
        description="Maximum execution time per command in seconds.",
    )
    max_agent_steps: int = Field(
        default=15,
        ge=1,
        le=100,
        description="Maximum tool-calling iterations per user turn.",
    )
    engagements_dir: Path = Field(
        default_factory=lambda: Path(os.getenv("SECAGENT_ENGAGEMENTS_DIR", "engagements")),
        description="Base directory for engagement workspaces.",
    )
    auto_approve_tier0: bool = Field(
        default=True,
        description="Automatically execute Tier 0 (passive/read-only) commands when in-scope.",
    )
    strict_manual_approval: bool = Field(
        default=False,
        description="When True, require manual approval even for Tier 0 commands.",
    )
