"""Programmatic Scope Gate for deterministic target validation."""

from __future__ import annotations

import ipaddress
import re
import shlex
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

import yaml
from pydantic import BaseModel, Field

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$",
    re.IGNORECASE,
)
_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_COMMON_NON_HOST_EXTENSIONS = {
    ".txt",
    ".json",
    ".xml",
    ".yaml",
    ".yml",
    ".md",
    ".py",
    ".sh",
    ".csv",
    ".log",
    ".html",
    ".js",
    ".css",
    ".out",
    ".lst",
}


class ScopeTargets(BaseModel):
    """In-scope or out-of-scope target lists."""

    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)


class RateLimits(BaseModel):
    """Rate limit hints enforced in structured wrappers."""

    max_requests_per_sec: int = Field(default=20, ge=1, le=500)


class ScopeConfig(BaseModel):
    """Schema for scope.yaml."""

    engagement: str
    authorization_note: str = "Authorized Security Assessment"
    in_scope: ScopeTargets = Field(default_factory=ScopeTargets)
    out_of_scope: ScopeTargets = Field(default_factory=ScopeTargets)
    rate_limits: RateLimits = Field(default_factory=RateLimits)


class ScopeDecision(BaseModel):
    """Result of evaluating one or more targets against ScopeGate."""

    allowed: bool
    reason: str
    evaluated_targets: list[str] = Field(default_factory=list)
    blocked_targets: list[str] = Field(default_factory=list)


def _normalize_domain(value: str) -> str:
    return value.strip().lower().rstrip(".")


def _parse_network(value: str) -> IPNetwork | None:
    try:
        return ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None


def _extract_host(raw_target: str) -> str:
    """Normalize a URL, host:port, IP, CIDR, or domain into a bare host/CIDR."""
    text = raw_target.strip()
    if not text:
        return ""

    # Already a valid IP or CIDR?
    if _parse_network(text) is not None:
        return text

    # Parse URL with scheme
    if _URL_SCHEME_RE.match(text):
        parsed = urlparse(text)
        host = parsed.hostname or ""
        return _normalize_domain(host)

    # Strip path if present (e.g. example.com/login)
    if "/" in text:
        # Check again if it looks like CIDR before stripping path
        if _parse_network(text) is not None:
            return text
        text = text.split("/", 1)[0]

    # Strip port (e.g. example.com:8443 or [::1]:8080)
    if text.startswith("[") and "]" in text:
        host = text[1 : text.index("]")]
        return host.strip().lower()
    if ":" in text and text.count(":") == 1:
        host, maybe_port = text.split(":", 1)
        if maybe_port.isdigit():
            text = host

    return _normalize_domain(text)


def _domain_matches(host: str, pattern: str) -> bool:
    """Check whether a normalized domain matches an exact or wildcard (*.example.com) pattern."""
    host = _normalize_domain(host)
    pattern = _normalize_domain(pattern)
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


def _looks_like_filename(token: str) -> bool:
    lower = token.lower()
    return any(lower.endswith(ext) for ext in _COMMON_NON_HOST_EXTENSIONS)


def extract_targets_from_command(command: str) -> list[str]:
    """Best-effort deterministic extraction of URLs, domains, IPs, and CIDRs from a shell command."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    targets: list[str] = []
    seen: set[str] = set()

    for token in tokens:
        cleaned = token.strip(" '\"`,;()[]{}")
        if not cleaned or cleaned.startswith("-"):
            continue

        # Handle --flag=value syntax
        if "=" in cleaned and not _URL_SCHEME_RE.match(cleaned):
            _, val = cleaned.split("=", 1)
            cleaned = val.strip(" '\"`,;")
            if not cleaned:
                continue

        # Ignore local paths like /workspace/out.txt or ./script.py
        if cleaned.startswith(("/", "./", "../", "~")):
            continue

        candidate: str | None = None
        if _URL_SCHEME_RE.match(cleaned):
            candidate = _extract_host(cleaned)
        elif _parse_network(cleaned) is not None:
            candidate = cleaned
        else:
            host = _extract_host(cleaned)
            if host and not _looks_like_filename(host) and _DOMAIN_RE.match(host):
                candidate = host

        if candidate and candidate not in seen:
            seen.add(candidate)
            targets.append(candidate)

    return targets


class ScopeGate:
    """Deterministic target scope validator with out-of-scope deny-override."""

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self._in_domains = [_normalize_domain(d) for d in config.in_scope.domains]
        self._out_domains = [_normalize_domain(d) for d in config.out_of_scope.domains]
        self._in_cidrs = self._parse_cidrs(config.in_scope.cidrs)
        self._out_cidrs = self._parse_cidrs(config.out_of_scope.cidrs)

    @staticmethod
    def _parse_cidrs(raw_list: Iterable[str]) -> list[IPNetwork]:
        nets: list[IPNetwork] = []
        for item in raw_list:
            net = _parse_network(item)
            if net is None:
                raise ValueError(f"Invalid IP/CIDR entry in scope.yaml: {item!r}")
            nets.append(net)
        return nets

    @classmethod
    def from_yaml(cls, path: Path) -> "ScopeGate":
        if not path.exists():
            raise FileNotFoundError(f"Scope file not found: {path}")
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        config = ScopeConfig.model_validate(raw)
        return cls(config)

    def validate_target(self, raw_target: str) -> ScopeDecision:
        """Validate a single domain, URL, IP, or CIDR target."""
        host = _extract_host(raw_target)
        if not host:
            return ScopeDecision(
                allowed=False,
                reason=f"Empty or unparseable target: {raw_target!r}",
                evaluated_targets=[raw_target],
                blocked_targets=[raw_target],
            )

        target_net = _parse_network(host)
        if target_net is not None:
            # 1. Out-of-scope deny-override (any overlap blocks execution)
            for excluded in self._out_cidrs:
                if target_net.version == excluded.version and target_net.overlaps(excluded):
                    return ScopeDecision(
                        allowed=False,
                        reason=f"Target {host} overlaps out-of-scope CIDR {excluded}",
                        evaluated_targets=[host],
                        blocked_targets=[host],
                    )
            # 2. Must be fully contained within at least one in-scope CIDR
            for allowed in self._in_cidrs:
                if target_net.version == allowed.version and target_net.subnet_of(allowed):
                    return ScopeDecision(
                        allowed=True,
                        reason=f"Target {host} is within in-scope CIDR {allowed}",
                        evaluated_targets=[host],
                    )
            return ScopeDecision(
                allowed=False,
                reason=f"Target IP/CIDR {host} is not in scope",
                evaluated_targets=[host],
                blocked_targets=[host],
            )

        # Domain evaluation
        for excluded_domain in self._out_domains:
            if _domain_matches(host, excluded_domain):
                return ScopeDecision(
                    allowed=False,
                    reason=f"Target {host} matches out-of-scope rule {excluded_domain}",
                    evaluated_targets=[host],
                    blocked_targets=[host],
                )

        for allowed_domain in self._in_domains:
            if _domain_matches(host, allowed_domain):
                return ScopeDecision(
                    allowed=True,
                    reason=f"Target {host} matches in-scope rule {allowed_domain}",
                    evaluated_targets=[host],
                )

        return ScopeDecision(
            allowed=False,
            reason=f"Target domain {host} is not in scope",
            evaluated_targets=[host],
            blocked_targets=[host],
        )

    def validate_targets(self, targets: Iterable[str]) -> ScopeDecision:
        """Validate a collection of targets; all must be allowed."""
        evaluated: list[str] = []
        blocked: list[str] = []
        reasons: list[str] = []

        for t in targets:
            decision = self.validate_target(t)
            evaluated.extend(decision.evaluated_targets)
            if not decision.allowed:
                blocked.extend(decision.blocked_targets)
                reasons.append(decision.reason)

        if blocked:
            return ScopeDecision(
                allowed=False,
                reason="; ".join(reasons),
                evaluated_targets=evaluated,
                blocked_targets=blocked,
            )

        return ScopeDecision(
            allowed=True,
            reason="All targets are within authorized scope" if evaluated else "No external network targets detected",
            evaluated_targets=evaluated,
        )

    def validate_command(self, command: str) -> ScopeDecision:
        """Extract and validate all host/IP/URL targets referenced in a shell command."""
        targets = extract_targets_from_command(command)
        if not targets:
            return ScopeDecision(
                allowed=True,
                reason="No external targets detected in command (local/workspace command)",
                evaluated_targets=[],
            )
        return self.validate_targets(targets)


def generate_default_scope_yaml(
    engagement: str,
    domains: list[str],
    cidrs: list[str] | None = None,
    out_of_scope_domains: list[str] | None = None,
    authorization_note: str = "Authorized Penetration Test / Bug Bounty Program",
) -> str:
    """Create a starter scope.yaml content string."""
    payload = {
        "engagement": engagement,
        "authorization_note": authorization_note,
        "in_scope": {
            "domains": domains,
            "cidrs": cidrs or [],
        },
        "out_of_scope": {
            "domains": out_of_scope_domains or [],
            "cidrs": [],
        },
        "rate_limits": {
            "max_requests_per_sec": 20,
        },
    }
    return yaml.safe_dump(payload, sort_keys=False)
