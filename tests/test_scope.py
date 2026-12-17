"""Unit tests for the Programmatic Scope Gate."""

from secagent.scope import ScopeConfig, ScopeGate, ScopeTargets, extract_targets_from_command


def _make_gate() -> ScopeGate:
    cfg = ScopeConfig(
        engagement="test-bounty",
        in_scope=ScopeTargets(
            domains=["*.acme.example.com", "portal.example.org"],
            cidrs=["203.0.113.0/24"],
        ),
        out_of_scope=ScopeTargets(
            domains=["payments.acme.example.com", "*.prod-db.acme.example.com"],
            cidrs=["203.0.113.10/32"],
        ),
    )
    return ScopeGate(cfg)


def test_wildcard_and_exact_domains() -> None:
    gate = _make_gate()
    assert gate.validate_target("api.acme.example.com").allowed is True
    assert gate.validate_target("https://staging.api.acme.example.com:8443/v1").allowed is True
    assert gate.validate_target("portal.example.org").allowed is True
    # Bare root domain not matched by *.acme.example.com
    assert gate.validate_target("acme.example.com").allowed is False
    assert gate.validate_target("evil.com").allowed is False


def test_out_of_scope_deny_override() -> None:
    gate = _make_gate()
    decision = gate.validate_target("https://payments.acme.example.com/checkout")
    assert decision.allowed is False
    assert "out-of-scope" in decision.reason.lower()

    sub_decision = gate.validate_target("primary.prod-db.acme.example.com")
    assert sub_decision.allowed is False


def test_cidr_inclusion_and_overlap_deny() -> None:
    gate = _make_gate()
    assert gate.validate_target("203.0.113.42").allowed is True
    assert gate.validate_target("203.0.113.128/26").allowed is True
    # Excluded single host
    assert gate.validate_target("203.0.113.10").allowed is False
    # Wide CIDR overlapping excluded host 203.0.113.10/32 must be blocked
    assert gate.validate_target("203.0.113.0/24").allowed is False
    # Completely outside CIDR
    assert gate.validate_target("198.51.100.5").allowed is False


def test_extract_targets_from_shell_command() -> None:
    cmd = "curl -sS https://api.acme.example.com/health && nmap -p 80,443 203.0.113.42 -oN ./out.txt"
    targets = extract_targets_from_command(cmd)
    assert "api.acme.example.com" in targets
    assert "203.0.113.42" in targets
    assert "out.txt" not in targets

    gate = _make_gate()
    assert gate.validate_command(cmd).allowed is True
    assert gate.validate_command("curl https://payments.acme.example.com").allowed is False
