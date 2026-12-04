"""Tests for target and port input validation."""

from __future__ import annotations

import pytest

from recon_tool.validators import (
    ValidationError,
    is_ipv6_target,
    validate_ports,
    validate_scan_target,
    validate_target,
)


@pytest.mark.parametrize(
    ("raw_target", "expected"),
    [
        ("127.0.0.1", "127.0.0.1"),
        ("  192.168.1.10  ", "192.168.1.10"),
        ("::1", "::1"),
        ("192.168.1.0/24", "192.168.1.0/24"),
        ("2001:db8::/32", "2001:db8::/32"),
        ("localhost", "localhost"),
        ("scanme.nmap.org", "scanme.nmap.org"),
    ],
)
def test_validate_target_accepts_valid_inputs(raw_target: str, expected: str) -> None:
    """Valid IPs, CIDRs, and hostnames should pass and be trimmed."""
    assert validate_target(raw_target) == expected


@pytest.mark.parametrize(
    "bad_target",
    [
        "",
        "   ",
        "192.168.1.1;whoami",
        "192.168.1.1 80",
        "999.999.999.999",
        "192.168.1.0/99",
        "-invalid.example.com",
        "invalid..example.com",
        "bad_host.local",
    ],
)
def test_validate_target_rejects_invalid_inputs(bad_target: str) -> None:
    """Malformed targets and injection-like strings should raise ValidationError."""
    with pytest.raises(ValidationError):
        validate_target(bad_target)


@pytest.mark.parametrize(
    ("raw_ports", "expected"),
    [
        ("80", "80"),
        (" 1 ", "1"),
        ("65535", "65535"),
        ("22,80,443", "22,80,443"),
        ("1-1024", "1-1024"),
        ("22,80-90,443", "22,80-90,443"),
    ],
)
def test_validate_ports_accepts_valid_specs(raw_ports: str, expected: str) -> None:
    """Valid single ports, lists, and ranges should pass."""
    assert validate_ports(raw_ports) == expected


@pytest.mark.parametrize(
    "bad_ports",
    [
        "",
        "   ",
        "0",
        "65536",
        "80, 443",
        "80,,443",
        "80,",
        "100-50",
        "80-",
        "-80",
        "1-2-3",
        "http",
    ],
)
def test_validate_ports_rejects_invalid_specs(bad_ports: str) -> None:
    """Out-of-bounds or malformed port strings should raise ValidationError."""
    with pytest.raises(ValidationError):
        validate_ports(bad_ports)


@pytest.mark.parametrize(
    "safe_target",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.5.10",
        "192.168.56.101",
        "192.168.1.0/24",
        "fd00::/8",
        "localhost",
        "target.lab",
        "kali-box.local",
        "server.internal",
    ],
)
def test_validate_scan_target_allows_loopback_private_and_lab(safe_target: str) -> None:
    """Loopback, private ranges, and local lab domains should be allowed by default."""
    assert validate_scan_target(safe_target) == safe_target


@pytest.mark.parametrize(
    "blocked_target",
    [
        "8.8.8.8",
        "1.1.1.1/24",
        "example.com",
        "scanme.nmap.org",
        "192.168.0.0/15",
        "0.0.0.0",
        "224.0.0.1",
    ],
)
def test_validate_scan_target_blocks_public_and_reserved_by_default(
    blocked_target: str,
) -> None:
    """Public IPs, internet hostnames, and unspecified/multicast IPs must be blocked."""
    with pytest.raises(ValidationError):
        validate_scan_target(blocked_target)


def test_validate_scan_target_explicit_authorized_lab() -> None:
    """Explicit authorized lab flag allows lab hostnames while still blocking 0.0.0.0."""
    assert validate_scan_target("scanme.nmap.org", allow_authorized_lab=True) == "scanme.nmap.org"
    with pytest.raises(ValidationError):
        validate_scan_target("0.0.0.0", allow_authorized_lab=True)


def test_is_ipv6_target() -> None:
    """is_ipv6_target should distinguish IPv6 addresses/CIDRs from IPv4/hostnames."""
    assert is_ipv6_target("::1") is True
    assert is_ipv6_target("fd00::/64") is True
    assert is_ipv6_target("127.0.0.1") is False
    assert is_ipv6_target("localhost") is False
