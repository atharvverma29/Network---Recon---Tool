"""Tests for target and port input validation."""

from __future__ import annotations

import pytest

from recon_tool.validators import ValidationError, validate_ports, validate_target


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
