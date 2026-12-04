"""Tests for target and port input validation."""

from __future__ import annotations

import socket

import pytest

from recon_tool.validators import (
    ValidationError,
    is_ipv6_target,
    resolve_scan_targets,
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


def _fake_getaddrinfo_factory(
    mapping: dict[str, list[str]],
) -> object:
    """Build a mock socket.getaddrinfo returning IPv4/IPv6 records from *mapping*."""

    def _fake_getaddrinfo(host: str, *_: object, **__: object) -> list[tuple[object, ...]]:
        if host not in mapping:
            raise socket.gaierror(f"Name or service not known: {host}")
        results: list[tuple[object, ...]] = []
        for ip_str in mapping[host]:
            if ":" in ip_str:
                results.append((socket.AF_INET6, socket.SOCK_STREAM, 0, "", (ip_str, 0, 0, 0)))
            else:
                results.append((socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip_str, 0)))
        return results

    return _fake_getaddrinfo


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
    ],
)
def test_validate_scan_target_allows_loopback_and_private_ip_ranges(safe_target: str) -> None:
    """Loopback and private IP/CIDR literals should be allowed by default."""
    assert validate_scan_target(safe_target) == safe_target


@pytest.mark.parametrize(
    ("hostname", "resolved_ips"),
    [
        ("localhost", ["127.0.0.1"]),
        ("target.lab", ["172.16.1.20"]),
        ("kali-box.local", ["192.168.56.101"]),
        ("server.internal", ["10.10.0.5"]),
        ("ipv6-lab.home.arpa", ["fd00::10"]),
        ("dualstack.local", ["192.168.1.10", "fd00::10"]),
    ],
)
def test_validate_scan_target_allows_hostnames_resolving_to_safe_ips(
    monkeypatch: pytest.MonkeyPatch,
    hostname: str,
    resolved_ips: list[str],
) -> None:
    """Hostnames resolving exclusively to loopback/private IPv4/IPv6 IPs are allowed."""
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        _fake_getaddrinfo_factory({hostname: resolved_ips}),
    )
    assert validate_scan_target(hostname) == hostname
    assert resolve_scan_targets(hostname) == resolved_ips


@pytest.mark.parametrize(
    ("hostname", "resolved_ips"),
    [
        ("evil.lab", ["8.8.8.8"]),
        ("public.local", ["93.184.216.34"]),
        ("public6.internal", ["2001:4860:4860::8888"]),
        ("split.lab", ["192.168.1.10", "8.8.8.8"]),
        ("split-v6.local", ["192.168.1.10", "2001:4860:4860::8888"]),
        ("unspecified.lab", ["0.0.0.0"]),
        ("multicast.lab", ["224.0.0.1"]),
    ],
)
def test_validate_scan_target_rejects_suffix_or_mixed_public_dns(
    monkeypatch: pytest.MonkeyPatch,
    hostname: str,
    resolved_ips: list[str],
) -> None:
    """Hostname suffixes must never bypass IP validation when any resolved IP is unsafe."""
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        _fake_getaddrinfo_factory({hostname: resolved_ips}),
    )
    with pytest.raises(ValidationError):
        validate_scan_target(hostname)


def test_validate_scan_target_rejects_unresolvable_hostname(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unresolvable hostnames and empty DNS responses should raise ValidationError."""
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        _fake_getaddrinfo_factory({"empty.lab": []}),
    )
    with pytest.raises(ValidationError, match="Could not resolve hostname"):
        validate_scan_target("missing.lab")

    with pytest.raises(ValidationError, match="did not resolve to any IPv4 or IPv6"):
        validate_scan_target("empty.lab")


@pytest.mark.parametrize(
    "blocked_target",
    [
        "8.8.8.8",
        "1.1.1.1/24",
        "192.168.0.0/15",
        "0.0.0.0",
        "224.0.0.1",
    ],
)
def test_validate_scan_target_blocks_public_and_reserved_by_default(
    blocked_target: str,
) -> None:
    """Public IPs, non-private CIDRs, and unspecified/multicast IPs must be blocked."""
    with pytest.raises(ValidationError):
        validate_scan_target(blocked_target)


def test_validate_scan_target_explicit_authorized_lab(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Explicit authorized lab flag allows resolved public lab IPs while blocking 0.0.0.0."""
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        _fake_getaddrinfo_factory(
            {
                "authorized-lab.example": ["93.184.216.34"],
                "bad-lab.example": ["0.0.0.0"],
            }
        ),
    )
    assert (
        validate_scan_target("authorized-lab.example", allow_authorized_lab=True)
        == "authorized-lab.example"
    )
    assert resolve_scan_targets("authorized-lab.example", allow_authorized_lab=True) == [
        "93.184.216.34"
    ]
    with pytest.raises(ValidationError):
        validate_scan_target("bad-lab.example", allow_authorized_lab=True)
    with pytest.raises(ValidationError):
        validate_scan_target("0.0.0.0", allow_authorized_lab=True)


def test_is_ipv6_target() -> None:
    """is_ipv6_target should distinguish IPv6 addresses/CIDRs from IPv4/hostnames."""
    assert is_ipv6_target("::1") is True
    assert is_ipv6_target("fd00::/64") is True
    assert is_ipv6_target("127.0.0.1") is False
    assert is_ipv6_target("localhost") is False
