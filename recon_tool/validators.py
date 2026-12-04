"""Input validation helpers for targets, ports, and authorized scan scope."""

from __future__ import annotations

import ipaddress
import re

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MIN_PORT = 1
_MAX_PORT = 65535
_LOOPBACK_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})
_LAB_DOMAIN_SUFFIXES = (".lab", ".local", ".internal", ".home.arpa")


class ValidationError(ValueError):
    """Raised when user-supplied CLI input fails validation."""


def _is_valid_hostname(value: str) -> bool:
    """Return True if *value* is a syntactically valid hostname."""
    if not value or len(value) > 253:
        return False

    labels = value.split(".")
    # Reject purely numeric dotted strings (e.g., malformed IPv4 like 999.999.999.999).
    if all(label.isdigit() for label in labels):
        return False

    return all(_HOSTNAME_LABEL_RE.match(label) is not None for label in labels)


def validate_target(target: str) -> str:
    """Validate a scan target as an IP address, CIDR network, or hostname.

    Args:
        target: Raw target string provided by the user.

    Returns:
        Normalized target string with surrounding whitespace removed.

    Raises:
        ValidationError: If the target is empty, contains whitespace, or is not
            a valid IPv4/IPv6 address, CIDR range, or hostname.
    """
    cleaned = target.strip()
    if not cleaned:
        raise ValidationError("Target cannot be empty.")

    if any(char.isspace() for char in cleaned):
        raise ValidationError("Target must not contain whitespace.")

    if "/" in cleaned:
        try:
            ipaddress.ip_network(cleaned, strict=False)
            return cleaned
        except ValueError as exc:
            raise ValidationError(f"Invalid CIDR network: '{cleaned}'.") from exc

    try:
        ipaddress.ip_address(cleaned)
        return cleaned
    except ValueError:
        pass

    if _is_valid_hostname(cleaned):
        return cleaned

    raise ValidationError(
        f"Invalid target '{cleaned}'. Provide a valid IPv4/IPv6 address, CIDR range, or hostname."
    )


def _is_safe_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if *address* is a loopback or private (non-multicast/unspecified) IP."""
    if address.is_unspecified or address.is_multicast:
        return False
    return address.is_loopback or address.is_private


def is_ipv6_target(target: str) -> bool:
    """Return True if *target* represents an IPv6 address or IPv6 CIDR network."""
    cleaned = target.strip()
    if "/" in cleaned:
        try:
            return isinstance(
                ipaddress.ip_network(cleaned, strict=False),
                ipaddress.IPv6Network,
            )
        except ValueError:
            return False

    try:
        return isinstance(ipaddress.ip_address(cleaned), ipaddress.IPv6Address)
    except ValueError:
        return False


def validate_scan_target(target: str, *, allow_authorized_lab: bool = False) -> str:
    """Validate that *target* is safe and authorized for active scanning.

    By default, only loopback addresses, private IP/CIDR ranges, and reserved
    local/lab hostnames (``.lab``, ``.local``, ``.internal``, ``.home.arpa``)
    are permitted. Public IPs and arbitrary internet hostnames are blocked
    unless *allow_authorized_lab* is explicitly enabled for an authorized lab.

    Args:
        target: Raw target string provided by the user.
        allow_authorized_lab: Whether the caller explicitly confirmed that a
            non-private target is an authorized lab system.

    Returns:
        Normalized target string.

    Raises:
        ValidationError: If the target is malformed or outside authorized scope.
    """
    cleaned = validate_target(target)

    if "/" in cleaned:
        network = ipaddress.ip_network(cleaned, strict=False)
        if _is_safe_ip(network.network_address) and _is_safe_ip(network.broadcast_address):
            return cleaned
        if allow_authorized_lab and not network.is_unspecified and not network.is_multicast:
            return cleaned
        raise ValidationError(
            f"Target network '{cleaned}' is outside private/loopback scope. "
            "Public or non-private CIDR ranges are restricted to authorized lab targets only."
        )

    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        address = None

    if address is not None:
        if _is_safe_ip(address):
            return cleaned
        if allow_authorized_lab and not address.is_unspecified and not address.is_multicast:
            return cleaned
        raise ValidationError(
            f"Target IP '{cleaned}' is not a loopback or private address. "
            "Scanning public or reserved IPs is blocked by default."
        )

    lowered = cleaned.lower()
    if lowered in _LOOPBACK_HOSTNAMES or lowered.endswith(_LAB_DOMAIN_SUFFIXES):
        return cleaned

    if allow_authorized_lab:
        return cleaned

    raise ValidationError(
        f"Target hostname '{cleaned}' is not a loopback or local lab domain "
        "(.lab, .local, .internal, .home.arpa). Pass --authorized-lab only for "
        "explicitly authorized lab targets."
    )


def _parse_port(token: str) -> int:
    """Parse and range-check a single TCP/UDP port number."""
    if not token.isdigit():
        raise ValidationError(f"Invalid port value: '{token}'.")

    port = int(token)
    if not (_MIN_PORT <= port <= _MAX_PORT):
        raise ValidationError(
            f"Port {port} is out of range ({_MIN_PORT}-{_MAX_PORT})."
        )
    return port


def validate_ports(port_spec: str) -> str:
    """Validate a port specification such as '80', '22,80,443', or '1-1024'.

    Args:
        port_spec: Comma-separated ports and/or inclusive port ranges.

    Returns:
        Cleaned port specification string.

    Raises:
        ValidationError: If any port or range is malformed or out of bounds.
    """
    cleaned = port_spec.strip()
    if not cleaned:
        raise ValidationError("Port specification cannot be empty.")

    if any(char.isspace() for char in cleaned):
        raise ValidationError("Port specification must not contain whitespace.")

    segments = cleaned.split(",")
    for segment in segments:
        if not segment:
            raise ValidationError("Port specification contains an empty entry.")

        if "-" in segment:
            parts = segment.split("-")
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValidationError(f"Invalid port range: '{segment}'.")
            start = _parse_port(parts[0])
            end = _parse_port(parts[1])
            if start > end:
                raise ValidationError(
                    f"Invalid port range '{segment}': start port exceeds end port."
                )
        else:
            _parse_port(segment)

    return cleaned
