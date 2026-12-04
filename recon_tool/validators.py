"""Input validation helpers for targets, ports, and authorized scan scope."""

from __future__ import annotations

import ipaddress
import re
import socket

_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MIN_PORT = 1
_MAX_PORT = 65535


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


def resolve_hostname(hostname: str) -> list[str]:
    """Resolve *hostname* to deduplicated IPv4 and IPv6 address strings.

    Args:
        hostname: Syntactically valid hostname to resolve via system DNS.

    Returns:
        Ordered list of unique IPv4 and IPv6 address strings.

    Raises:
        ValidationError: If DNS resolution fails or returns no IP addresses.
    """
    try:
        records = socket.getaddrinfo(hostname, None)
    except socket.gaierror as exc:
        raise ValidationError(
            f"Could not resolve hostname '{hostname}': {exc}"
        ) from exc

    resolved: list[str] = []
    seen: set[str] = set()
    for family, _, _, _, sockaddr in records:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        raw_ip = str(sockaddr[0])
        if raw_ip not in seen:
            seen.add(raw_ip)
            resolved.append(raw_ip)

    if not resolved:
        raise ValidationError(
            f"Hostname '{hostname}' did not resolve to any IPv4 or IPv6 addresses."
        )

    return resolved


def _validate_resolved_ip(
    ip_str: str,
    *,
    source_label: str,
    allow_authorized_lab: bool,
) -> str:
    """Validate a single resolved IP address against permitted scan scope."""
    try:
        address = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        raise ValidationError(
            f"Resolved invalid IP address '{ip_str}' for '{source_label}'."
        ) from exc

    if address.is_unspecified or address.is_multicast:
        raise ValidationError(
            f"Resolved IP '{ip_str}' for '{source_label}' is unspecified or multicast, "
            "which is never permitted for scanning."
        )

    if _is_safe_ip(address) or allow_authorized_lab:
        return ip_str

    raise ValidationError(
        f"Resolved IP '{ip_str}' for '{source_label}' is outside loopback/private scope. "
        "All resolved IPv4 and IPv6 addresses must be loopback or private unless "
        "--authorized-lab is explicitly provided for an authorized lab system."
    )


def resolve_scan_targets(
    target: str,
    *,
    allow_authorized_lab: bool = False,
) -> list[str]:
    """Validate *target* and return exact IP/CIDR targets safe for Nmap scanning.

    Hostnames are resolved to IPv4 and IPv6 addresses before scanning, and every
    resolved IP is checked against the permitted scope. Returning the resolved
    IP list ensures Nmap scans those exact validated addresses rather than
    performing a second DNS lookup.

    Args:
        target: Raw target IP, CIDR range, or hostname.
        allow_authorized_lab: Explicitly permits non-private/public IP addresses
            for authorized lab targets only. Never permits unspecified or
            multicast addresses. Use with caution.

    Returns:
        List containing the validated CIDR/IP literal or all validated resolved
        IPv4/IPv6 addresses for a hostname.

    Raises:
        ValidationError: If the target is malformed, unresolvable, or resolves
            to any address outside permitted scope.
    """
    cleaned = validate_target(target)

    if "/" in cleaned:
        network = ipaddress.ip_network(cleaned, strict=False)
        if _is_safe_ip(network.network_address) and _is_safe_ip(network.broadcast_address):
            return [cleaned]
        if allow_authorized_lab and not network.is_unspecified and not network.is_multicast:
            return [cleaned]
        raise ValidationError(
            f"Target network '{cleaned}' is outside private/loopback scope. "
            "Public or non-private CIDR ranges require explicit --authorized-lab confirmation."
        )

    try:
        address = ipaddress.ip_address(cleaned)
    except ValueError:
        address = None

    if address is not None:
        return [
            _validate_resolved_ip(
                cleaned,
                source_label=cleaned,
                allow_authorized_lab=allow_authorized_lab,
            )
        ]

    resolved_ips = resolve_hostname(cleaned)
    return [
        _validate_resolved_ip(
            ip_str,
            source_label=cleaned,
            allow_authorized_lab=allow_authorized_lab,
        )
        for ip_str in resolved_ips
    ]


def validate_scan_target(target: str, *, allow_authorized_lab: bool = False) -> str:
    """Validate that *target* is safe and authorized for active scanning.

    Hostnames are resolved via DNS and every resolved IPv4 and IPv6 address is
    checked against the permitted scope; hostname suffixes alone never authorize
    a scan.

    Args:
        target: Raw target string provided by the user.
        allow_authorized_lab: Explicitly permits non-private/public IP addresses
            for authorized lab targets only. Use with caution.

    Returns:
        Normalized target string.

    Raises:
        ValidationError: If the target is malformed, unresolvable, or resolves
            to any address outside permitted scope.
    """
    cleaned = validate_target(target)
    resolve_scan_targets(cleaned, allow_authorized_lab=allow_authorized_lab)
    return cleaned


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
