"""Input validation helpers for targets and port specifications."""

from __future__ import annotations

import ipaddress
import re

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
