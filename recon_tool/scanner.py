"""Safe Nmap availability detection and subprocess execution."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from recon_tool.validators import (
    ValidationError,
    is_ipv6_target,
    resolve_scan_targets,
    validate_ports,
)

DEFAULT_SCAN_TIMEOUT: int = 300


class ScannerError(RuntimeError):
    """Base exception for Nmap scanner errors."""


class NmapNotFoundError(ScannerError):
    """Raised when the Nmap executable cannot be found in PATH."""


class OutputPathError(ScannerError):
    """Raised when the output file path is invalid or already exists."""


class ScanTimeoutError(ScannerError):
    """Raised when Nmap execution exceeds the configured timeout."""


class ScanExecutionError(ScannerError):
    """Raised when Nmap exits with an error or fails to execute."""


@dataclass(frozen=True, slots=True)
class ScanResult:
    """Structured result returned after a completed Nmap scan."""

    target: str
    ports: str | None
    output_path: Path
    command: list[str]
    returncode: int
    stdout: str
    stderr: str
    resolved_targets: tuple[str, ...] = ()
    output_paths: tuple[Path, ...] = ()


def is_nmap_available(executable: str = "nmap") -> bool:
    """Return True if *executable* is available in the system PATH."""
    return shutil.which(executable) is not None


def find_nmap_executable(executable: str = "nmap") -> str:
    """Locate the Nmap binary in PATH or raise NmapNotFoundError.

    Args:
        executable: Executable name to search for in PATH.

    Returns:
        Full path to the resolved Nmap executable.

    Raises:
        NmapNotFoundError: If Nmap is not installed or not in PATH.
    """
    resolved = shutil.which(executable)
    if resolved is None:
        raise NmapNotFoundError(
            "Nmap executable was not found in PATH. "
            "Install Nmap on the execution machine (for example, 'sudo apt install nmap' "
            "on Kali Linux) before running scans."
        )
    return resolved


def validate_output_path(
    output_path: str | Path,
    *,
    overwrite: bool = False,
) -> Path:
    """Validate the XML output file path and enforce overwrite protection.

    Args:
        output_path: Destination file path for Nmap XML output.
        overwrite: Whether an existing file may be overwritten.

    Returns:
        Validated Path object for the output file.

    Raises:
        OutputPathError: If the path is empty, points to a directory, or
            already exists when *overwrite* is False.
    """
    raw_value = str(output_path).strip()
    if not raw_value:
        raise OutputPathError("Output file path cannot be empty.")

    path = Path(raw_value)
    if path.exists():
        if path.is_dir():
            raise OutputPathError(f"Output path '{path}' is a directory, not a file.")
        if not overwrite:
            raise OutputPathError(
                f"Output file '{path}' already exists. Use --overwrite to replace it."
            )

    return path


def build_nmap_command(
    nmap_path: str,
    target_or_targets: str | Sequence[str],
    output_path: Path,
    *,
    ports: str | None = None,
) -> list[str]:
    """Build a safe, non-aggressive Nmap command argument list for XML output.

    Args:
        nmap_path: Path to the Nmap binary.
        target_or_targets: Validated IP/CIDR target or sequence of same-family
            validated IP targets.
        output_path: Destination path for Nmap XML output (``-oX``).
        ports: Optional validated port specification (``-p``).

    Returns:
        Argument list suitable for ``subprocess.run(..., shell=False)``.

    Raises:
        ValidationError: If targets are empty or mix IPv4 and IPv6 addresses.
    """
    targets = (
        [target_or_targets]
        if isinstance(target_or_targets, str)
        else list(target_or_targets)
    )
    if not targets:
        raise ValidationError("At least one validated scan target is required.")

    families = {is_ipv6_target(item) for item in targets}
    if len(families) > 1:
        raise ValidationError(
            "Cannot combine IPv4 and IPv6 targets in a single Nmap invocation."
        )

    command: list[str] = [nmap_path]
    if True in families:
        command.append("-6")
    if ports is not None:
        command.extend(["-p", ports])
    command.extend(["-oX", str(output_path), *targets])
    return command


def _execute_nmap_command(
    command: list[str],
    *,
    timeout: int,
) -> subprocess.CompletedProcess[str]:
    """Execute a prepared Nmap argument list safely without shell=True."""
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ScanTimeoutError(
            f"Nmap scan timed out after {timeout} seconds."
        ) from exc
    except FileNotFoundError as exc:
        raise NmapNotFoundError(
            "Nmap executable could not be launched. Ensure Nmap is installed and in PATH."
        ) from exc
    except (OSError, subprocess.SubprocessError) as exc:
        raise ScanExecutionError(f"Failed to execute Nmap: {exc}") from exc

    if completed.returncode != 0:
        details = completed.stderr.strip() or f"exit status {completed.returncode}"
        raise ScanExecutionError(
            f"Nmap failed with exit code {completed.returncode}: {details}"
        )

    return completed


def _derive_ipv6_output_path(primary_output: Path) -> Path:
    """Return a sibling XML output path for dual-stack IPv6 scan results."""
    return primary_output.with_name(f"{primary_output.stem}_ipv6{primary_output.suffix}")


def run_nmap_scan(
    target: str,
    output_path: str | Path,
    *,
    ports: str | None = None,
    timeout: int = DEFAULT_SCAN_TIMEOUT,
    overwrite: bool = False,
    allow_authorized_lab: bool = False,
) -> ScanResult:
    """Validate inputs, resolve hostnames to safe IPs, and run an Nmap XML scan.

    Hostnames are resolved before scanning and Nmap is invoked only with the
    validated IP addresses so Nmap never performs a second DNS lookup.

    Args:
        target: Target IPv4/IPv6 address, CIDR range, or hostname.
        output_path: File path where Nmap XML results will be saved.
        ports: Optional port specification (e.g., '80', '22,80,443', '1-1024').
        timeout: Maximum execution time in seconds (must be positive).
        overwrite: Whether to overwrite *output_path* if it already exists.
        allow_authorized_lab: Explicitly permits non-private/public IP addresses
            for authorized lab targets only. Use with caution.

    Returns:
        ScanResult containing execution metadata and captured output.

    Raises:
        ValidationError: If target, ports, or timeout are invalid or out of scope.
        NmapNotFoundError: If Nmap is not installed on the execution machine.
        OutputPathError: If the output path is invalid or exists without overwrite.
        ScanTimeoutError: If the Nmap process exceeds *timeout*.
        ScanExecutionError: If Nmap fails to launch or exits with non-zero status.
    """
    resolved_targets = resolve_scan_targets(
        target,
        allow_authorized_lab=allow_authorized_lab,
    )
    validated_ports = validate_ports(ports) if ports is not None else None

    if timeout <= 0:
        raise ValidationError("Timeout must be a positive number of seconds.")

    nmap_path = find_nmap_executable()

    ipv4_targets = [item for item in resolved_targets if not is_ipv6_target(item)]
    ipv6_targets = [item for item in resolved_targets if is_ipv6_target(item)]

    primary_output = validate_output_path(output_path, overwrite=overwrite)
    planned_runs: list[tuple[list[str], Path]] = []
    if ipv4_targets and ipv6_targets:
        ipv6_output = validate_output_path(
            _derive_ipv6_output_path(primary_output),
            overwrite=overwrite,
        )
        planned_runs.append((ipv4_targets, primary_output))
        planned_runs.append((ipv6_targets, ipv6_output))
    else:
        planned_runs.append((resolved_targets, primary_output))

    primary_output.parent.mkdir(parents=True, exist_ok=True)

    commands: list[list[str]] = []
    outputs: list[Path] = []
    stdout_parts: list[str] = []
    stderr_parts: list[str] = []
    last_returncode = 0

    for family_targets, family_output in planned_runs:
        command = build_nmap_command(
            nmap_path,
            family_targets,
            family_output,
            ports=validated_ports,
        )
        completed = _execute_nmap_command(command, timeout=timeout)
        commands.append(command)
        outputs.append(family_output)
        if completed.stdout:
            stdout_parts.append(completed.stdout)
        if completed.stderr:
            stderr_parts.append(completed.stderr)
        last_returncode = completed.returncode

    return ScanResult(
        target=target.strip(),
        ports=validated_ports,
        output_path=outputs[0],
        command=commands[0],
        returncode=last_returncode,
        stdout="\n".join(stdout_parts),
        stderr="\n".join(stderr_parts),
        resolved_targets=tuple(resolved_targets),
        output_paths=tuple(outputs),
    )
