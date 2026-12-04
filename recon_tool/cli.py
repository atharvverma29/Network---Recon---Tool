"""Command-line interface for the Network Reconnaissance and Reporting Tool."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from recon_tool import APP_NAME, __version__
from recon_tool.scanner import (
    DEFAULT_SCAN_TIMEOUT,
    OutputPathError,
    ScannerError,
    run_nmap_scan,
)
from recon_tool.validators import ValidationError, validate_ports, validate_target


def format_version() -> str:
    """Return the formatted application name and version string."""
    return f"{APP_NAME} v{__version__}"


def build_parser() -> argparse.ArgumentParser:
    """Build and configure the top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="python main.py",
        description="Modular CLI for network reconnaissance and reporting.",
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=format_version(),
        help="Show the tool version and exit.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        title="available commands",
        metavar="<command>",
    )

    subparsers.add_parser(
        "help",
        help="Display this help message and exit.",
        description="Display CLI usage and available commands.",
    )
    subparsers.add_parser(
        "version",
        help="Display the tool version and exit.",
        description="Display the current application version.",
    )

    validate_parser = subparsers.add_parser(
        "validate",
        help="Validate a target host/network and optional port specification.",
        description="Validate scan inputs without running a network scan.",
    )
    validate_parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="Target IPv4/IPv6 address, CIDR range, or hostname.",
    )
    validate_parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Optional ports or ranges (e.g., 80, 22,80,443, 1-1024).",
    )

    scan_parser = subparsers.add_parser(
        "scan",
        help="Run an authorized Nmap scan and save XML output.",
        description=(
            "Execute a safe Nmap scan against a loopback, private, or explicitly "
            "authorized lab target and write XML results to an output file."
        ),
    )
    scan_parser.add_argument(
        "-t",
        "--target",
        required=True,
        help="Authorized target IPv4/IPv6 address, CIDR range, or lab hostname.",
    )
    scan_parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Optional ports or ranges (e.g., 80, 22,80,443, 1-1024).",
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="Output file path where Nmap XML results will be saved.",
    )
    scan_parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_SCAN_TIMEOUT,
        help=f"Maximum scan time in seconds (default: {DEFAULT_SCAN_TIMEOUT}).",
    )
    scan_parser.add_argument(
        "--overwrite",
        action="store_true",
        default=False,
        help="Overwrite the output file if it already exists.",
    )
    scan_parser.add_argument(
        "--authorized-lab",
        action="store_true",
        default=False,
        help=(
            "Explicitly allow resolved non-private/public IP addresses for a "
            "lab target you have permission to test. Use with caution: bypasses "
            "the loopback/private IP restriction (still resolves DNS first and "
            "blocks unspecified/multicast addresses)."
        ),
    )

    return parser


def _handle_validate(args: argparse.Namespace) -> int:
    """Execute the 'validate' subcommand."""
    try:
        target = validate_target(args.target)
        ports = validate_ports(args.ports) if args.ports is not None else None
    except ValidationError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 2

    print(f"Valid target: {target}")
    if ports is not None:
        print(f"Valid ports: {ports}")
    return 0


def _handle_scan(args: argparse.Namespace) -> int:
    """Execute the 'scan' subcommand."""
    try:
        result = run_nmap_scan(
            args.target,
            args.output,
            ports=args.ports,
            timeout=args.timeout,
            overwrite=args.overwrite,
            allow_authorized_lab=args.authorized_lab,
        )
    except ValidationError as exc:
        print(f"Validation error: {exc}", file=sys.stderr)
        return 2
    except OutputPathError as exc:
        print(f"Output error: {exc}", file=sys.stderr)
        return 2
    except ScannerError as exc:
        print(f"Scan error: {exc}", file=sys.stderr)
        return 1

    print(f"Scan completed for target: {result.target}")
    if result.resolved_targets:
        print(f"Validated IP target(s): {', '.join(result.resolved_targets)}")
    if result.ports is not None:
        print(f"Scanned ports: {result.ports}")
    report_paths = result.output_paths or (result.output_path,)
    for report_path in report_paths:
        print(f"XML report saved to: {report_path}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code.

    Args:
        argv: Optional sequence of CLI arguments (defaults to sys.argv[1:]).

    Returns:
        Exit status code (0 for success, 1 for scan failures, 2 for input/output errors).
    """
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.command is None or args.command == "help":
        parser.print_help()
        return 0

    if args.command == "version":
        print(format_version())
        return 0

    if args.command == "validate":
        return _handle_validate(args)

    if args.command == "scan":
        return _handle_scan(args)

    parser.print_help()
    return 0
