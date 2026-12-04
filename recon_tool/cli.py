"""Command-line interface for the Network Reconnaissance and Reporting Tool."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from recon_tool import APP_NAME, __version__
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

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a process exit code.

    Args:
        argv: Optional sequence of CLI arguments (defaults to sys.argv[1:]).

    Returns:
        Exit status code (0 for success, 2 for validation/usage errors).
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

    parser.print_help()
    return 0
