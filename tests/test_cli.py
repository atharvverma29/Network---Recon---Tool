"""Tests for the CLI entry point and built-in commands."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from recon_tool import APP_NAME, __version__
from recon_tool.cli import main

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_cli_no_args_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    """Running without arguments should show help and return exit code 0."""
    exit_code = main([])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "available commands" in captured.out
    assert "validate" in captured.out


def test_cli_help_command(capsys: pytest.CaptureFixture[str]) -> None:
    """The 'help' command should display CLI usage and return 0."""
    exit_code = main(["help"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "usage:" in captured.out
    assert "version" in captured.out


def test_cli_version_command(capsys: pytest.CaptureFixture[str]) -> None:
    """The 'version' command should output the application name and version."""
    exit_code = main(["version"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert APP_NAME in captured.out
    assert __version__ in captured.out


def test_cli_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    """The '--version' flag should exit cleanly with version output."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--version"])
    captured = capsys.readouterr()
    assert exc_info.value.code == 0
    assert __version__ in captured.out


def test_cli_validate_success(capsys: pytest.CaptureFixture[str]) -> None:
    """The 'validate' command should accept valid target and port arguments."""
    exit_code = main(["validate", "--target", "192.168.1.0/24", "--ports", "22,80-443"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Valid target: 192.168.1.0/24" in captured.out
    assert "Valid ports: 22,80-443" in captured.out


def test_cli_validate_rejects_invalid_target(capsys: pytest.CaptureFixture[str]) -> None:
    """Invalid targets should write an error to stderr and return exit code 2."""
    exit_code = main(["validate", "--target", "999.999.999.999"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "Validation error:" in captured.err


def test_cli_validate_rejects_invalid_ports(capsys: pytest.CaptureFixture[str]) -> None:
    """Invalid port ranges should write an error to stderr and return exit code 2."""
    exit_code = main(["validate", "--target", "127.0.0.1", "--ports", "443-80"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "Validation error:" in captured.err


def test_main_entrypoint_subprocess() -> None:
    """Executing main.py directly as a script should succeed for version command."""
    result = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "main.py"), "version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0
    assert __version__ in result.stdout
