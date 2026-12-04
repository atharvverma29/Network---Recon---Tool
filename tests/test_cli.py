"""Tests for the CLI entry point and built-in commands."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from recon_tool import APP_NAME, __version__
from recon_tool.cli import main
from recon_tool.scanner import (
    NmapNotFoundError,
    OutputPathError,
    ScanExecutionError,
    ScanResult,
    ScanTimeoutError,
)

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


def test_cli_help_lists_scan_command(capsys: pytest.CaptureFixture[str]) -> None:
    """Top-level help should document the new scan command."""
    exit_code = main(["help"])
    captured = capsys.readouterr()
    assert exit_code == 0
    assert "scan" in captured.out


def test_cli_scan_success(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """The 'scan' command should report completion when mocked scan succeeds."""
    output_file = tmp_path / "scan.xml"
    captured_kwargs: dict[str, object] = {}

    def fake_run_scan(
        target: str,
        output_path: str | Path,
        **kwargs: object,
    ) -> ScanResult:
        captured_kwargs.update({"target": target, "output_path": output_path, **kwargs})
        return ScanResult(
            target=target,
            ports="22,80",
            output_path=Path(output_path),
            command=["nmap", "-p", "22,80", "-oX", str(output_path), target],
            returncode=0,
            stdout="",
            stderr="",
        )

    monkeypatch.setattr("recon_tool.cli.run_nmap_scan", fake_run_scan)

    exit_code = main(
        [
            "scan",
            "--target",
            "192.168.1.10",
            "--ports",
            "22,80",
            "--output",
            str(output_file),
            "--timeout",
            "120",
            "--overwrite",
        ]
    )
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "Scan completed for target: 192.168.1.10" in captured.out
    assert "Scanned ports: 22,80" in captured.out
    assert f"XML report saved to: {output_file}" in captured.out
    assert captured_kwargs["timeout"] == 120
    assert captured_kwargs["overwrite"] is True
    assert captured_kwargs["allow_authorized_lab"] is False


def test_cli_scan_rejects_public_target(
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Scanning a public IP without authorization should exit with code 2."""
    exit_code = main(["scan", "--target", "8.8.8.8", "--output", str(tmp_path / "out.xml")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "Validation error:" in captured.err


def test_cli_scan_missing_nmap_returns_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Missing Nmap executable should return exit code 1 with installation guidance."""
    monkeypatch.setattr(
        "recon_tool.cli.run_nmap_scan",
        make_raiser(NmapNotFoundError("Nmap executable was not found in PATH.")),
    )
    exit_code = main(["scan", "--target", "127.0.0.1", "--output", str(tmp_path / "out.xml")])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Scan error: Nmap executable was not found" in captured.err


def test_cli_scan_overwrite_error_returns_code_2(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Existing output file without --overwrite should return exit code 2."""
    monkeypatch.setattr(
        "recon_tool.cli.run_nmap_scan",
        make_raiser(OutputPathError("Output file already exists.")),
    )
    exit_code = main(["scan", "--target", "127.0.0.1", "--output", str(tmp_path / "out.xml")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "Output error:" in captured.err


@pytest.mark.parametrize(
    "error",
    [
        ScanTimeoutError("Nmap scan timed out after 30 seconds."),
        ScanExecutionError("Nmap failed with exit code 1."),
    ],
)
def test_cli_scan_runtime_errors_return_code_1(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
    error: Exception,
) -> None:
    """Timeouts and Nmap execution errors should return exit code 1."""
    monkeypatch.setattr("recon_tool.cli.run_nmap_scan", make_raiser(error))
    exit_code = main(["scan", "--target", "127.0.0.1", "--output", str(tmp_path / "out.xml")])
    captured = capsys.readouterr()
    assert exit_code == 1
    assert "Scan error:" in captured.err


def make_raiser(exc: Exception) -> object:
    """Return a callable that raises *exc* regardless of passed arguments."""

    def _raiser(*_: object, **__: object) -> object:
        raise exc

    return _raiser
