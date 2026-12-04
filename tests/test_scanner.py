"""Unit tests for Nmap availability detection and mocked scan execution."""

from __future__ import annotations

import socket
import subprocess
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from recon_tool.scanner import (
    DEFAULT_SCAN_TIMEOUT,
    NmapNotFoundError,
    OutputPathError,
    ScanExecutionError,
    ScanTimeoutError,
    build_nmap_command,
    find_nmap_executable,
    is_nmap_available,
    run_nmap_scan,
    validate_output_path,
)
from recon_tool.validators import ValidationError

SAMPLE_NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -p 80 -oX scan.xml 127.0.0.1">
  <host>
    <status state="up" reason="localhost-response"/>
    <address addr="127.0.0.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def test_is_nmap_available_true(monkeypatch: pytest.MonkeyPatch) -> None:
    """is_nmap_available should return True when shutil.which locates nmap."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    assert is_nmap_available() is True


def test_is_nmap_available_false(monkeypatch: pytest.MonkeyPatch) -> None:
    """is_nmap_available should return False when nmap is absent from PATH."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: None)
    assert is_nmap_available() is False


def test_find_nmap_executable_raises_when_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """find_nmap_executable should raise a helpful NmapNotFoundError if missing."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: None)
    with pytest.raises(NmapNotFoundError, match="Install Nmap on the execution machine"):
        find_nmap_executable()


def test_build_nmap_command_ipv4_with_ports(tmp_path: Path) -> None:
    """Command builder should produce a safe argument list without aggressive flags."""
    output_file = tmp_path / "report.xml"
    cmd = build_nmap_command(
        "/usr/bin/nmap",
        "192.168.1.10",
        output_file,
        ports="22,80,443",
    )
    assert cmd == ["/usr/bin/nmap", "-p", "22,80,443", "-oX", str(output_file), "192.168.1.10"]
    assert "-sS" not in cmd
    assert "-A" not in cmd


def test_build_nmap_command_ipv6_adds_dash_6(tmp_path: Path) -> None:
    """IPv6 targets should include the -6 flag."""
    output_file = tmp_path / "ipv6.xml"
    cmd = build_nmap_command("/usr/bin/nmap", "::1", output_file)
    assert cmd == ["/usr/bin/nmap", "-6", "-oX", str(output_file), "::1"]


def test_validate_output_path_rejects_empty() -> None:
    """Empty output path strings should raise OutputPathError."""
    with pytest.raises(OutputPathError, match="cannot be empty"):
        validate_output_path("   ")


def test_validate_output_path_rejects_directory(tmp_path: Path) -> None:
    """Directory paths should be rejected as output files."""
    with pytest.raises(OutputPathError, match="is a directory"):
        validate_output_path(tmp_path)


def test_validate_output_path_blocks_overwrite_by_default(tmp_path: Path) -> None:
    """Existing files must not be overwritten unless overwrite=True."""
    existing = tmp_path / "existing.xml"
    existing.write_text("<old/>", encoding="utf-8")

    with pytest.raises(OutputPathError, match="already exists"):
        validate_output_path(existing, overwrite=False)

    assert validate_output_path(existing, overwrite=True) == existing


def test_run_nmap_scan_success_with_mocked_subprocess(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Successful scan should run subprocess safely with shell=False and save XML."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    output_file = tmp_path / "nested" / "scan.xml"

    def fake_run(
        command: list[str],
        *,
        capture_output: bool,
        text: bool,
        timeout: int,
        check: bool,
        shell: bool,
    ) -> subprocess.CompletedProcess[str]:
        assert isinstance(command, list)
        assert shell is False
        assert capture_output is True
        assert text is True
        assert check is False
        assert timeout == DEFAULT_SCAN_TIMEOUT
        output_file.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
        return subprocess.CompletedProcess(
            args=command,
            returncode=0,
            stdout="Nmap done: 1 IP address (1 host up)\n",
            stderr="",
        )

    mock_run = MagicMock(side_effect=fake_run)
    monkeypatch.setattr("recon_tool.scanner.subprocess.run", mock_run)

    result = run_nmap_scan("127.0.0.1", output_file, ports="80")

    assert result.target == "127.0.0.1"
    assert result.ports == "80"
    assert result.output_path == output_file
    assert result.returncode == 0
    assert result.command == ["/usr/bin/nmap", "-p", "80", "-oX", str(output_file), "127.0.0.1"]
    assert output_file.exists()
    assert "<nmaprun" in output_file.read_text(encoding="utf-8")
    mock_run.assert_called_once()


def test_run_nmap_scan_overwrite_existing_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Existing report should be protected by default and replaced when overwrite=True."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    output_file = tmp_path / "scan.xml"
    output_file.write_text("<previous/>", encoding="utf-8")

    mock_run = MagicMock()
    monkeypatch.setattr("recon_tool.scanner.subprocess.run", mock_run)

    with pytest.raises(OutputPathError, match="already exists"):
        run_nmap_scan("127.0.0.1", output_file, overwrite=False)
    mock_run.assert_not_called()

    def fake_overwrite(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        output_file.write_text(SAMPLE_NMAP_XML, encoding="utf-8")
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    mock_run.side_effect = fake_overwrite
    result = run_nmap_scan("127.0.0.1", output_file, overwrite=True)

    assert result.returncode == 0
    assert "<nmaprun" in output_file.read_text(encoding="utf-8")


def test_run_nmap_scan_missing_nmap_does_not_create_output_dir(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Missing Nmap should raise NmapNotFoundError before creating output directories."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: None)
    output_file = tmp_path / "never_created" / "scan.xml"

    with pytest.raises(NmapNotFoundError):
        run_nmap_scan("127.0.0.1", output_file)

    assert not output_file.parent.exists()


def test_run_nmap_scan_timeout(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """subprocess.TimeoutExpired should be translated into ScanTimeoutError."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")

    def raise_timeout(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd=command, timeout=15)

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", raise_timeout)

    with pytest.raises(ScanTimeoutError, match="timed out after 15 seconds"):
        run_nmap_scan("127.0.0.1", tmp_path / "scan.xml", timeout=15)


def test_run_nmap_scan_nonzero_exit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Non-zero exit status from Nmap should raise ScanExecutionError."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")

    def return_error(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            args=command,
            returncode=1,
            stdout="",
            stderr="Failed to resolve given hostname",
        )

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", return_error)

    with pytest.raises(ScanExecutionError, match="exit code 1: Failed to resolve"):
        run_nmap_scan("127.0.0.1", tmp_path / "scan.xml")


def test_run_nmap_scan_os_error(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Unexpected OSError when launching subprocess should raise ScanExecutionError."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")

    def raise_os_error(*_: object, **__: object) -> subprocess.CompletedProcess[str]:
        raise PermissionError("Permission denied")

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", raise_os_error)

    with pytest.raises(ScanExecutionError, match="Failed to execute Nmap"):
        run_nmap_scan("127.0.0.1", tmp_path / "scan.xml")


def test_run_nmap_scan_rejects_invalid_arguments(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Invalid targets, unauthorized public targets, ports, and timeouts should fail."""
    mock_run = MagicMock()
    monkeypatch.setattr("recon_tool.scanner.subprocess.run", mock_run)

    with pytest.raises(ValidationError):
        run_nmap_scan("8.8.8.8", tmp_path / "scan.xml")

    with pytest.raises(ValidationError):
        run_nmap_scan("127.0.0.1", tmp_path / "scan.xml", ports="99999")

    with pytest.raises(ValidationError, match="positive"):
        run_nmap_scan("127.0.0.1", tmp_path / "scan.xml", timeout=0)

    mock_run.assert_not_called()


def test_build_nmap_command_rejects_mixed_ip_families(tmp_path: Path) -> None:
    """Mixing IPv4 and IPv6 addresses in a single Nmap command must raise ValidationError."""
    with pytest.raises(ValidationError, match="Cannot combine IPv4 and IPv6"):
        build_nmap_command("/usr/bin/nmap", ["127.0.0.1", "::1"], tmp_path / "out.xml")


def test_run_nmap_scan_passes_resolved_ipv4_not_hostname(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Scanner must pass the exact resolved IPv4 address(es) to Nmap, never the hostname."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        lambda host, *_: [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.56.101", 0))],
    )

    recorded_commands: list[list[str]] = []

    def fake_run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        recorded_commands.append(command)
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", fake_run)

    output_file = tmp_path / "lab.xml"
    result = run_nmap_scan("kali-target.lab", output_file, ports="22,80")

    assert result.target == "kali-target.lab"
    assert result.resolved_targets == ("192.168.56.101",)
    assert recorded_commands == [
        ["/usr/bin/nmap", "-p", "22,80", "-oX", str(output_file), "192.168.56.101"]
    ]
    assert "kali-target.lab" not in recorded_commands[0]


def test_run_nmap_scan_passes_resolved_ipv6_with_dash_6(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Hostname resolving to private IPv6 must invoke Nmap with -6 and the resolved IPv6."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        lambda host, *_: [(socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("fd00::10", 0, 0, 0))],
    )

    recorded_commands: list[list[str]] = []

    def fake_run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        recorded_commands.append(command)
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", fake_run)

    output_file = tmp_path / "ipv6.xml"
    result = run_nmap_scan("ipv6-host.local", output_file)

    assert result.resolved_targets == ("fd00::10",)
    assert recorded_commands == [
        ["/usr/bin/nmap", "-6", "-oX", str(output_file), "fd00::10"]
    ]


def test_run_nmap_scan_dualstack_hostname_scans_both_validated_ips(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Dual-stack hostname resolving to safe IPv4 and IPv6 scans each family cleanly."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        lambda host, *_: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 0)),
            (socket.AF_INET6, socket.SOCK_STREAM, 0, "", ("::1", 0, 0, 0)),
        ],
    )

    recorded_commands: list[list[str]] = []

    def fake_run(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        recorded_commands.append(command)
        return subprocess.CompletedProcess(args=command, returncode=0, stdout="", stderr="")

    monkeypatch.setattr("recon_tool.scanner.subprocess.run", fake_run)

    output_file = tmp_path / "localhost.xml"
    ipv6_output = tmp_path / "localhost_ipv6.xml"
    result = run_nmap_scan("localhost", output_file, ports="80")

    assert result.resolved_targets == ("127.0.0.1", "::1")
    assert result.output_paths == (output_file, ipv6_output)
    assert recorded_commands == [
        ["/usr/bin/nmap", "-p", "80", "-oX", str(output_file), "127.0.0.1"],
        ["/usr/bin/nmap", "-6", "-p", "80", "-oX", str(ipv6_output), "::1"],
    ]


def test_run_nmap_scan_blocks_lab_hostname_with_mixed_public_ip_before_nmap(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Hostname resolving to both private and public IPs must never invoke Nmap."""
    monkeypatch.setattr("recon_tool.scanner.shutil.which", lambda _: "/usr/bin/nmap")
    monkeypatch.setattr(
        "recon_tool.validators.socket.getaddrinfo",
        lambda host, *_: [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("192.168.1.10", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("8.8.8.8", 0)),
        ],
    )
    mock_run = MagicMock()
    monkeypatch.setattr("recon_tool.scanner.subprocess.run", mock_run)

    with pytest.raises(ValidationError, match="8.8.8.8"):
        run_nmap_scan("split.lab", tmp_path / "blocked.xml")

    mock_run.assert_not_called()
