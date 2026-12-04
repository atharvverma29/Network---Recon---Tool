# Network Reconnaissance and Reporting Tool

A clean, modular Python CLI tool for network reconnaissance and reporting.

## Project Status

**Milestone 2 implemented (pending Kali Linux integration verification):** Added Nmap availability detection, safe subprocess XML scanning (`recon_tool/scanner.py`), target authorization checks, the `scan` CLI command, and mocked unit tests. Real Nmap execution has **not** been verified yet and should be tested on Kali Linux. XML parsing, service identification, risk analysis, and HTML reporting belong to upcoming milestones.

## Current Features

- **Modular CLI entry point** (`main.py` -> `recon_tool/cli.py`)
- **Help & version commands:**
  - `help` / `--help` (`-h`) to display usage and available commands
  - `version` / `--version` (`-v`) to check the installed tool version
- **Input validation (`validate`):**
  - Validates IPv4 addresses, IPv6 addresses, CIDR network ranges, and hostnames
  - Validates single ports, comma-separated ports, and inclusive port ranges (`1-65535`)
- **Authorized Nmap XML scanning (`scan`):**
  - Detects whether `nmap` is available in `PATH` and reports a clear error if missing
  - Executes Nmap safely via `subprocess.run` with an argument list (`shell=False`), timeout support, and XML output (`-oX`)
  - Protects existing output files from accidental overwrite unless `--overwrite` is passed
  - Restricts scanning by default to loopback and private IPv4/IPv6 addresses; hostnames are resolved via DNS before scanning, every resolved IP is validated, and Nmap scans only the exact validated IP addresses

## Project Structure

```text
Network---Recon---Tool/
├── .gitignore
├── AGENTS.md
├── main.py
├── README.md
├── requirements.txt
├── requirements-dev.txt
├── recon_tool/
│   ├── __init__.py
│   ├── cli.py
│   ├── scanner.py
│   └── validators.py
└── tests/
    ├── __init__.py
    ├── test_cli.py
    ├── test_scanner.py
    └── test_validators.py
```

## Requirements

- **Python 3.11+**
- **Nmap** installed on the machine executing `scan` (not required on a development machine just to run `help`, `version`, `validate`, or the mocked unit tests; Nmap is **not** a Python pip dependency)

## Installation

### Windows (Development / Unit Testing)

1. Clone the repository and enter the project folder:

   ```powershell
   git clone https://github.com/atharvverma29/Network---Recon---Tool.git
   cd Network---Recon---Tool
   ```

2. Create and activate a virtual environment:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

3. Install dependencies:

   For running the CLI (runtime dependencies only):

   ```powershell
   pip install -r requirements.txt
   ```

   For development and running tests (includes `requirements.txt` and `pytest`):

   ```powershell
   pip install -r requirements-dev.txt
   ```

### Kali Linux (Execution & Integration Testing)

1. Ensure Python 3.11+ and Nmap are installed:

   ```bash
   sudo apt update
   sudo apt install -y python3 python3-venv nmap
   nmap --version
   ```

2. Clone the repository, enter the folder, and set up the virtual environment:

   ```bash
   git clone https://github.com/atharvverma29/Network---Recon---Tool.git
   cd Network---Recon---Tool
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements-dev.txt
   ```

## Usage

Display help:

```bash
python main.py --help
python main.py help
python main.py scan --help
```

Check tool version:

```bash
python main.py --version
python main.py version
```

Validate a target and port specification:

```bash
python main.py validate --target 192.168.1.0/24 --ports 22,80-443
```

Run an authorized Nmap scan and save XML output (requires Nmap on the execution machine):

```bash
# Scan loopback IPv4 on specific ports
python main.py scan --target 127.0.0.1 --ports 22,80,443 --output reports/localhost.xml

# Scan localhost (resolves DNS first and scans only the validated loopback IP addresses)
python main.py scan --target localhost --ports 80 --output reports/local-host.xml

# Scan a private lab VM with a custom timeout and overwrite protection disabled
python main.py scan --target 192.168.56.101 --ports 1-1024 --output reports/lab.xml --timeout 180 --overwrite

# Scan a local lab hostname that resolves to a private IP
python main.py scan --target lab-target.local --ports 22,80 --output reports/lab-local.xml
```

> **Safety Note:** Only scan systems you own or have explicit authorization to test. Public IP addresses and hostnames resolving to any public IP are blocked by default (hostname suffixes like `.lab` or `.local` do not bypass IP validation).
>
> If you have explicit permission to scan an authorized lab target whose resolved IP is outside loopback/private ranges, you can pass `--authorized-lab`. **Use `--authorized-lab` with caution:** it bypasses the private/loopback IP restriction (though DNS is still resolved first and unspecified/multicast addresses remain blocked).

## Running Tests

Unit tests mock Nmap availability and `subprocess.run`, so they pass without Nmap installed. Make sure development dependencies are installed (`pip install -r requirements-dev.txt`), then run:

```bash
python -m pytest -v
```
