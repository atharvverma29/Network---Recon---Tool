# Network Reconnaissance and Reporting Tool

A clean, modular Python CLI tool for network reconnaissance and reporting.

## Project Status

**Milestone 1 complete:** Project structure, CLI entry point, input validation, and `pytest` unit tests are in place. Nmap scanning integration will be added in Milestone 2.

## Current Features

- **Modular CLI entry point** (`main.py` -> `recon_tool/cli.py`)
- **Help & version commands:**
  - `help` / `--help` (`-h`) to display usage and available commands
  - `version` / `--version` (`-v`) to check the installed tool version
- **Input validation (`validate`):**
  - Validates IPv4 addresses, IPv6 addresses, CIDR network ranges, and hostnames
  - Validates single ports, comma-separated ports, and inclusive port ranges (`1-65535`)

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
│   └── validators.py
└── tests/
    ├── __init__.py
    ├── test_cli.py
    └── test_validators.py
```

## Requirements

- Python **3.11+**

## Installation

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

   On macOS/Linux:

   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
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

## Usage

Display help:

```powershell
python main.py --help
python main.py help
```

Check tool version:

```powershell
python main.py --version
python main.py version
```

Validate a target and port specification:

```powershell
python main.py validate --target 192.168.1.0/24 --ports 22,80-443
```

## Running Tests

Make sure development dependencies are installed (`pip install -r requirements-dev.txt`), then run:

```powershell
python -m pytest
```
