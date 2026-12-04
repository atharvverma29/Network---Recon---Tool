# Network Reconnaissance and Reporting Tool

A modular Python-based command-line tool for controlled network reconnaissance using Nmap. It provides target and port validation, scan execution, authorization checks, timeout handling, and XML output generation.

## Overview

The Network Reconnaissance and Reporting Tool is a Python CLI application designed to simplify basic network reconnaissance in authorized testing environments.

It combines custom input validation with Nmap integration to execute network scans while applying restrictions to target scope by default.

The project focuses on modular architecture, defensive input handling, subprocess execution, and automated testing.

## Features

- **Modular CLI:** Command-based interface built with Python's `argparse`.
- **Target Validation:** Supports IPv4, IPv6, CIDR ranges, and hostnames.
- **Port Validation:** Accepts individual ports, comma-separated ports, and port ranges.
- **Nmap Integration:** Executes Nmap scans through Python subprocess management.
- **Scope Restrictions:** Restricts scanning to loopback and private/local targets by default.
- **Authorized Lab Mode:** Allows explicitly authorized external lab targets through an opt-in flag.
- **DNS Resolution Checks:** Validates resolved hostname addresses before scanning.
- **Timeout Handling:** Configurable maximum scan execution time.
- **XML Output:** Saves Nmap scan results in XML format.
- **Output Protection:** Prevents accidental overwriting of existing reports unless explicitly requested.
- **Automated Testing:** Uses pytest for CLI, validation, and scanner-related tests.

## Technology Stack

| Technology | Purpose |
|---|---|
| Python 3.11+ | Core application |
| Nmap | Network scanning engine |
| argparse | Command-line interface |
| subprocess | External process execution |
| ipaddress | IP and network validation |
| pytest | Automated testing |

## Project Structure

```text
Network---Recon---Tool/
│
├── recon_tool/
│   ├── __init__.py
│   ├── cli.py
│   ├── scanner.py
│   └── validators.py
│
├── tests/
│   ├── __init__.py
│   ├── test_cli.py
│   ├── test_scanner.py
│   └── test_validators.py
│
├── main.py
├── requirements.txt
├── .gitignore
└── README.md
```

## Requirements

- Python 3.11 or newer
- Nmap installed and accessible through the system PATH
- pip (Python package manager)

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/atharvverma29/Network---Recon---Tool.git
cd Network---Recon---Tool
```

### 2. Create a virtual environment

**Windows:**

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

**Linux / Kali Linux / macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Install Nmap

**Kali Linux / Debian-based systems:**

```bash
sudo apt update
sudo apt install nmap
```

**Windows:**

Install Nmap using its official installer and ensure its installation directory is added to PATH.

Verify installation:

```bash
nmap --version
```

## Usage

### Display help

```bash
python main.py --help
```

### Check version

```bash
python main.py --version
```

### Validate a target

```bash
python main.py validate --target 192.168.1.10
```

### Validate a target and port specification

```bash
python main.py validate --target 192.168.1.0/24 --ports 22,80-443
```

### Run a scan against localhost

```bash
python main.py scan --target 127.0.0.1 --ports 22,80,443 --output reports/localhost.xml
```

### Scan a private network

```bash
python main.py scan --target 192.168.1.0/24 --ports 1-1024 --output reports/network.xml
```

### Configure scan timeout

```bash
python main.py scan --target 127.0.0.1 --ports 22,80 --output reports/scan.xml --timeout 120
```

### Overwrite an existing output file

```bash
python main.py scan --target 127.0.0.1 --ports 22,80 --output reports/scan.xml --overwrite
```

### Authorized external lab targets

```bash
python main.py scan --target YOUR_AUTHORIZED_LAB_IP --ports 80,443 --output reports/lab.xml --authorized-lab
```

Only use this option when you have explicit authorization to test the target.

## Running Tests

Run the automated test suite:

```bash
python -m pytest
```

## Security and Responsible Use

This tool is intended for educational purposes, networking experiments, and authorized security testing.

- Scan only systems and networks you own or have explicit permission to assess.
- Target restrictions are enabled by default.
- The authorized-lab option should only be used for legitimate, explicitly authorized assessments.
- Nmap must be installed separately on the machine running the application.

The developer assumes no responsibility for unauthorized use of this software.

## Current Development Status

The project currently includes:

- Modular command-line architecture.
- Input and target validation.
- Nmap scanning integration.
- Controlled scan execution and XML output.
- Automated test coverage.

### Planned Improvements

- XML result parsing and structured scan summaries.
- Human-readable HTML and PDF reporting.
- Service and version enumeration summaries.
- Improved scan configuration and reporting options.

## License

This project is licensed under the MIT License.
See the [LICENSE](LICENSE) file for details.

## Author

**Atharv Verma**

B.Tech CSE | Cybersecurity

- GitHub: [@atharvverma29](https://github.com/atharvverma29)

---

*Built as a cybersecurity learning project focused on Python development, networking, and reconnaissance automation.*
