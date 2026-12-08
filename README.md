# FIVS — File Integrity Verification System

**Detect. Verify. Protect.**

A Python-based File Integrity Monitoring and Verification System designed to detect unauthorized changes in files and directories using cryptographic hashing, digital signatures, and real-time filesystem monitoring.

---

## Overview

FIVS helps identify unauthorized file modifications, additions, and deletions by comparing the current state of monitored directories against a trusted baseline.

It combines cryptographic integrity verification, signed baselines, real-time event monitoring, and centralized logging through an interactive Streamlit dashboard.

## Key Features

| Feature | Description |
|---|---|
| **File Integrity Scanning** | Recursively scans directories and calculates file hashes. |
| **Baseline Management** | Creates and maintains a trusted reference baseline. |
| **Digital Signatures** | Verifies baseline authenticity using cryptographic signatures. |
| **Change Detection** | Identifies modified, added, and deleted files. |
| **Real-Time Monitoring** | Detects file creation, modification, deletion, and renaming. |
| **Security Event Logging** | Stores scan records and filesystem events in SQLite. |
| **Scan History** | Maintains historical scan results. |
| **CSV Export** | Exports scan records for further analysis. |
| **Interactive Dashboard** | Displays integrity status, scan results, and security events. |

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core application development |
| Streamlit | Interactive security dashboard |
| Watchdog | Real-time filesystem monitoring |
| SHA-256 / SHA-512 | Cryptographic hashing |
| Cryptography | Digital signatures and key management |
| SQLite | Persistent event and scan storage |
| Pandas | Data processing and visualization |
| Pytest | Automated testing |

## System Architecture

```text
                 FIVS APPLICATION
                        |
          +-------------+-------------+
          |                           |
     CORE MODULES                 DASHBOARD
          |                           |
   +------+------+             +------+------+
   |      |      |             |      |      |
 Hash  Scanner Baseline      Overview Scanner Alerts
   |      |      |             |      |      |
   +------+------+-------------+------+------+
          |
      VERIFIER
          |
   DIGITAL SIGNATURES
          |
   +------+-------+
   |              |
 SQLite DB    FILE SYSTEM
   |              |
 Scan History  Real-Time
 Event Logs    Monitoring
```

## Project Structure

```text
FileIntegrityVerificationSystem/
│
├── app.py
├── config.py
├── run_monitor.py
│
├── core/
│   ├── hashing.py
│   ├── scanner.py
│   ├── baseline.py
│   ├── verifier.py
│   ├── signatures.py
│   └── monitor.py
│
├── dashboard/
│   ├── overview.py
│   ├── scanner_page.py
│   ├── alerts.py
│   ├── files.py
│   └── reports.py
│
├── database/
│   ├── db.py
│   └── models.py
│
├── reports/
│   └── report_generator.py
│
├── docs/
│   ├── architecture.md
│   ├── test_cases.md
│   └── threat_model.md
│
├── tests/
│   ├── test_baseline.py
│   ├── test_database.py
│   ├── test_hashing.py
│   ├── test_monitor.py
│   ├── test_scanner.py
│   ├── test_signatures.py
│   └── test_verifier.py
│
├── data/
│   └── public_key.pem
│
├── requirements.txt
├── .gitignore
└── README.md
```

*Runtime files such as the local database, generated baseline, and signature are created locally and are excluded from version control.*

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/VaishnaviGupta05/FileIntegrityVerificationSystem.git
cd FileIntegrityVerificationSystem
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

**Windows PowerShell:**

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the application

```bash
streamlit run app.py
```

The Streamlit dashboard will open in your browser.

## Running Automated Tests

Execute the test suite using:

```bash
python -m pytest -v
```

The project currently includes **10 automated test cases** covering baseline management, hashing, scanning, digital signatures, database operations, monitoring, and integrity verification.

## How FIVS Works

1. **Directory Selection:** Select the directory whose integrity needs to be monitored.
2. **Baseline Creation:** Generate a trusted reference baseline containing file integrity information.
3. **Cryptographic Hashing:** Calculate hashes for monitored files.
4. **Baseline Signing:** Sign the baseline using a private cryptographic key.
5. **Signature Verification:** Verify the baseline signature before trusting its contents.
6. **Integrity Verification:** Compare current file hashes against the trusted baseline.
7. **Change Detection:** Identify modified, added, and deleted files.
8. **Real-Time Monitoring:** Track filesystem events using Watchdog.
9. **Event Logging:** Store scan results and monitoring events in SQLite.

## Security Considerations

- The private signing key must remain outside the project repository.
- Never commit private keys, credentials, or sensitive monitoring data to GitHub.
- Baseline signatures help detect unauthorized baseline modifications.
- Baseline verification and real-time monitoring provide complementary security capabilities.
- FIVS is a file integrity monitoring project, not a complete endpoint protection or antivirus solution.

## Future Enhancements

Potential improvements include:

- Email notifications for critical integrity violations.
- Configurable monitoring directories.
- Advanced security analytics and reporting.
- Additional alerting and notification integrations.

## Project Status

**Version 1.0 — Core implementation completed.**

FIVS includes cryptographic hashing, signed baseline verification, file change detection, real-time monitoring, SQLite logging, an interactive dashboard, and automated tests.

---

**FIVS — File Integrity Verification System**

*Detect. Verify. Protect.*
