\# FIVS — File Integrity Verification System



A Python-based security application that monitors files and directories, verifies file integrity using cryptographic hashing, and detects unauthorized file changes.



\## Overview



FIVS (File Integrity Verification System) is designed to help detect unauthorized modifications, additions, and deletions in monitored directories.



It uses SHA-256 hashing, digital signatures, SQLite-based event logging, and real-time filesystem monitoring to provide file integrity verification.



\## Key Features



\- \*\*File Integrity Scanning:\*\* Recursively scans directories and calculates cryptographic hashes.

\- \*\*Baseline Management:\*\* Creates and stores a trusted reference baseline.

\- \*\*Digital Signature Verification:\*\* Uses cryptographic signatures to verify baseline authenticity.

\- \*\*Change Detection:\*\* Identifies modified, added, and deleted files.

\- \*\*Real-Time Monitoring:\*\* Detects file creation, modification, deletion, and renaming.

\- \*\*Security Event Logging:\*\* Stores monitoring events and scan records in SQLite.

\- \*\*Scan History:\*\* Maintains historical scan records and individual file-level results.

\- \*\*CSV Export:\*\* Allows scan history to be exported for reporting.

\- \*\*Dashboard:\*\* Provides a Streamlit-based interface for monitoring and reviewing security events.



\## Technology Stack



| Component | Technology |

|---|---|

| Programming Language | Python |

| Dashboard | Streamlit |

| File Monitoring | Watchdog |

| Cryptographic Hashing | SHA-256 |

| Digital Signatures | Cryptography |

| Database | SQLite |

| Data Processing | Pandas |

| Automated Testing | Pytest |



\## Project Architecture



```text

FileIntegrityMonitor/

│

├── app.py

├── run\_monitor.py

│

├── core/

│   ├── hashing.py

│   ├── scanner.py

│   ├── baseline.py

│   ├── verifier.py

│   ├── signatures.py

│   └── monitor.py

│

├── database/

│   └── db.py

│

├── data/

│   ├── baseline.json

│   ├── baseline.sig

│   ├── public\_key.pem

│   └── integrity.db

│

├── tests/

│

├── requirements.txt

└── README.md

```



\## Installation and Setup



\### 1. Clone the repository



```bash

git clone YOUR\_REPOSITORY\_URL

cd FileIntegrityMonitor

```



\### 2. Create a virtual environment



```bash

python -m venv .venv

```



\### 3. Activate the environment



Windows PowerShell:



```powershell

.\\.venv\\Scripts\\Activate.ps1

```



\### 4. Install dependencies



```bash

pip install -r requirements.txt

```



\### 5. Launch the dashboard



```bash

streamlit run app.py

```



\## Running Tests



Run the automated test suite:



```bash

python -m pytest -v

```



\## How It Works



1\. Select a directory to monitor.

2\. Create a trusted file integrity baseline.

3\. Calculate and store file hashes.

4\. Sign the baseline using a private cryptographic key.

5\. Verify the baseline signature before integrity verification.

6\. Compare current file hashes against the trusted baseline.

7\. Detect and report file changes.

8\. Monitor filesystem events in real time.

9\. Store scan results and security events in the database.



\## Security Notes



\- Keep the private signing key outside the project repository.

\- Never upload private keys or sensitive credentials to GitHub.

\- The baseline should be protected against unauthorized modification.

\- Real-time monitoring and baseline verification serve different purposes and complement each other.



\## Project Status



Core implementation includes cryptographic hashing, signed baselines, integrity verification, real-time filesystem monitoring, database logging, and a Streamlit dashboard.



Further improvements can include email alerts, configurable monitoring paths, and advanced reporting.



\---



\*\*FIVS — File Integrity Verification System\*\*  

\*Detect. Verify. Protect.\*

