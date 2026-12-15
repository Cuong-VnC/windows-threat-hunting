# Windows Threat Hunting & Incident Investigation

[![Verify lab](https://github.com/Cuong-VnC/windows-threat-hunting/actions/workflows/verify.yml/badge.svg)](https://github.com/Cuong-VnC/windows-threat-hunting/actions/workflows/verify.yml)

An offline Windows log investigation lab using Chainsaw, Sigma, Python and Streamlit.
The MVP covers five scenarios with five detection rules, UTC timelines and
JSON/CSV/SQLite exports. Designed for a SOC Analyst Intern portfolio.

![Synthetic demo](screenshots/31-mvp-dashboard-alerts.jpg)

## Architecture

```mermaid
flowchart LR
  A[EVTX or Windows-event JSON] --> B[Chainsaw dump/hunt]
  R[5 Sigma rules + mappings] --> B
  B --> C[Python: UTC + evidence IDs]
  C --> D[JSON / CSV / SQLite + manifest]
  D --> E[Streamlit filters / timeline / evidence]
  E --> F[alerts.json to Project 2]
  H[Hayabusa] -. timeline cross-check .-> C
```

Requires Windows x64, Python 3.11 and Git. Chainsaw 2.18.1 runs detections;
Hayabusa 4.5.2 provides a second timeline view. Dependency versions, download URLs
and asset hashes are pinned in `requirements.txt` and `config/assets.lock.json`.

## Quick start

From the repository root in PowerShell:

```powershell
.\scripts\bootstrap.ps1
.\.venv\Scripts\python.exe -m wth demo
.\scripts\dashboard.ps1
```

Open http://127.0.0.1:8501. Select a run, filter the records, inspect evidence and
export the results. Downloads contain the full run, regardless of the view's filters.
The demo uses eight synthetic records and produces five alerts. Setup needs internet;
installed tools then work offline. No VM, API key or cloud account is required.

## Analyze and verify

```powershell
.\.venv\Scripts\python.exe -m wth run '.\data\raw\evtx-attack-samples\DE_1102_security_log_cleared.evtx'
.\.venv\Scripts\python.exe -m wth validate '.\data\samples\alerts.example.json'
.\.venv\Scripts\python.exe scripts/validate_portfolio.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
```

Each run creates a directory under `reports/runs/`. JSON input must be an array of
Windows events. Use `--synthetic` for modified test data; fixture metadata also sets
this flag automatically. Input limits are 20 MiB in the dashboard and 100 MiB in the CLI.

## Results

Local verification on 2026-12-15:

| Scenario | Events | Alerts | Report |
| --- | ---: | ---: | --- |
| Security log clear | 112 | 1 | [CASE-001](reports/case-001-security-log-clearing.md) |
| Hidden SYSTEM tasklist task | 2 | 1 | [CASE-002](reports/case-002-scheduled-task.md) |
| Machine-like user-account name | 2 | 2 | [CASE-003](reports/cases-003-005.md#case-003--user-account-with-machine-like-naming) |
| PowerShell minidump/LSASS references | 4 | 1 | [CASE-004](reports/cases-003-005.md#case-004--powershell-script-block-references) |
| Permissive execution-policy registry write | 5 | 1 | [CASE-005](reports/cases-003-005.md#case-005--permissive-powershell-execution-policy-registry-value) |

The five public files contain **125 events and produce 6 alerts**. A separate,
locally collected inventory task produced **1 event and 0 alerts**; its task was
removed and audit state restored. All **49 local tests**, Ruff and five Sigma lint
checks passed. See [testing and reproduction](docs/TESTING.md).

## Limits

Rules are experimental and alerts need analyst review. The sample set does not
measure production precision, recall or false-positive rate. Case 2's literal XML
matching misses an equivalent CDATA form. Case 1's intent remains unresolved;
Case 5 shows a registry setting change, not confirmed persistence.

The app runs on loopback for one trusted analyst. It displays log content without
executing event commands or script blocks. Live monitoring and containment are
outside this project. See the [rule catalog](docs/RULE_CATALOG.md).

## Repository layout

```text
windows-threat-hunting/
├── .github/workflows/verify.yml   # Windows CI
├── .streamlit/config.toml        # Local dashboard settings
├── app/dashboard.py              # Investigation interface
├── config/                       # Asset hashes, mappings and alert schema
├── data/samples/                 # Synthetic events and example alerts
├── docs/                         # Alert format, rules, testing and source credits
├── licenses/                     # Third-party license texts
├── reports/                      # Three investigation reports and their index
├── rules/mvp/                    # Five Sigma rules
├── screenshots/                  # Fifteen selected images and their index
├── scripts/                      # Setup, regeneration and verification
├── src/wth/                      # CLI and analysis pipeline
├── tests/                        # Unit, engine and dashboard tests
├── data/raw/README.md            # Downloaded/private input stays local
├── tools/README.md               # Downloaded binaries stay local
├── .gitattributes                # Stable text endings and binary handling
├── .gitignore                    # Excludes local data and generated files
├── LICENSE
├── NOTICE
├── pyproject.toml                # Package, CLI, pytest and Ruff configuration
└── requirements.txt              # Pinned environment
```

- [Reports](reports/README.md) and [screenshots](screenshots/README.md).
- [Alert format](docs/ALERT_CONTRACT.md), [rule catalog](docs/RULE_CATALOG.md),
  [testing and reproduction](docs/TESTING.md).

`pyproject.toml` defines the package and development tools. `requirements.txt` pins
runtime, build and test dependencies for the verified Windows/Python 3.11 setup.

Raw evidence, downloaded tools and run outputs stay local. Committed JSON examples
use synthetic data. [GitHub CI](https://github.com/Cuong-VnC/windows-threat-hunting/actions/workflows/verify.yml)
checks each push. The private local-capture test skips on runners without that data.

Original contributions use **GPL-3.0-only**. See [LICENSE](LICENSE), [NOTICE](NOTICE)
and [third-party credits](docs/THIRD_PARTY.md) for scope and upstream terms.
