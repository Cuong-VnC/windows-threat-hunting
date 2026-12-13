# Windows Threat Hunting & Incident Investigation

An offline Windows EVTX portfolio for a SOC Analyst Intern. **Project 1 MVP is
implemented and locally verified (2026-12-13):** five scoped Sigma rules, five public
log scenarios, UTC timelines, evidence-linked JSON/CSV/SQLite exports and Streamlit.
This is an educational, AI-assisted implementation; alerts require analyst review.

![Synthetic local demo](screenshots/31-mvp-dashboard-alerts.jpg)

## Architecture

```mermaid
flowchart LR
  A[EVTX or Windows-event JSON] --> B[Source hash + Chainsaw dump/hunt]
  R[5 Sigma rules + mappings] --> B
  B --> C[Python: UTC + stable evidence IDs]
  C --> D[JSON / CSV / SQLite + manifest]
  D --> E[Streamlit filter / timeline / evidence]
  E --> F[alerts.json to Project 2]
  H[Hayabusa] -. supporting cross-check .-> C
```

Windows x64, Python 3.11 and Git are sufficient; no VM, agent, cloud account or API
key is needed. Chainsaw 2.18.1 is primary and Hayabusa 4.5.2 supports timeline review.
Python dependencies and third-party URLs/hashes are pinned in the two lock files.

## Install and demonstrate

Run PowerShell from the repository root:

```powershell
.\scripts\bootstrap.ps1
.\.venv\Scripts\python.exe -m wth demo
.\scripts\dashboard.ps1
```

Open http://127.0.0.1:8501. Select a run, filter host/account/Event ID/date/severity,
inspect evidence, then export. Exports contain the **full run**, not only the filtered
view. The original inert demo has eight **synthetic** events and five alerts.
Downloads need internet during setup; analysis then works offline. If scripts are
blocked, use a process-local PowerShell `-ExecutionPolicy Bypass` invocation.

```powershell
.\.venv\Scripts\python.exe -m wth run '.\data\raw\evtx-attack-samples\DE_1102_security_log_cleared.evtx'
.\.venv\Scripts\python.exe -m wth validate '.\data\samples\alerts.example.json'
.\.venv\Scripts\python.exe scripts/validate_portfolio.py
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
```

Each run writes to a new `reports/runs/` directory. Existing output directories are
rejected. JSON input is an array of raw Windows events, not a Chainsaw alert wrapper.
Use `--synthetic` for altered fixtures. Fixture metadata also marks synthetic data
automatically. Dashboard uploads are limited to 20 MiB, CLI inputs to 100 MiB.

## Verified coverage

| Scenario | Public events | MVP alerts | Report |
| --- | ---: | ---: | --- |
| Security log clear | 112 | 1 | [In-depth CASE-001](reports/case-001-security-log-clearing.md) |
| Hidden SYSTEM tasklist task | 2 | 1 | [CASE-002](reports/case-002-scheduled-task.md) |
| Machine-like user-account name | 2 | 2 | [CASES 003–005](reports/cases-003-005.md) |
| PowerShell minidump/LSASS references | 4 | 1 | CASE-004 in the same report |
| Permissive execution-policy registry write | 5 | 1 | CASE-005 in the same report |

Total: **125 public records / 6 alerts**. A separate genuinely collected legitimate
task produced **1 record / 0 alerts**; task deletion and audit restoration were checked.
**48 automated checks passed locally**, including actual Chainsaw controls, evidence
integrity, schema, SQLite and Streamlit. Ruff passed; all five Sigma rules linted.
See [verification](reports/validation/README.md) and [rule limits](docs/RULE_CATALOG.md).
This is not a population precision/recall/FPR measurement. The CASE-002 raw XML
predicate has a documented CDATA-equivalent miss. CASE-001 intent is unresolved;
CASE-005 is a registry configuration scenario, not demonstrated persistence.

## Deliverables

- [Completion checklist](docs/PROJECT1_PROGRESS.md), [alert contract](docs/ALERT_CONTRACT.md).
- [GitHub preparation and publishing guide](docs/GITHUB_RELEASE_VI.md), [release draft](docs/RELEASE_NOTES.md).
- [Three-minute walkthrough](demo/project1-walkthrough.mp4), [demo script](docs/DEMO.md).
- [Screenshot evidence index](screenshots/README.md).
- `src/wth/`: CLI, normalization, IOC leads and evidence exports; `app/`: viewer.
- `rules/mvp/`: five counted rules. Earlier `rules/custom/` exercises are learning history.
- `scripts/build_demo.py` regenerates inert examples; `build_mappings.py` regenerates mappings.
- `.github/workflows/verify.yml`: Windows CI definition, prepared but not remotely run.

Raw logs, private inventory, binaries and run outputs are Git-ignored. Committed
examples/UI demonstrations are synthetic. See [third-party attribution](docs/THIRD_PARTY.md).
Original project contributions use **GPL-3.0-only**; derived mappings and other
third-party material retain their applicable terms. See [LICENSE](LICENSE),
[NOTICE](NOTICE) and [license scope](docs/LICENSING.md).
The repository is prepared locally; no repository has been published.

The app assumes one trusted analyst and binds only to loopback. Event commands,
URLs and script blocks are never executed. No production monitoring or containment
is implemented. Projects 2/3 and the ten-rule stretch goal are outside this MVP.
