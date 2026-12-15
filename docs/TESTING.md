# Testing and reproduction

After bootstrap, run from the repository root:

```powershell
.\.venv\Scripts\python.exe -m ruff check src app scripts tests
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe scripts/validate_portfolio.py
```

The suite covers five rule positives, negative and near-miss controls, public EVTX,
schema validation, evidence links, SQLite and the dashboard. The local results are
in [reports/validation](../reports/validation/README.md). On GitHub, the private
inventory-capture test skips because its input is not published.

## Regenerate mappings

```powershell
.\.venv\Scripts\python.exe scripts/build_mappings.py
```

This reads the pinned Chainsaw mapping installed by bootstrap and applies the local
Security/1102 filter and field mappings. It writes `config/mappings/evtx.yml` and
`json.yml`. Upstream source and license details are in [NOTICE](../NOTICE).

## Collect a legitimate task control

This optional check creates a visible, on-demand process-inventory task under the
current user with Limited privilege. It requires administrator rights to collect
the Security event and temporarily enable the required audit Success flag.

From an administrator PowerShell at the repo root:

```powershell
.\scripts\collect_benign_task.ps1
```

The script backs up audit policy, creates/runs the task and exports its 4698 record
to `data/raw/benign-task-<UTC>/`. Cleanup removes the task and restores audit Success.
Check `capture.json`, expected output, and the audit before/after files, including
when collection fails. The original local control returned 0 and produced one event
with no alerts. Private captures and process inventories stay outside Git.

Analyze a new capture with its actual directory:

```powershell
.\.venv\Scripts\python.exe -m wth run '.\data\raw\benign-task-<UTC>\admin-visible.evtx'
```

Expect one event and zero alerts. A parse failure is not a negative result. One
visible inventory task does not estimate false-positive rate for other environments,
especially approved tools using hidden SYSTEM tasks. See the
[rule catalog](RULE_CATALOG.md) for coverage gaps.

## Rebuild the video

```powershell
.\.venv\Scripts\python.exe scripts/build_demo_video.py
```

FFmpeg must be on PATH. The 180-second captioned walkthrough uses saved screenshots
from 2026-12-13 and synthetic data; it is not a continuous screen recording.
