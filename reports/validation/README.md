# Validation results

Recorded locally on 2026-12-13:

Rechecked after the 2026-12-15 copy edits: 48 tests, Ruff and all five Sigma lint checks passed.

| Check | Result |
| --- | --- |
| pytest | 48 passed; no failures or skips |
| Ruff | Passed for src/app/scripts/tests |
| Sigma lint | 5/5 rules validated |
| Public EVTX | 125 events, 6 alerts across 5 files |
| Local inventory task | 1 event, 0 alerts; result 0 and expected output |
| Synthetic demo | 8 events, 5 alerts; valid schema, SQLite and evidence links |
| Dashboard | AppTest passed; browser Event ID filter showed 2 records and 1 alert |
| Hayabusa, Case 2 | 2 source events, 3 rule rows; Record IDs match Chainsaw/Event Viewer |

The inventory task was removed and audit state restored to No Auditing. Its capture
stays local. Hayabusa's ISO output drops the seventh fractional digit; the source
XML and Python timeline preserve it.

## Result files

- `public-validation.json`: source hashes, UTC bounds, counts and evidence IDs.
- `pytest.xml`: generated JUnit report with only the private hostname removed.
  Test outcomes and durations are unchanged; the original remains local.
- `deliverables.json`: video duration and media hashes.
- `github-readiness.md`: release preparation and review scope.

Full run manifests and outputs are Git-ignored. GitHub CI passed on 2026-12-15. The
private benign-control test skips on another machine unless its capture is present.

Controls cover missing rule conditions, four task-content mutations and XML layout.
Equivalent whitespace matches; equivalent CDATA is a known miss. These curated
checks do not measure population precision, recall or false-positive rate.
