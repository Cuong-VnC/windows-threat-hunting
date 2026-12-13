# Local verification — 2026-12-13

- pytest: **48 passed**, zero failures/skips on this machine; see `pytest.xml`.
- Ruff: all checks passed for src/app/scripts/tests. Sigma lint: **5/5** validated.
- Public original EVTX: **125 records / 6 alerts** across five files.
- Genuine legitimate task: **1 record / 0 alerts**, result 0, expected output exists,
  task removed and previous audit state restored. Private identifiers are omitted.
- Synthetic demonstration: **8 records / 5 alerts**, valid schema, SQLite and evidence links.
- AppTest loads/filters without exceptions. Browser filtering for 4698 shows two
  synthetic records and one alert; UTC chart labels and export controls were checked.
- Hayabusa CASE-002: two events, three rule rows. Record IDs 566836/566840 agree with
  Chainsaw/Event Viewer. Its ISO rendering truncates the seventh fractional digit.

`public-validation.json` records actual source hashes, bounds, counts and evidence
IDs. `pytest.xml` is the generated JUnit result. Full local manifests/results remain
under ignored reports/runs. CI is defined but no remote GitHub execution is claimed.
The public JUnit copy omits only the private machine-hostname attribute; the original
is retained in ignored run outputs. Test outcomes and durations were not changed.
`deliverables.json` records verified video duration and SHA-256 values for the final
MP4 and dashboard screenshots. The restored audit export reports No Auditing,
matching the recorded original state.
The private benign-control test skips on another machine unless explicitly collected.

Controls include missing subject SID, wrong Event ID, ordinary account naming,
different primary group, missing script terms, unrelated registry key/value and four
independent task-content mutations. Equivalent whitespace matches; equivalent CDATA
command text **misses**. A passing test of that known limitation does not establish
format-independent detection. No population FPR, recall or benchmark was measured.
