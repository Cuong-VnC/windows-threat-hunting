# v0.2.0 — release draft

Five Windows-log scenarios with Sigma detections, UTC timelines, source-linked
evidence and JSON/CSV/SQLite exports. Includes a local Streamlit dashboard, English
case reports, synthetic examples, 36 screenshots and a three-minute walkthrough.

Local verification: 125 public events produce six alerts; one collected inventory
task produces no alert. All 48 tests passed. The private capture is excluded, so
its test skips on machines without it. Results are in reports/validation.

Rules are experimental. The task rule misses an equivalent CDATA form, and the
sample set does not measure production precision, recall or false-positive rate.
Alerts require review; live monitoring and containment are outside this release.

Original contributions use GPL-3.0-only. LICENSE, NOTICE and licenses/ retain the
applicable terms and upstream credits. GitHub CI passed after the initial publication
on 2026-12-15. These notes remain a draft for a future tagged release.
