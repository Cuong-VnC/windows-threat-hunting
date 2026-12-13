# Project 1 demonstration — 3 minutes

[Open the MP4](../demo/project1-walkthrough.mp4). It is a silent, captioned
**walkthrough assembled from actual UI screenshots**, not a continuous live screen
recording. Every UI frame uses explicitly synthetic inert data. Eight chapters are
22.5 seconds each, total 180 seconds, H.264 1280×720. The build script requires FFmpeg
on PATH and Pillow from the pinned Python environment.

| Time | Demonstration |
| --- | --- |
| 00:00–00:22.5 | Scope, offline use, synthetic-data disclosure |
| 00:22.5–00:45 | Pinned sources and passive Chainsaw workflow |
| 00:45–01:07.5 | Five alerts with evidence/rule context |
| 01:07.5–01:30 | Event ID filter: two task records, one alert |
| 01:30–01:52.5 | UTC timeline and the distinction between ordering and causation |
| 01:52.5–02:15 | Source hash, evidence IDs and raw record inspection |
| 02:15–02:37.5 | Full-run JSON/CSV export, schema and provenance |
| 02:37.5–03:00 | Automated verification, benign control and known XML gap |

To reproduce interactively: bootstrap; `python -m wth demo`; run
`scripts/dashboard.ps1`; select the synthetic run; inspect the four tabs; filter
Event ID 4698; clear the filter; download the complete alerts.json; validate it with
`python -m wth validate <path>`. Actual public-log counts are in reports/validation.
Regenerate the video with `.venv\Scripts\python.exe scripts/build_demo_video.py`.
