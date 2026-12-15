# Three-minute demo

[Watch the MP4](../demo/project1-walkthrough.mp4). This silent walkthrough uses actual
UI screenshots with captions and synthetic data. It has eight 22.5-second chapters,
180 seconds total, encoded as H.264 at 1280×720.

| Time | Topic |
| --- | --- |
| 00:00–00:22.5 | Project and synthetic demo |
| 00:22.5–00:45 | Pinned inputs and Chainsaw |
| 00:45–01:07.5 | Alerts and evidence IDs |
| 01:07.5–01:30 | Event ID filter: two task records, one alert |
| 01:30–01:52.5 | UTC timeline |
| 01:52.5–02:15 | Source-record inspection |
| 02:15–02:37.5 | Full-run exports and hashes |
| 02:37.5–03:00 | Tests, benign control and XML limitation |

To try it: bootstrap, run `python -m wth demo`, then `scripts/dashboard.ps1`.
Select the demo run, inspect the four tabs, filter Event ID 4698, clear the filter
and export alerts.json. Validate the file with `python -m wth validate <path>`.

Regenerate the video with `.venv\Scripts\python.exe scripts/build_demo_video.py`.
It requires FFmpeg on PATH and Pillow from the project environment. The screenshots
were captured on 2026-12-13; later wording changes may differ from those captures.
