# Windows Threat Hunting lab v0.2.0 — release draft

First portfolio MVP: five scoped Sigma detections across five Windows-log scenarios,
with passive Chainsaw analysis, UTC normalization, stable evidence IDs, JSON/CSV/
SQLite exports and a local Streamlit investigation dashboard.

Verification: 125 public-source events produce six scoped alerts; an independently
collected legitimate inventory task produces zero alerts. Forty-eight local pytest
checks pass. The actual local results are in reports/validation. The private benign
capture is excluded, so its test skips on other machines without that capture.

Includes English case reports, original inert synthetic demo data, 36 screenshots,
and a three-minute captioned screenshot walkthrough. Original contributions are
GPL-3.0-only; upstream notices/terms remain in LICENSE, NOTICE and licenses/.

Known limits: curated educational samples, no measured production accuracy, exact
TaskContent XML predicate can miss equivalent CDATA, and no incident intent is
automatically confirmed. No live monitoring, reputation API or containment is provided.
CI definition is included; remote execution is pending publication.
