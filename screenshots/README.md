# Screenshot index

## Captures and sources

Images 01–30 are from the public-sample lab on 2026-12-12. Images 01–08 were
captured through UI automation; 09–30 were supplied during the session and kept
unchanged. Case 1 uses the log-clear EVTX; Case 2 uses the task EVTX. Source URLs,
hashes and licenses are in config/assets.lock.json and NOTICE.

Images 31–36 were captured from the local Streamlit app on 2026-12-13 using the
synthetic `portfolio-demo` run. Later copy edits may differ from these screenshots.
The video combines those captures with captions.

Screenshots show the current viewport. Full counts, hashes and field values were
also checked from source records and saved outputs. Images 24–30 include test
fixtures; inherited event IDs/times are not additional real events.

| File | Contents |
| --- | --- |
| `01-event-1102-xml-subject.png` | 1102 Subject fields. |
| `02-event-1102-xml-system.png` | 1102 System: Record 452811 and original UTC. |
| `03-event-4624-no-results.png` | 4624 filter: no results in this file. |
| `04-unfiltered-event-list.png` | Unfiltered event list; full counts checked from EVTX. |
| `05-event-4663-eventdata.png` | 4663 EventData: LOCAL SERVICE, key query. |
| `06-event-4663-record-452922-system.png` | Selected 4663 confirmed as Record 452922. |
| `07-event-5156-record-452812-system.png` | 5156 System: Record 452812. |
| `08-event-5156-record-452812-eventdata.png` | 5156 connection: UDP ports 546/547 and IPv6 addresses. |
| `09-chainsaw-hunt-baseline-zero.png` | Bundled mapping: one loaded rule, zero alerts. |
| `10-chainsaw-corrected-mapping-diff.png` | Corrected Security mapping diff; a new hunt was checked separately. |
| `11-chainsaw-clean-positive-control.png` | Clean positive: one alert, exit 0. |
| `12-chainsaw-negative-control.png` | Rule-specific negative: zero alerts, exit 0, valid []. |
| `13-learning-rule-lint.png` | Practice rule lint: 1/1 validated. |
| `14-learning-rule-controls.png` | Practice rule: positive JSON fields and negative hunt exit 0. |
| `15-case002-task-created-eventdata.png` | 4698 Subject, task name, trigger and settings. |
| `16-case002-task-created-system.png` | 4698 System: Record 566836, original UTC and host. |
| `17-case002-task-created-actions.png` | 4698 TaskContent: cmd.exe/tasklist action. |
| `18-case002-task-deleted-system.png` | 4699 System: Record 566840. |
| `19-case002-task-deleted-eventdata.png` | 4699 Subject and settings match the task. |
| `20-case002-task-deleted-actions.png` | 4699 recorded action matches 4698. |
| `21-case002-taskcontent-rule-lint.png` | TaskContent rule lint: 1/1 validated. |
| `22-case002-taskcontent-positive-hunt.png` | First TaskContent hunt: one correct alert; TaskName mapping was later restored. |
| `23-case002-basic-controls.png` | Corrected mapping controls: one positive, zero negative; both exit 0. |
| `24-case002-hidden-false-fixture.png` | Hidden=false fixture prepared; no hunt result shown. |
| `25-case002-json-positive-control.png` | Positive JSON control: one alert, exit 0. |
| `26-case002-json-bom-parse-error.png` | UTF-8 BOM parse failure, exit 1; not a negative pass. |
| `27-case002-hidden-false-nobom-pass.png` | Hidden=false without BOM: zero alerts, exit 0. |
| `28-case002-non-system-pass.png` | Non-SYSTEM UserId: zero alerts, exit 0. |
| `29-case002-command-tasklist-controls.png` | No-tasklist control: zero alerts, exit 0. Different-command exit pairing is cropped. |
| `30-case002-compact-xml-pass.png` | Equivalent compact XML: one correct alert, exit 0. |
| `31-mvp-dashboard-alerts.jpg` | Synthetic demo: 8 events, 5 alerts, 1 host. |
| `32-mvp-dashboard-timeline.jpg` | UTC timeline and evidence locators. |
| `33-mvp-dashboard-evidence.jpg` | Source hash and parsed record. |
| `34-mvp-dashboard-export.jpg` | JSON/CSV downloads and run metadata. |
| `35-mvp-dashboard-filter.jpg` | Event ID 4698 filter; browser check: 2 records, 1 alert. |
| `36-mvp-dashboard-chart.jpg` | Event-count chart. |
