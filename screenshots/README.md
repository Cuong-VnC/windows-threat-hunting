# Portfolio screenshots

Screenshots are captured at learning milestones and reviewed before publication.
Capture time is not the historical event time. Original EVTX remains the primary evidence.

| File | Milestone | Visible evidence |
| --- | --- | --- |
| `01-event-1102-xml-subject.png` | Open sample EVTX, filter Event 1102, inspect XML | Filter shows one matching event; Computer, Channel, Subject SID/account/domain/Logon ID are visible |
| `02-event-1102-xml-system.png` | Inspect upper XML for the same Event 1102 | Provider, full UTC SystemTime, EventRecordID, Computer and Channel are visible |
| `03-event-4624-no-results.png` | Search for successful-logon events in the same saved log | Filter banner shows Event ID 4624 and zero matching events; file contains 112 total events |
| `04-unfiltered-event-list.png` | Review the unfiltered saved log | 112 total events; visible rows include 4663 at 06:35:15 local time; selected 4663 XML header is visible |
| `05-event-4663-eventdata.png` | Read object-access EventData and compare SubjectLogonId | LOCAL SERVICE, Logon ID 0x3e5, registry Lsa key, Handle 0x420, AccessMask 0x1 and svchost.exe; selected record subsequently confirmed as 452922 using image 06 and matching source EVTX fields |
| `06-event-4663-record-452922-system.png` | Confirm the identity of the selected 4663 | RecordID 452922, UTC 2019-03-19T23:35:15.3654773Z, Computer PC01.example.corp and Security channel |
| `07-event-5156-record-452812-system.png` | Confirm the identity of the sole 5156 | RecordID 452812, UTC 2019-03-19T23:35:08.7860165Z, Computer PC01.example.corp and Security channel |
| `08-event-5156-record-452812-eventdata.png` | Read network EventData | Application svchost.exe, PID 812, Direction token, IPv6 source/destination, UDP ports 546/547, protocol 17 and filter/layer fields |
| `09-chainsaw-hunt-baseline-zero.png` | Learner's first Sigma hunt with bundled mapping | User-supplied terminal screenshot: lint 1/1, one loaded rule, one EVTX artefact and zero detections on zero documents |
| `10-chainsaw-corrected-mapping-diff.png` | Learner corrected the mapping block | User-supplied screenshot of Notepad and diff showing the intended security filter change; earlier hunt output is also visible but is not evidence of a new run with this saved configuration |
| `11-chainsaw-clean-positive-control.png` | Positive control after correcting mapping scope | User-supplied screenshot: clean run 20261212-205854 loads one rule and one EVTX, reports one detection on one document and exit code 0 |
| `12-chainsaw-negative-control.png` | Rule-specific negative control | User-supplied screenshot: search finds one 4698; log-clear Sigma hunt reports zero detections, exit code 0 and JSON [] |
| `13-learning-rule-lint.png` | Load the learner's practice rule | User-supplied screenshot: lint --kind sigma validates 1/1 for rules/custom/win_security_log_cleared_lab.yml |
| `14-learning-rule-controls.png` | Check practice-rule outputs | User-supplied screenshot: negative hunt has zero detections and exit code 0; positive JSON inspection shows the learning rule's name, ID and RecordID 452811 |
| `15-case002-task-created-eventdata.png` | CASE-002, inspect task creator and definition | User-supplied Event Viewer screenshot: 4698 Subject, TaskName, trigger, principal and settings; Actions are below the viewport |
| `16-case002-task-created-system.png` | CASE-002, confirm source event identity | User-supplied screenshot: 4698, RecordID 566836, UTC 2019-03-19T00:02:04.3199452Z, host WIN-77LTAPHIQ1R.example.corp |
| `17-case002-task-created-actions.png` | CASE-002, inspect recorded task action | User-supplied screenshot: 4698 TaskContent, cmd.exe action and tasklist arguments with XML-escaped output redirection; task settings and configured LocalSystem principal remain visible |
| `18-case002-task-deleted-system.png` | CASE-002, identify deletion event | User-supplied screenshot: 4699, RecordID 566840, UTC 2019-03-19T00:02:04.3512527Z and same host as 4698 |
| `19-case002-task-deleted-eventdata.png` | CASE-002, correlate task/account/session | User-supplied screenshot: deleted TaskName CYAlyNSS, EXAMPLE Administrator, SubjectLogonId 0x17e2d2, configured principal and settings |
| `20-case002-task-deleted-actions.png` | CASE-002, inspect deleted task definition | User-supplied screenshot: same cmd.exe/tasklist action and temporary output path in 4699 TaskContent |
| `21-case002-taskcontent-rule-lint.png` | CASE-002, lint the TaskContent rule | User-supplied screenshot: Chainsaw validates 1/1 for win_task_hidden_system_tasklist.yml; task definition text is also visible |
| `22-case002-taskcontent-positive-hunt.png` | CASE-002, first positive hunt | User-supplied screenshot: one detection, exit code 0, correct rule ID, EventID 4698 and RecordID 566836; mapping snapshot at this run had TaskContent but lacked TaskName |
| `23-case002-basic-controls.png` | CASE-002, controls after retaining both fields | User-supplied screenshot: task sample has one detection, log-clearing sample has zero; both exit codes 0 and negative JSON [] |
| `24-case002-hidden-false-fixture.png` | CASE-002, prepare a single-change near-miss | User-supplied screenshot: derived JSON keeps 4698, contains Hidden false and no longer contains Hidden true; no JSON hunt result is shown |
| `25-case002-json-positive-control.png` | CASE-002, JSON positive control | User-supplied screenshot: one JSON detection, exit code 0, correct rule ID and inherited RecordID 566836 |
| `26-case002-json-bom-parse-error.png` | CASE-002, near-miss input parsing failure | User-supplied screenshot: hidden-false.json fails with expected value at line 1 column 1; exit code 1, so no negative pass is established |
| `27-case002-hidden-false-nobom-pass.png` | CASE-002, Hidden=false near-miss passes after encoding repair | User-supplied screenshot: no-BOM JSON loads successfully, zero detections, exit code 0 and valid JSON [] |
| `28-case002-non-system-pass.png` | CASE-002, UserId near-miss | User-supplied screenshot: non-system.json loads successfully, zero detections, exit code 0 and valid JSON [] |
| `29-case002-command-tasklist-controls.png` | CASE-002, remaining content conditions | User-supplied screenshot: no-tasklist hunt loads JSON, reports zero detections, exit code 0 and []; preceding cropped 0/[] is also visible |
| `30-case002-compact-xml-pass.png` | CASE-002, equivalent compact XML | User-supplied screenshot: compact TaskContent JSON yields one detection, exit code 0, correct rule ID and inherited RecordID 566836 |

CASE-001 primary source: `data/raw/evtx-attack-samples/DE_1102_security_log_cleared.evtx`.
The negative controls and CASE-002 use `data/raw/evtx-attack-samples/temp_scheduled_task_4698_4699.evtx`.
Images 15 through 22 show CASE-002; image 23 includes its positive and cross-case negative controls.
Captured during the 2026-12-12 lab session. Image is an unedited Event Viewer window capture.
Exceptions: images 09 through 30 are user-supplied screenshots, copied without alteration;
they were not captured by assistant UI automation.
Image 01 shows the lower XML section. Image 02 shows the upper XML section and
confirms `2019-03-19T23:35:07.5242021Z` and EventRecordID `452811`.
The screenshot proves inspection of a supplied sample, not execution of an attack.
Image 04 only shows the current viewport. Full Event ID counts and exact time bounds
were independently checked by reading the EVTX with PowerShell Get-WinEvent, not by
inferring them from this screenshot.

## Autonomous MVP verification — 2026-12-13

The following JPEGs were captured by the assistant from the actual local Streamlit
app in the in-app browser, using explicitly synthetic `portfolio-demo` data.
They are original viewport captures, not generated mockups. Responsive UI can hide
columns/controls outside the viewport. Counts were also verified from actual JSON
and automated tests. Original private endpoint evidence is not shown here.

| File | Observed purpose |
| --- | --- |
| `31-mvp-dashboard-alerts.jpg` | Synthetic banner, 8 events / 5 alerts / 1 host |
| `32-mvp-dashboard-timeline.jpg` | UTC timeline table with evidence locators |
| `33-mvp-dashboard-evidence.jpg` | Source hash and original parsed event context |
| `34-mvp-dashboard-export.jpg` | JSON/CSV handoff controls and run provenance |
| `35-mvp-dashboard-filter.jpg` | Event ID filter selected; browser state verified 2 events / 1 alert |
| `36-mvp-dashboard-chart.jpg` | Supplemental event-count chart viewport |

The three-minute MP4 assembles these captures with explanatory captions. It is
a screenshot walkthrough, not a continuous recording or proof of attack execution.
