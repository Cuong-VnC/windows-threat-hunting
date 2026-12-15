# Screenshots

These 15 images illustrate the app, the two detailed investigations and selected
rule checks. Original filenames and image contents are unchanged.
Historical captures may show practice paths since removed; current rules and
mappings are in `rules/mvp/` and `config/mappings/`.

## Dashboard

Captured on 2026-12-13 using the synthetic `portfolio-demo` input. Later UI wording
may differ. These screenshots illustrate the interface, not a real incident.

| Image | Contents |
| --- | --- |
| [31-mvp-dashboard-alerts.jpg](31-mvp-dashboard-alerts.jpg) | Synthetic dashboard overview: 8 events, 5 alerts, 1 host. |
| [32-mvp-dashboard-timeline.jpg](32-mvp-dashboard-timeline.jpg) | UTC timeline with event and evidence identifiers. |
| [34-mvp-dashboard-export.jpg](34-mvp-dashboard-export.jpg) | Full-run JSON/CSV export controls. |

## Case 1: log clear and related records

Captured on 2026-12-12 from the pinned public log-clear EVTX. Each System/EventData
pair shows different fields of the same selected record.

| Image | Contents |
| --- | --- |
| [01-event-1102-xml-subject.png](01-event-1102-xml-subject.png) | 1102 Subject: recorded account and Logon ID. |
| [02-event-1102-xml-system.png](02-event-1102-xml-system.png) | 1102 System: UTC timestamp, host and Record ID. |
| [05-event-4663-eventdata.png](05-event-4663-eventdata.png) | 4663 EventData: LOCAL SERVICE session and registry-key query. |
| [06-event-4663-record-452922-system.png](06-event-4663-record-452922-system.png) | 4663 System: confirms Record 452922. |
| [07-event-5156-record-452812-system.png](07-event-5156-record-452812-system.png) | 5156 System: confirms Record 452812 and its UTC time. |
| [08-event-5156-record-452812-eventdata.png](08-event-5156-record-452812-eventdata.png) | 5156 EventData: UDP 546/547 and IPv6 addresses, consistent with DHCPv6. |

## Chainsaw mapping check

Supplied during the 2026-12-12 session. These use the upstream SigmaHQ baseline,
credited in NOTICE, rather than the final five-rule pipeline.

| Image | Contents |
| --- | --- |
| [09-chainsaw-hunt-baseline-zero.png](09-chainsaw-hunt-baseline-zero.png) | Upstream log-clear rule with the bundled mapping: zero alerts. |
| [11-chainsaw-clean-positive-control.png](11-chainsaw-clean-positive-control.png) | Same upstream rule after the scoped mapping fix: one alert, exit 0. |

## Case 2: task registration and controls

Supplied during the 2026-12-12 session. The first three images show the public task
sample; image 23 records the scoped rule's positive/negative checks.

| Image | Contents |
| --- | --- |
| [16-case002-task-created-system.png](16-case002-task-created-system.png) | 4698 System: task-creation Record 566836 and UTC time. |
| [17-case002-task-created-actions.png](17-case002-task-created-actions.png) | 4698 TaskContent: hidden SYSTEM settings and cmd.exe/tasklist action. |
| [18-case002-task-deleted-system.png](18-case002-task-deleted-system.png) | 4699 System: deletion Record 566840 and UTC time. |
| [23-case002-basic-controls.png](23-case002-basic-controls.png) | Case 2 scoped-rule controls: one positive, zero negative; both exit 0. |

Source URLs and hashes are in [assets.lock.json](../config/assets.lock.json);
credits and license terms are in [NOTICE](../NOTICE). Counts and record identities
were checked from the source EVTX, not inferred solely from the visible viewport.
