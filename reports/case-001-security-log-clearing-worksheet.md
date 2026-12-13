# CASE-001: Security Log Clearing - Initial Triage

Status: learning worksheet; analyst assessment pending.
Historical exercise: the reviewed assessment is now saved in
`case-001-security-log-clearing.md`. TODO sections below remain as the original exercise.
This is an assistant-prepared factual reference and writing exercise, not a completed
report authored or approved by the learner.

## Scope and source

- Host: `PC01.example.corp`; channel: Security.
- Source: `data/raw/evtx-attack-samples/DE_1102_security_log_cleared.evtx`.
- Dataset: sbousseaden/EVTX-ATTACK-SAMPLES; commit and source URL in
  `../config/assets.lock.json`, asset `sample-log-cleared`.
- Original file SHA-256: `a0615707b547a2ac254688fd725c3c590f62440fc9b7947c2843dd40498a39e8`.
- Total: 112 events (1102: 1; 5156: 1; 4663: 110).
- Observed UTC bounds: `2019-03-19T23:35:07.5242021Z` through
  `2019-03-19T23:35:15.3654773Z` (about 7.84 seconds).
- Lab screenshot date: 2026-12-12, distinct from the historical event date.
- No code or malicious activity was executed to create these records during this lab.

## Evidence register

Evidence IDs below are local to this case. Identify an event by its source-file hash,
channel, host and record number; EventRecordID alone is not globally unique.

| Evidence ID | Type and locator | Supporting material |
| --- | --- | --- |
| C001-E001 | Event 1102, RecordID 452811 in the source EVTX | Screenshots 01 (Subject) and 02 (System) |
| C001-E002 | Event 5156, RecordID 452812 in the source EVTX | Screenshots 07 (System) and 08 (EventData) |
| C001-E003 | Selected Event 4663, RecordID 452922 in the source EVTX | Screenshots 05 (EventData) and 06 (System) |
| C001-Q001 | Event Viewer search for Event ID 4624 in the same file: zero results | Screenshot 03; search observation, not a raw event |

See `../screenshots/README.md` for exact image filenames. Original EVTX is primary
evidence; screenshots document the viewing/learning steps. Earlier RecordID 452813
was a proposed selection, not the 4663 shown in screenshots 05 and 06.

## Abbreviated timeline

All timestamps are UTC. Rows are in ascending time order and summarize three selected
records, not every event in the source. Delta is measured from C001-E001 and rounded.

| Timestamp UTC | Delta | Event / RecordID | Factual observation | Evidence |
| --- | --- | --- | --- | --- |
| 2019-03-19T23:35:07.5242021Z | 0 s | 1102 / 452811 | Security audit log cleared; Subject EXAMPLE\user01; SubjectLogonId 0x17dad | C001-E001 |
| 2019-03-19T23:35:08.7860165Z | +1.26 s | 5156 / 452812 | Allowed outbound UDP associated with svchost.exe PID 812, source [fe80::80ac:4126:fa58:1b81]:546 to [ff02::1:2]:547 | C001-E002 |
| 2019-03-19T23:35:15.3654773Z | +7.84 s | 4663 / 452922 | Registry Key access on \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa; AccessMask 0x1; NT AUTHORITY\LOCAL SERVICE; SubjectLogonId 0x3e5; svchost.exe PID 0x5a8 (1448) | C001-E003 |

Local time, if needed for display, is UTC+07:00 on 2019-03-20. Keep original UTC strings
in the report. Observation order does not by itself establish causation.

## Writing exercise - complete in your own words

Write 4-6 sentences in Vietnamese first; an English version can follow after review.
Attach the relevant evidence ID to each factual assertion.

### Observed facts

TODO: Describe what happened, where, when and under which recorded account context.
Use C001-E001. Keep the description separate from assumptions about intent.

### Assessment

TODO: Explain which fields in C001-E002 are consistent with DHCPv6 and why C001-E003
does not give a direct same-session match to C001-E001. Discuss the numerical PID 812
match between 5156 EventData and 1102 System Execution without treating it as proof
that one action caused the other. Avoid equating a familiar process name with trust.

### Limitations and disposition

TODO: Explain the short data window, absent 4624 results and missing process-lifetime
context. State whether the available evidence establishes malicious intent. Distinguish
the observed log clear from the unresolved question of authorization.

### Follow-up evidence

TODO: Name two useful additional sources and the specific question each would answer.
Examples to consider: maintenance approval records; earlier/centralized Security logs;
process-creation and service telemetry. Do not claim these sources were collected.

## Reference material

- [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [Event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- [Event 5156](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156)
- [Registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)
- [DHCPv6 constants](https://www.rfc-editor.org/rfc/rfc8415.html#section-7)
