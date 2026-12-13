# Lab notes 01: reading Security Event 1102

Status: initial manual inspection, not a completed incident investigation.

## Evidence inspected

- Public source file: `data/raw/evtx-attack-samples/DE_1102_security_log_cleared.evtx`.
- Dataset origin, pinned commit and hash: `config/assets.lock.json`.
- Screenshot: `screenshots/01-event-1102-xml-subject.png`.
- Upper XML screenshot: `screenshots/02-event-1102-xml-system.png`.
- Logon search screenshot: `screenshots/03-event-4624-no-results.png`.
- Unfiltered list screenshot: `screenshots/04-unfiltered-event-list.png`.
- Object-access EventData screenshot: `screenshots/05-event-4663-eventdata.png`.
- Selected 4663 identity screenshot: `screenshots/06-event-4663-record-452922-system.png`.
- Network event identity screenshot: `screenshots/07-event-5156-record-452812-system.png`.
- Network EventData screenshot: `screenshots/08-event-5156-record-452812-eventdata.png`.
- Screenshot captured in the 2026-12-12 learning session; this is not the event date.

## Directly visible observations

Event Viewer displays 112 total events and one matching event under the Event ID 1102
filter. The selected event has source label `Eventlog`, level `Information`, and
displayed time `20/3/2019 6:35:07 AM`. The upper XML capture independently confirms
the original UTC timestamp below; the viewer display is consistent with UTC+07:00.

Visible XML fields:

| Field | Value |
| --- | --- |
| Provider | Microsoft-Windows-Eventlog |
| EventID | 1102 |
| SystemTime (original UTC) | 2019-03-19T23:35:07.5242021Z |
| Equivalent UTC+07:00 | 2019-03-20T06:35:07.5242021+07:00 |
| EventRecordID | 452811 |
| Channel | Security |
| Computer | PC01.example.corp |
| Execution ProcessID / ThreadID | 812 / 3916 |
| SubjectUserSid | S-1-5-21-1587066498-1489273250-1035260531-1106 |
| SubjectUserName | user01 |
| SubjectDomainName | EXAMPLE |
| SubjectLogonId | 0x17dad |

Both XML sections have now been captured. Preserve the full original timestamp;
the event date is in 2019 and must not be confused with the 2026 lab capture date.
The fractional seconds are timestamp precision and do not prove clock accuracy.

## Interpretation and limits

Event 1102 records a Security audit log clear. The Subject fields identify the account
context recorded for that action. This does not by itself identify a human operator,
the clearing command, intent, initial access, or whether the action was authorized.
Execution ProcessID must not be treated as the PID of an attacker command.

The learner filtered the same saved log for Event 4624. The captured filter banner
shows Event ID 4624 with zero results, while the file has 112 total events.
No matching successful-logon event was found in this supplied sample under the current
filter. Correlation of 1102 SubjectLogonId `0x17dad` with a 4624 TargetLogonId could
not be completed from this search. This is a dataset limitation, not proof that no
logon occurred, nor proof that a corresponding event was deleted by an attacker.

## Event inventory and time coverage

The learner cleared the filter and sorted the list. Screenshot 04 records the current
viewport; it does not show every record. The assistant independently read the original
EVTX with `Get-WinEvent -Path <sample> -Oldest`, grouped records by Id, and sorted by
TimeCreated to verify the complete inventory and exact UTC bounds. Source was not modified.

| Event ID | Count | General meaning |
| --- | ---: | --- |
| 1102 | 1 | Security audit log cleared |
| 4663 | 110 | An access right was used on an audited object |
| 5156 | 1 | Windows Filtering Platform permitted a connection |
| Total | 112 | |

- Earliest: 2019-03-19T23:35:07.5242021Z; ID 1102; RecordID 452811.
- Latest: 2019-03-19T23:35:15.3654773Z; ID 4663; RecordID 452922.
- Equivalent UTC+07:00 bounds: 2019-03-20 06:35:07.5242021 through 06:35:15.3654773.
- Observed coverage: approximately 7.84 seconds. These are bounds of available evidence,
  not the duration of an incident. No events earlier than the 1102 timestamp are present
  in this file; this alone does not establish why earlier data is absent.

Next guided selection: earliest Event 4663, RecordID 452813,
2019-03-19T23:35:14.6344261Z (06:35:14.6344261 UTC+07:00). This is a manageable example
for reading Subject, Object and Process fields. The assistant checked this record from
the EVTX to identify it; the learner has not yet completed its interpretation.
Temporal proximity and being in the same file do not prove the event caused or was
caused by log clearing. Any session correlation must check actual identities/Logon IDs.

## Reading the displayed Event 4663 EventData

Screenshot 05 shows the following fields:

| Field | Visible value |
| --- | --- |
| SubjectUserSid | S-1-5-19 |
| SubjectUserName | LOCAL SERVICE |
| SubjectDomainName | NT AUTHORITY |
| SubjectLogonId | 0x3e5 |
| ObjectServer | Security |
| ObjectType | Key |
| ObjectName | \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa |
| HandleId | 0x420 |
| AccessList | %%4432 |
| AccessMask | 0x1 |
| ProcessId | 0x5a8 (1448 decimal) |
| ProcessName | C:\Windows\System32\svchost.exe |

Evidence-identity check: the learner reported selecting RecordID 452813, but the
displayed ObjectName and HandleId differ from that record. Earlier read-only extraction
of 452813 showed the FipsAlgorithmPolicy subkey and HandleId 0x468. A read-only
Get-WinEvent search for HandleId 0x420 found multiple matching records; the exact
RecordID of screenshot 05 cannot be established from its visible fields alone.
Do not label screenshot 05 as RecordID 452813. The next step is to inspect its upper XML.

Resolution at the next milestone: the learner scrolled the same selection to System.
Screenshot 06 shows EventRecordID **452922**, SystemTime
**2019-03-19T23:35:15.3654773Z**, Computer **PC01.example.corp**, Channel **Security**,
and Provider **Microsoft-Windows-Security-Auditing**. The previously extracted source
EVTX record 452922 has the same ObjectName, HandleId and LogonId shown in screenshot 05.
The selected event is therefore 452922, not the originally requested 452813.
Its UTC+07:00 time is 2019-03-20T06:35:15.3654773+07:00, approximately 7.84 seconds
after 1102. This resolves the image identity without changing the earlier interpretation
of different account/session contexts.

For ObjectType Key, AccessMask 0x1 is KEY_QUERY_VALUE. This records use of a query
right, not evidence of a Registry write or of credential dumping. AccessList is a
message-resource token; interpret rights with the object type and documented mask.
No queried value data or returned contents are shown in this event.

Comparison: 1102 records EXAMPLE\user01 with SubjectLogonId 0x17dad, while the shown
4663 records NT AUTHORITY\LOCAL SERVICE with SubjectLogonId 0x3e5. These are different
recorded account/session contexts; there is no direct same-LogonId match. This does
not prove or disprove an indirect causal relationship. A familiar process path alone
does not establish that a binary or action is benign.

## Reading Event 5156 and checking relationships

The learner opened the sole Event 5156. Screenshot 07 shows its System section:
RecordID 452812, SystemTime 2019-03-19T23:35:08.7860165Z, Computer PC01.example.corp,
Channel Security, Provider Microsoft-Windows-Security-Auditing.
At the time of capture, EventData was not visible. An attempted UI scroll did not
change the viewport; do not describe image 07 as an EventData screenshot.

At the next milestone the learner scrolled down. Screenshot 08 now captures the complete
EventData block and visually corroborates the source XML fields listed below. Images
07 and 08 cover the System and EventData sections respectively of the sole 5156.

The assistant independently read this one 5156 from the original EVTX with Get-WinEvent
and ToXml. The following values are from the source XML, not the screenshot:

| EventData field | Source value |
| --- | --- |
| ProcessID | 812 (decimal as serialized) |
| Application | \device\harddiskvolume1\windows\system32\svchost.exe |
| Direction | %%14593 (Outbound) |
| SourceAddress | fe80::80ac:4126:fa58:1b81 |
| SourcePort | 546 |
| DestAddress | ff02::1:2 |
| DestPort | 547 |
| Protocol | 17 (UDP) |
| FilterRTID | 65853 |
| LayerName | %%14611 |
| LayerRTID | 50 |
| RemoteUserID | S-1-0-0 |
| RemoteMachineID | S-1-0-0 |

The local event description renders Direction as Outbound. Its later filter/layer
labels appear shifted against the source XML on the viewing machine; retain raw XML
as authoritative and do not infer those later fields from the locally rendered message.
Null remote SID fields do not establish an anonymous remote login.

UDP client port 546, destination server/relay port 547, a link-local source and
link-scoped multicast destination ff02::1:2 are consistent with DHCPv6 client traffic.
This is a protocol-consistent interpretation, not payload verification or proof that
the executable is trusted. The record does not demonstrate a completed DHCP exchange,
data exfiltration or command-and-control traffic.

| Event | RecordID | UTC time on 2019-03-19 | Relevant context |
| --- | --- | --- | --- |
| 1102 | 452811 | 23:35:07.5242021 | EXAMPLE\user01; SubjectLogonId 0x17dad; System Execution PID 812 |
| 5156 | 452812 | 23:35:08.7860165 | EventData PID 812; UDP 546 to ff02::1:2 port 547; no SubjectLogonId in this event |
| Selected 4663 | 452922 | 23:35:15.3654773 | LOCAL SERVICE; SubjectLogonId 0x3e5; EventData PID 0x5a8 = 1448 |

All three records are on the same host. The 5156 follows 1102 by about 1.26 seconds,
and precedes selected 4663 by about 6.58 seconds. Ordering and adjacent record numbers
show chronology in this sample, not causation.

The network process PID 812 numerically matches the System Execution PID of 1102.
These fields describe different roles: the application associated with network traffic
versus the process that logged 1102. This is a possible process-context pivot, not proof
that the network flow performed log clearing or that EXAMPLE\user01 owned that flow.
Process-instance attribution would require appropriate process/service lifetime evidence
on the same host. No process-creation Event 4688 is present in this file.

Selected 4663 has PID 1448, different from 5156 PID 812. Both paths end in svchost.exe,
which does not make them the same process. The native device path in 5156 cannot be
mapped to a drive letter merely by inspecting the analyst's unrelated current computer.
No same-session account link has been established between 5156 and the other records.

Current assessment: Security log clearing warrants investigation; the observed 5156
looks consistent with DHCPv6, and the examined 4663 records a Registry query in a
different account/process context. The available data does not establish one malicious
causal chain. Endpoint context, process/service history and additional logs would be
needed to resolve the clearing action and any indirect relationships.

Protocol reference: [RFC 8415, sections 7.1 and 7.2](https://www.rfc-editor.org/rfc/rfc8415.html#section-7).

## Guided timeline and writing exercise

The screenshot set for the selected three events is complete. The learner's next task
is to write a short assessment in `case-001-security-log-clearing-worksheet.md`.
That worksheet contains a verified, abbreviated timeline and evidence register as
reference; its assessment sections are intentionally left for the learner to complete.
It is not a final analyst-approved report and does not represent all 112 events as
having received individual review.

References: [Registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights),
[Well-known SIDs](https://learn.microsoft.com/en-us/windows/win32/secauthz/well-known-sids).

Reference: [Microsoft Event 1102 documentation](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102).

Additional references: [Event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663),
[Event 5156](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156).
