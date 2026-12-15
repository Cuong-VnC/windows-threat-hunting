# Reading Security Event 1102

Field notes from the 2026-12-12 inspection of the public log-clear sample. The final
assessment is in [CASE-001](case-001-security-log-clearing.md).

## System and Subject

| Field | Value | Reading |
| --- | --- | --- |
| Provider | Microsoft-Windows-Eventlog | Component that emitted the event |
| EventID | 1102 | Security audit log cleared |
| SystemTime | 2019-03-19T23:35:07.5242021Z | Original UTC timestamp |
| UTC+07:00 | 2019-03-20T06:35:07.5242021+07:00 | Same instant in the viewer's local zone |
| EventRecordID | 452811 | Record number in the source channel |
| Channel / Computer | Security / PC01.example.corp | Source log and host |
| Execution ProcessID / ThreadID | 812 / 3916 | Event logging context |
| SubjectUserSid | S-1-5-21-1587066498-1489273250-1035260531-1106 | Recorded account SID |
| SubjectUserName / Domain | user01 / EXAMPLE | Recorded account name |
| SubjectLogonId | 0x17dad | Session ID to correlate with other records |

The trailing `Z` means UTC. Fractional digits describe timestamp precision, not clock
accuracy. The capture date in 2026 is separate from the event date in 2019.

Subject identifies an account context, not a human operator or approval. Execution
ProcessID is not automatically the PID of the command that cleared the log.

## Related records

The file contains 112 events: one 1102, one 5156 and 110 instances of 4663. It spans
about 7.84 seconds and contains no 4624 or 4688. The 4624 search returned zero,
so the 1102 session could not be linked to a logon within this sample.

| Field | Selected 4663 | 5156 |
| --- | --- | --- |
| Record ID | 452922 | 452812 |
| UTC | 23:35:15.3654773Z | 23:35:08.7860165Z |
| Account / Logon ID | LOCAL SERVICE / 0x3e5 | No SubjectLogonId in this event |
| PID | 0x5a8 = 1448 | 812 |
| Process path | C:\Windows\System32\svchost.exe | \device\harddiskvolume1\windows\system32\svchost.exe |
| Operation | Key query, AccessMask 0x1 | Allowed outbound UDP, Protocol 17 |
| Target | \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa | [ff02::1:2]:547 from [fe80::80ac:4126:fa58:1b81]:546 |

The 4663 HandleId is `0x420`; AccessList `%%4432` is a message token. Read access
rights against ObjectType and AccessMask. This query does not reveal returned value
data. The initial selection suggestion, 452813, was corrected to 452922 from the
System XML in screenshot 06.

In 5156, Direction is `%%14593` (Outbound), FilterRTID is 65853, LayerName is
`%%14611`, and LayerRTID is 50. RemoteUserID and RemoteMachineID are `S-1-0-0`;
those fields do not establish an anonymous logon. Locally rendered layer labels
were inconsistent with the source XML, so the XML values were retained.

UDP ports 546/547 and ff02::1:2 fit DHCPv6. PID 812 is also present in 1102's logging
context, but process lifetime evidence is needed to establish a relationship.
The 4663 session differs from 1102. None of these observations alone proves a
malicious chain.

Screenshots 01–08 cover these fields. Counts and bounds were checked from the EVTX,
not inferred from the visible list. Source hash and references are in the final report.
