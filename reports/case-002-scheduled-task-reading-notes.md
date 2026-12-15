# Case 2: task fields and test notes

Manual inspection and rule exercises from 2026-12-12, updated with the completed
controls. The assessment and local benign test are in
[CASE-002](case-002-scheduled-task.md).

## Source records

- File: `temp_scheduled_task_4698_4699.evtx`.
- SHA-256: `a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70`.
- Provider: Microsoft-Windows-Security-Auditing; channel: Security.
- Host: `WIN-77LTAPHIQ1R.example.corp`.
- Creator: `EXAMPLE\Administrator`, SID `S-1-5-21-1587066498-1489273250-1035260531-500`.
- SubjectLogonId: `0x17e2d2`; TaskName: `\CYAlyNSS`.

| Evidence | Event / Record ID | UTC on 2019-03-19 | Screenshots |
| --- | --- | --- | --- |
| C002-E001 | 4698 / 566836 | 00:02:04.3199452Z | 15–17 |
| C002-E002 | 4699 / 566840 | 00:02:04.3512527Z | 18–20 |

Both records share host, account, session, TaskName and TaskContent. The gap is
31.3075 ms (313075 ticks of 100 ns). It measures audit-event separation, not runtime.
Record IDs are not consecutive; the two-event export does not explain missing records.
The host differs from Case 1, so the cases should not be joined as one incident.

## Reading TaskContent

| Field | Value / meaning |
| --- | --- |
| Principal UserId | S-1-5-18, LocalSystem |
| RunLevel / LogonType | HighestAvailable / InteractiveToken |
| Hidden / Enabled | true / true |
| Trigger | CalendarTrigger, ScheduleByDay, DaysInterval 1 |
| StartBoundary | 2015-07-15T20:35:13.2757294; no timezone offset |
| MultipleInstancesPolicy | IgnoreNew |
| AllowStartOnDemand | true |
| Command | cmd.exe |

The Subject is the creator; Principal is the configured runtime identity. The unusual
LocalSystem/InteractiveToken combination needs context. RunLevel is ignored for
LocalSystem and does not prove privilege escalation. StartBoundary is a schedule
value, not the 2019 creation timestamp; its missing offset should not be assumed UTC.
System Execution PID 452 / ThreadID 2836 describes event logging, not a proven cmd.exe instance.

The stored action decodes to:

```text
cmd.exe /C tasklist > %windir%\Temp\CYAlyNSS.tmp 2>&1
```

This is log evidence. It configures process listing with stdout/stderr redirected to
a temporary file. `%windir%` would be resolved on the source host. Neither record
establishes action execution, output-file creation or retrieval.

## Mapping and detection

The rule UUID is `efb7ec52-b5c3-4c2d-8bb4-4b748d413285`. It requires Event 4698
and all four TaskContent strings: SYSTEM SID, Hidden=true, cmd.exe and tasklist.
The paired 4699 does not match despite identical TaskContent.

The first mapping edit replaced TaskName with TaskContent. Both fields were then
retained, and the controls were repeated. The final EVTX mapping is in
`config/mappings/evtx.yml`; the small original JSON exercise mapping is
`config/sigma-case002-json-tests.yml`.

| Test | Expected / observed alerts | Evidence |
| --- | --- | --- |
| Public task EVTX | 1 / 1 on 566836 | Screenshots 22–23 |
| Log-clear EVTX | 0 / 0 | Screenshot 23 |
| Positive JSON fixture | 1 / 1 | Screenshot 25 |
| Hidden=false fixture with BOM | Parse failure, exit 1 | Screenshot 26; not a negative pass |
| Hidden=false without BOM | 0 / 0, valid `[]`, exit 0 | Screenshot 27 |
| UserId S-1-5-19 | 0 / 0, exit 0 | Screenshot 28 |
| Command notepad.exe | 0 / 0 in saved JSON | Exit pairing cropped in screenshot 29 |
| tasklist replaced with echo LAB_TEST | 0 / 0, exit 0 | Screenshot 29 |
| Equivalent compact XML | 1 / 1, exit 0 | Screenshot 30 |
| Equivalent CDATA command | 0; known miss | Automated limitation test |

Each content mutation starts from the positive fixture and changes one condition.
Inherited timestamps and Record IDs are test data, not extra timeline evidence.

Windows PowerShell 5.1 `Set-Content -Encoding utf8` added `EF-BB-BF`. Chainsaw rejected
that fixture with `expected value at line 1 column 1`; the output was zero bytes.
Writing a separate file with `UTF8Encoding(false)` removed the BOM and the same
negative control then passed. The failed input/output were retained locally.

Removing whitespace between tags preserved the inspected XML content and produced
one match. It does not establish support for all XML forms: the literal rule misses
equivalent CDATA. The final automated suite repeats the controls and includes a
separate local inventory task (one real event, zero alerts). See
[validation](validation/README.md) and [rule limits](../docs/RULE_CATALOG.md).

## References

- [Event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [Event 4699](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4699)
- [StartBoundary](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-startboundary-triggerbasetype-element)
- [Principal.LogonType](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Principal.RunLevel](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-runlevel)
- [PowerShell character encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1)
- [XmlDocument.PreserveWhitespace](https://learn.microsoft.com/en-us/dotnet/api/system.xml.xmldocument.preservewhitespace?view=netframework-4.8.1)
