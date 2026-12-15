# CASE-001: Security log clearing

**Assessment:** the Security log was cleared; authorization and intent remain unknown.
This case uses a public EVTX sample inspected in Event Viewer on 2026-12-12 and
verified with the pipeline on 2026-12-13.

## Source and scope

| Item | Value |
| --- | --- |
| File | `DE_1102_security_log_cleared.evtx` |
| Host / channel | `PC01.example.corp` / Security |
| SHA-256 | `a0615707b547a2ac254688fd725c3c590f62440fc9b7947c2843dd40498a39e8` |
| Inventory | 112 events: 1102 × 1, 5156 × 1, 4663 × 110 |
| First UTC | `2019-03-19T23:35:07.5242021Z` |
| Last UTC | `2019-03-19T23:35:15.3654773Z` |
| Coverage | About 7.84 seconds; no 4624 or 4688 in this file |

The dataset revision and download URL are pinned in
[assets.lock.json](../config/assets.lock.json), asset `sample-log-cleared`.
The source was checked with Get-WinEvent and original XML. The timeline below
examines three selected records, rather than treating all 112 as individually reviewed.

## Timeline and evidence

All times are UTC on 2019-03-19. The case labels below refer to this source hash;
Record IDs alone are not globally unique.

| Time | Event / Record ID | Observation | Evidence / screenshots |
| --- | --- | --- | --- |
| 23:35:07.5242021 | 1102 / 452811 | Security log cleared; EXAMPLE\user01; Logon ID 0x17dad | C001-E001 / 01–02 |
| 23:35:08.7860165 | 5156 / 452812 | Allowed outbound UDP; svchost.exe PID 812; source port 546 to ff02::1:2 port 547 | C001-E002 / 07–08 |
| 23:35:15.3654773 | 4663 / 452922 | Lsa registry-key query; LOCAL SERVICE; Logon ID 0x3e5; PID 1448 | C001-E003 / 05–06 |

C001-Q001 records the zero-result search for 4624 (screenshot 03). Screenshot 04
shows the unfiltered list; complete counts and time bounds came from the EVTX.
See the [image index](../screenshots/README.md) for filenames.

## Findings

### Log clearing

Event 1102 records the clear under `EXAMPLE\user01`, SubjectLogonId `0x17dad`.
This identifies the recorded account context. The file does not identify the human
operator, clearing command or approval behind the action. Approved maintenance and
malicious log removal remain possible explanations.

### Network record

Event 5156 records UDP from `[fe80::80ac:4126:fa58:1b81]:546` to `[ff02::1:2]:547`.
Those ports and the link-local multicast destination fit DHCPv6 traffic. Payload and
process-lifetime evidence are absent, so this does not establish a completed exchange
or whether the binary was trusted. It provides no direct evidence of C2 or exfiltration.

Its EventData PID, 812, equals the System Execution PID in 1102. The fields have
different roles: application associated with the connection versus process logging
the audit event. The number is a useful follow-up pivot, but does not attribute the
flow to `EXAMPLE\user01` or establish that it caused the clear.

### Object access

The selected 4663 has ObjectType `Key`, ObjectName
`\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`, and AccessMask `0x1`
(KEY_QUERY_VALUE). It records a registry query, not a write or a credential dump.
Its account is `NT AUTHORITY\LOCAL SERVICE`, Logon ID `0x3e5`, and process is
`svchost.exe` PID `0x5a8` (1448). That differs from both the 1102 session and the
5156 PID. The shared executable name does not make these the same process.

Record 452813 was initially proposed for inspection; the System fields in screenshot
06 identify the record actually selected as **452922**. This report uses 452922.

## Chainsaw validation

The initial search found one 1102, matching Record 452811 and the original UTC time.
The upstream Sigma baseline was **Security Eventlog Cleared**, UUID
`d99b79d2-0a6f-4f46-ad8b-260b6e17f982`, by Florian Roth (Nextron Systems).
Source and DRL-1.1 attribution are in [NOTICE](../NOTICE).

The bundled mapping restricted the Security logsource to
`Microsoft-Windows-Security-Auditing`; the 1102 record uses
`Microsoft-Windows-Eventlog`. The baseline therefore returned zero alerts despite
the confirmed event. The fix retains Security-Auditing and adds an alternative
Eventlog branch limited to Event ID 1102.

An early edit changed the `security-mitigations` block by mistake. It produced a match,
but removed an unrelated precondition. That block was restored, the intended Security
block was corrected, and the clean run was repeated. Screenshots 09–12 document
these checks; the [mapping guide](../docs/CHAINSAW_MAPPING_1102_VI.md) reproduces them.

| Control | Observed result |
| --- | --- |
| Upstream baseline with bundled mapping | 0 alerts |
| Upstream baseline with corrected mapping | 1 alert on 452811; exit 0 |
| Same rule on the two-event task sample | 0 alerts; valid `[]`; exit 0 |
| Log-clear practice rule | Saved outputs: 1 alert on this sample, 0 on task sample |
| Final MVP rule with recorded-subject condition | 1 alert linked to `ev-49fbeeaf91857c684a98c27a` |

The practice rule is a learning exercise, not a sixth MVP detection. Screenshot 14
shows its negative exit code and positive JSON fields; the positive exit code was
not retained in that image. The final pipeline records command exit codes in its
manifest. See [validation results](validation/public-validation.json).

The task sample is a negative control for this rule, not a generally benign dataset.
These checks validate specific matches and exclusions; they do not measure accuracy
across a representative population.

## Disposition and next evidence

The clear is confirmed, but this 7.84-second file cannot explain earlier activity.
Missing 4624 records do not prove that no logon occurred or that a specific logon was
deleted. The available records do not establish one malicious chain.

Request the following to resolve the case:

1. Maintenance/change records for this account, host and time.
2. Earlier or centrally retained Security logs linking session `0x17dad` to its logon,
   source and privileges.
3. Historical process/service telemetry identifying PID 812's lifetime and the
   process responsible for the clearing action.

These sources were not collected in this lab. Current processes on the analysis
machine cannot identify process instances from the 2019 source.

## References

- [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [Event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- [Event 5156](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156)
- [Registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)
- [DHCPv6, RFC 8415 section 7](https://www.rfc-editor.org/rfc/rfc8415.html#section-7)
