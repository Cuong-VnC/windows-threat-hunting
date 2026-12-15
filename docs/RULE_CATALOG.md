# Detection rules

The five MVP rules are in `rules/mvp/`. Earlier exercises in `rules/custom/` are
kept as lab notes and do not count as extra detections.

| Case | Match conditions | ATT&CK context | Benign explanations and gaps |
| --- | --- | --- | --- |
| 001 | Eventlog 1102 with a subject SID | T1685.005 | Approved maintenance; records without a SID are outside scope |
| 002 | Security 4698 with SYSTEM SID, Hidden=true, cmd.exe and tasklist in TaskContent | T1053.005 | Authorized inventory tasks; XML formatting can affect matching |
| 003 | Security 4720 with a `$` name suffix and PrimaryGroupId 513 | T1136 | Approved service-account naming or lab provisioning |
| 004 | PowerShell 4104 containing MiniDumpWriteDump and lsass | T1059.001 | Debugging, response tools or quoted code; no proof of a successful dump |
| 005 | Sysmon 13 SetValue of PowerShell ExecutionPolicy to Unrestricted/Bypass | T1112 | Approved policy changes; session-only changes are not covered |

All rules are experimental. Public EVTX tests produce 1, 1, 2, 1 and 1 alerts.
Tests also remove required conditions one at a time and check the result with
Chainsaw. One collected, visible limited-user inventory task produced zero alerts.
These controls do not estimate a population false-positive rate.

## Case 2: XML matching

The rule checks literal TaskContent strings. Four content mutations and a 4699
record with identical TaskContent do not match. Equivalent whitespace layout matches,
but a command expressed with CDATA is missed. Prefixes, spacing within elements and
alternative command paths may also affect coverage.

The viewer parses XML for inspection; it does not normalize it for the Sigma rule.
A semantic matching implementation would need separate validation.

## ATT&CK tags

Tags describe the behavior under investigation, not a confirmed attack. The log-clear
rule uses [T1685.005](https://attack.mitre.org/techniques/T1685/005/); the roadmap's
T1070.001 reference is historical. Case 3 uses T1136 without assuming a local/domain
account subtechnique. Case 5 covers registry configuration, not confirmed persistence.
