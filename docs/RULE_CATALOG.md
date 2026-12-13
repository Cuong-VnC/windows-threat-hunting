# Five scoped MVP detections

Only `rules/mvp/` is counted. The earlier `rules/custom/` teaching exercises are
preserved for learning history and are not additional detections. These are local,
AI-assisted implementations of known behaviors, not claims of novel research.

| Case | Predicate | ATT&CK context | Main benign alternatives / gaps |
| --- | --- | --- | --- |
| 001 | Eventlog 1102 with recorded subject SID | T1685.005 | Authorized maintenance; unattributed clears outside this rule's scope |
| 002 | Security 4698, TaskContent containing SYSTEM SID, hidden=true, cmd.exe, tasklist | T1053.005 | Authorized inventory/response tasks; exact XML text is format-sensitive |
| 003 | Security 4720, SamAccountName ends in `$`, PrimaryGroupId 513 | T1136 | Naming conventions, lab/service-account provisioning; no local/domain subtechnique asserted |
| 004 | PowerShell 4104 containing both MiniDumpWriteDump and lsass | T1059.001 | IR/debugging material, quoted code; no execution or dump-success proof |
| 005 | Sysmon 13 SetValue, PowerShell ExecutionPolicy key, Unrestricted/Bypass | T1112 | Approved policy changes; process-only/session policy changes not covered |

All rules are `experimental`. Event ID, provider and mandatory content/group/key
conditions are exercised through the actual Chainsaw engine with positive and mutated
negative fixtures. Public EVTX regression expectations are 1, 1, 2, 1, 1 alerts.
One genuine visible, limited-user inventory task is an additional legitimate control.
Its audit coverage, successful run, collected 4698, deletion and audit restoration were
verified. It produced zero alerts. This is not an estimate of population FPR.

CASE-002 checks include four independent missing-content cases, 4699 with identical
TaskContent, ordinary unrelated logs and equivalent whitespace layout. An equivalent
CDATA representation of the command is a **known miss**, covered by an explicit
limitation test. Namespace prefixes, case/spacing within elements, alternative command
paths and split script blocks can change coverage. The viewer parses task XML for
inspection, but the Sigma predicate uses raw TaskContent strings. Semantic matching
would require a separately validated normalization strategy; do not present this rule
as format-independent or suitable for unreviewed production deployment.

The original roadmap's T1070.001 reference is historical. The current log-clear rule
uses [T1685.005](https://attack.mitre.org/techniques/T1685/005/). Technique tags are
investigation context and do not establish a completed adversary action.
