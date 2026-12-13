# CASE-002: Scheduled Task Creation and Deletion - Reading Notes

Status: initial manual inspection in progress; no confirmed execution or malicious intent.
Source is a public dataset, not task activity created during this lab session.

## Source and evidence

- Source: `data/raw/evtx-attack-samples/temp_scheduled_task_4698_4699.evtx`.
- SHA-256: `a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70`.
- Provenance and pinned commit: `../config/assets.lock.json`, asset sample-scheduled-task.
- Two events present, one 4698 and one 4699; both have now been inspected manually.
- C002-E001: source Event 4698, RecordID 566836; screenshots 15 (EventData) and 16 (System).
- Screenshot 17: the same 4698 TaskContent action, supplied by the learner after scrolling.
- C002-E002: source Event 4699, RecordID 566840; screenshots 18 (System), 19 (Subject
  and TaskContent settings) and 20 (Actions), supplied by the learner.
- Images were supplied by the learner and preserved without alteration on 2026-12-12.
- Assistant independently checked C002-E001 by Get-WinEvent and ToXml, read-only.

## Event identity

| Field | Value |
| --- | --- |
| Provider | Microsoft-Windows-Security-Auditing |
| EventID / EventRecordID | 4698 / 566836 |
| SystemTime UTC | 2019-03-19T00:02:04.3199452Z |
| Equivalent UTC+07:00 | 2019-03-19T07:02:04.3199452+07:00 |
| Channel | Security |
| Computer | WIN-77LTAPHIQ1R.example.corp |
| System Execution ProcessID / ThreadID | 452 / 2836 |

The host differs from CASE-001's PC01.example.corp. Do not join these cases into one
incident simply because both logs come from the same public dataset or use EXAMPLE.

## Task creator versus configured runtime identity

Visible EventData:

| Field | Value |
| --- | --- |
| SubjectUserSid | S-1-5-21-1587066498-1489273250-1035260531-500 |
| SubjectUserName / SubjectDomainName | Administrator / EXAMPLE |
| SubjectLogonId | 0x17e2d2 |
| TaskName | \CYAlyNSS |

The Subject fields record the account context requesting task creation. They do not
identify the actual human operator or by themselves establish authorization.
Within TaskContent, Principal UserId is S-1-5-18 (Local System), RunLevel is
HighestAvailable, and LogonType is InteractiveToken. This is a recorded task definition,
not proof that it ran successfully as SYSTEM. RunLevel is not evidence of privilege
escalation, and Microsoft documents it as ignored for Local System. The unusual
service identity / InteractiveToken combination needs contextual validation; preserve
the source values rather than silently normalizing the definition to ServiceAccount.

## Trigger and settings visible in screenshot 15

- CalendarTrigger, ScheduleByDay, DaysInterval 1: a daily schedule is configured.
- StartBoundary: `2015-07-15T20:35:13.2757294`, with no Z or explicit UTC offset.
- Trigger Enabled true; overall task Enabled true.
- Hidden true: hidden from the normal Task Scheduler UI unless hidden tasks are shown;
  this does not hide the task from all tools or prove evasion intent.
- MultipleInstancesPolicy IgnoreNew; AllowStartOnDemand true.

StartBoundary is a trigger configuration value, not the creation-event timestamp.
Do not claim task creation in 2015 or convert that offset-free field by assuming UTC.
The 2019 SystemTime is the event's recorded UTC time. A past boundary can reflect a
reused definition; this remains a hypothesis, not a finding about tooling or actor intent.

## Action configured in the task

Screenshot 17 shows Actions Context LocalSystem, Exec Command cmd.exe, and Arguments.
These agree with the source event XML read earlier. TaskContent is XML nested inside
event XML; interpret its text through the XML layers without treating escaped text as
new instructions. The decoded command represented by the stored definition is:

```text
cmd.exe /C tasklist > %windir%\Temp\CYAlyNSS.tmp 2>&1
```

This is evidence text, not a command run during the lab. Command cmd.exe is configured
to run tasklist and exit. Tasklist lists running processes. Standard output is redirected
to the indicated temporary file, and stderr is redirected to the same destination.
The environment variable is resolved on the source endpoint if execution occurs, not
on the analyst's current machine. No file existence, contents, successful execution or
network transfer is established by this definition alone.

The task name and output basename match (CYAlyNSS). SYSTEM runtime configuration,
Hidden true and process listing are useful investigation pivots, but none alone proves
malicious intent. This supports an initial hypothesis of process information collection
via a scheduled task, also possible in legitimate administration. Event 4698 records
task creation; it is not proof of action execution. System Execution PID 452 must not
be labeled the cmd.exe PID without separate process evidence.

## Deletion-event correlation and abbreviated timeline

The learner supplied screenshots 18-20 of Event 4699. Read-only verification of the two
source records confirms matching Computer, TaskName, Subject account and SubjectLogonId.
The TaskContent strings extracted from the two events are identical (case-sensitive
comparison). This supports correlating the creation and deletion of the recorded task
within the observed session; it is not attribution to a human or specific remote tool.

| UTC timestamp on 2019-03-19 | Event / RecordID | Observation | Evidence |
| --- | --- | --- | --- |
| 00:02:04.3199452Z | 4698 / 566836 | Task \CYAlyNSS created on WIN-77LTAPHIQ1R.example.corp; EXAMPLE\Administrator; SubjectLogonId 0x17e2d2 | C002-E001 |
| 00:02:04.3512527Z | 4699 / 566840 | Same task deleted on same host, under the same recorded account and SubjectLogonId; matching TaskContent | C002-E002 |

Timestamp subtraction gives 313075 .NET ticks (100 ns each), or **0.0313075 seconds =
31.3075 milliseconds** between the recorded creation and deletion timestamps. Both are
07:02:04 on the local display, but differ at subsecond precision. This is the recorded
event interval, not command runtime, scheduling latency, or proof of clock accuracy.
RecordIDs are not consecutive; the file is a selected two-event sample and does not
establish what intermediate records contained or why they are absent.

## Provisional interpretation and writing exercise

The recorded task was short-lived and configured to invoke cmd.exe/tasklist, write
output to a temporary file, and use a SYSTEM principal with Hidden true. The same
recorded administrator session appears in creation and deletion. These features warrant
investigation into automated process discovery via a temporary task, while legitimate
administrative tooling remains a possible explanation. No action execution, successful
output creation, data retrieval, persistence achieved, or malicious intent is established
by these two events. Do not name a particular tool merely from the task-name pattern.

Next learner step: write a 3-4 sentence evidence-grounded assessment, then use Chainsaw
to reproduce the 4698/4699 search and later develop a scoped detection hypothesis.
Potential follow-up evidence: TaskScheduler Operational history, process-creation logs
such as Security 4688/Sysmon 1 if collected, file creation/access for the output path,
earlier session logons and approved administrative activity. These sources are proposed
and not present in the two-event file; do not claim they have been collected.

## Chainsaw search cross-check

The learner reported one hit and exit code 0 for each search. The assistant read
`reports/runs/case-002-search-20261212-212024/created-4698.json` and `deleted-4699.json`.
Each contains one event, matching the respective RecordID 566836 / 566840, exact UTC
timestamp, host, TaskName and SubjectLogonId in the manual inspection. Exit codes are
learner-reported; they are not independently established by JSON output alone.

- Created JSON SHA-256: `7220f0edb3ee03ddfe99766216932da93d22f109215947ced3f2627d1907f9e7`.
- Deleted JSON SHA-256: `2241e98a397988e3b2fc70bed5b7c9e85e7e1d8eded801f53b698ebacc78d1f9`.

## Guided TaskContent rule (lint and first positive hunt passed)

Rule ID: `efb7ec52-b5c3-4c2d-8bb4-4b748d413285`.
The learner saved `rules/custom/win_task_hidden_system_tasklist.yml` from the guided
template. The assistant inspected the file and confirmed the selections below.
Screenshot 21 shows Chainsaw lint validating 1/1. Rule SHA-256:
`0f7b344e5ea224d554b7c70f90a11c9690b6e4aed9f3a66f74d80e2f25edb95f`.
Match Security-Auditing Event 4698 whose TaskContent contains all of the observed
SYSTEM UserId, Hidden true, cmd.exe action and tasklist text. This is a scoped,
experimental, assistant-guided rule candidate, not proof of execution, SYSTEM privilege
gain, malicious intent or a specific attack tool. Do not hard-code the sample's task
name, account, hostname, RecordID or exact timestamp.

EventID 4698 is essential: 4699 contains the same TaskContent, but the rule is intended
for creation, not deletion. Literal XML fragments are format-sensitive; this first
version can miss equivalent XML with different spacing, namespaces or command paths,
and text co-occurrence is not structural XML parsing. Authorized administrative inventory
is a possible false positive. Broader and near-miss tests are still required.

The checked `config/sigma-event-logs-case001.yml` maps TaskName but has no explicit
TaskContent field mapping. Before hunting this rule, prepare a separate CASE-002 mapping
derived from the corrected CASE-001 mapping and add TaskContent -> Event.EventData.TaskContent
under the Sigma group's fields. Keep the CASE-001 mapping unchanged. The next learner
exercise is to copy the corrected mapping to config/sigma-event-logs-case002.yml, add
the field mapping beside TaskName and inspect the diff before hunting. Expected hunt
result on the two-event task sample: one detection, new rule ID, source 4698 / RecordID
566836. The 4699 / RecordID 566840 should not match despite identical TaskContent.
The initial mapping/hunt result is recorded below. Full controls remain pending.

### First positive hunt and mapping review

The learner supplied screenshot 22 showing one loaded rule, one source EVTX, one
detection on one document and exit code 0. The assistant parsed
`reports/runs/case-002-hunt-20261212-212823/hunt.json` and confirmed exactly one alert:
rule efb7ec52-b5c3-4c2d-8bb4-4b748d413285, source 4698 / RecordID 566836, host
WIN-77LTAPHIQ1R.example.corp, TaskName \CYAlyNSS. The 4699 event is not in the result.
This confirms the positive sample and an event-type exclusion with identical TaskContent,
not the behavior of each TaskContent condition independently or overall accuracy.

- Result SHA-256: `29755355e0f98ad6c6151875d16fcb08400efab889ac2204bb27aa032a1f8251`.
- Mapping SHA-256 at that run: `108d3616b59179718d71eaea11391b388c6180586d7665d3e3806f4b455ec67f`.

Comparison with CASE-001 mapping shows TaskName -> Event.EventData.TaskName was replaced
by TaskContent -> Event.EventData.TaskContent, rather than adding TaskContent alongside
TaskName. The current rule does not reference TaskName, so this does not invalidate its
observed match. However, it removes a field other rules may use. Next learner step:
restore the TaskName mapping, keep TaskContent, verify the only diff is a new three-line
TaskContent entry, then rerun positive and basic negative controls into a new directory.
The original log-clearing sample can serve as a basic negative for this 4698 rule,
but cannot validate each XML substring requirement. Near-miss and authorized benign
task examples are still needed; no false-positive rate is established.

## Basic controls after mapping correction

The learner supplied screenshot 23. The assistant verified the saved CASE-002 mapping
diff now only adds TaskContent and retains TaskName. Mapping SHA-256:
`4719224b389c8fc14647a89dafb6c2e232b0cc6d75690053adabbb55327574f4`.
It parsed `reports/runs/case-002-validation-20261212-213238/positive.json` and
`negative.json`: positive has exactly one alert with the CASE-002 rule ID and source
4698 / RecordID 566836; negative is []. Screenshot 23 shows exit code 0 for both runs.

| Input | Expected | Verified | Result |
| --- | ---: | ---: | --- |
| Task-created/deleted EVTX | 1 detection on 4698 | 1, correct event and rule | Pass |
| Log-cleared EVTX | 0 | 0 | Pass |

- Positive JSON SHA-256: `29755355e0f98ad6c6151875d16fcb08400efab889ac2204bb27aa032a1f8251`.
- Negative JSON SHA-256: `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`.

Next learning exercise: create a positive JSON control copied from the 4698 search
output and a derived synthetic near-miss that only changes Hidden true to Hidden false
inside TaskContent. Keep source EVTX, search output and rule untouched. Label derived
JSON as test data, not additional observed events. Historical event identifiers/times
are inherited, not independent evidence. No fixtures have been generated or tested at
this point. A separate JSON-kind mapping and a positive JSON control will be required
before attributing any zero result to the changed condition. This exercise does not
establish overall accuracy or benign false-positive rate.

JSON input reference: [Chainsaw maintainer discussion](https://github.com/WithSecureOpenSource/chainsaw/discussions/174).

## Near-miss fixture preparation verified; JSON hunts pending

The learner generated files in `reports/runs/case-002-nearmiss-20261212-213707` and
supplied screenshot 24. The assistant parsed both files, verified each holds one 4698,
and compared their parsed values. TaskContent differs exactly by replacing
`<Hidden>true</Hidden>` with `<Hidden>false</Hidden>`. Restoring the original TaskContent
in an in-memory comparison makes the remaining serialized values equal. No fixture
file was changed by this verification.

- positive.json SHA-256: `7220f0edb3ee03ddfe99766216932da93d22f109215947ced3f2627d1907f9e7`.
- hidden-false.json SHA-256: `622a73a828911db5e4394df1a6bae942fa47a986c7fbf25f49633259ed6e753b`.

These are JSON test inputs, not new observed events or EVTX originals. Inherited IDs
and timestamps must not become additional timeline evidence. Next learner task:
create a dedicated JSON-kind mapping for the fixture layout, including the explicit
Provider_attributes.Name and TimeCreated_attributes.SystemTime paths. First require
one positive JSON match with the same CASE-002 rule; only then test hidden-false and
expect zero. Both JSON hunts remain unexecuted/unverified at this milestone. EVTX
mapping and rule must remain unchanged. Proposed mapping is scoped to these CASE-002
JSON fixtures, not a universal replacement for the production EVTX mapping.

## JSON positive passed; near-miss blocked by UTF-8 BOM

The learner supplied screenshots 25 and 26. The assistant read
`reports/runs/case-002-json-hunt-20261212-214044/positive.json` and confirmed one alert,
document kind json, correct CASE-002 rule ID and inherited RecordID 566836. Screenshot
25 shows exit code 0. The dedicated JSON mapping has the expected explicit source
paths and kind json.

- JSON mapping SHA-256: `b55e134a0004a00f0f0e584cbe00a0a310b8800b851fca2cf6819fae9155e88c`.
- Positive result SHA-256: `21e8cea62534ba8690e46c91ecdf27fc977fa5501ef212ae7c037c8d829c2d98`.

The Hidden=false attempt failed parsing with expected value at line 1 column 1 and
exit code 1. Its output file is zero bytes, not valid JSON `[]`. This is an input error,
not a successful negative result and not evidence about the rule's Hidden condition.

Read-only byte inspection confirmed positive fixture starts `5B-7B-22` (JSON array),
while hidden-false.json starts `EF-BB-BF-5B-0D-0A`: UTF-8 BOM followed by JSON content.
The earlier assistant instruction used Set-Content -Encoding utf8, which emits a BOM
in Windows PowerShell 5.1. PowerShell parsing accepted it, but Chainsaw's parser in
this test did not. The fixture's previously verified semantic change remains valid.

Next learner task: preserve the original BOM fixture and failed output; read its text
with .NET ReadAllText and write a new hidden-false-nobom.json using UTF8Encoding(false).
Verify the new byte prefix has no EF-BB-BF and rerun the same rule/JSON mapping into a
new results directory. Require exit code 0 and valid output [] before calling the
near-miss test passed. Do not use --skip-errors to turn the parse failure into an
apparent zero-detection success. No encoding repair or successful near-miss rerun has
yet been performed at this milestone.

Encoding reference: [Microsoft PowerShell character encoding](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1).

## Hidden=false near-miss passed after encoding repair

The learner supplied screenshot 27. The assistant verified the new input
`reports/runs/case-002-nearmiss-20261212-213707/hidden-false-nobom.json` begins
5B-0D-0A, without UTF-8 BOM. Its parsed values still differ from positive.json only
by Hidden true -> false inside TaskContent; EventID remains 4698. The verification
restored the content only in memory to compare fields; no source file was altered.

Output `reports/runs/case-002-json-retry-20261212-214453/hidden-false.json` is valid [],
not a zero-byte file. Screenshot 27 shows successful input loading, no parse error,
zero detections and exit code 0. Combined with the prior JSON positive control (one
correct alert), this passes the paired Hidden-condition test on these fixtures.
The earlier BOM attempt remains a failed input-format test, not a negative pass.

| JSON control | Expected | Verified | Result |
| --- | ---: | ---: | --- |
| Original 4698 / Hidden true | 1 | 1, CASE-002 rule and RecordID 566836 | Pass |
| Derived 4698 / Hidden false, no BOM | 0 | 0, valid [] and exit 0 | Pass |

This supports the effect of the Hidden fragment on this pair. Independent SYSTEM,
cmd.exe and tasklist condition tests, XML-equivalence tests and authorized benign
task tests are still pending. It does not establish detection accuracy, execution,
malicious intent or a false-positive rate. Derived fixtures remain separate from the
investigation timeline and are not counted as additional real events.

## SYSTEM UserId near-miss passed

The learner supplied screenshot 28. The assistant parsed
`reports/runs/case-002-nearmiss-20261212-213707/non-system.json` and verified exactly
one fixture event, with TaskContent differing from the original positive only by
UserId S-1-5-18 -> S-1-5-19. Hidden remains true. Restoring the original content in
memory made all remaining parsed fields equal. The fixture has no BOM (prefix 5B-0D-0A).
The original rule was inspected and still requires all four content fragments.

The assistant read `reports/runs/case-002-system-test-20261212-214726/non-system.json`
and verified valid [], zero alerts. Screenshot 28 shows the input loaded successfully
and exit code 0. This passes the UserId-condition near-miss on this synthetic pair.
The changed task definition is test data, not a task registered or executed in the lab.

| JSON fixture | Expected | Observed | Status |
| --- | ---: | ---: | --- |
| Original positive | 1 | 1, correct rule and inherited event | Pass |
| Hidden false only | 0 | 0 | Pass |
| Non-SYSTEM UserId only | 0 | 0 | Pass |
| Different Command only | 0 | Not yet run | Pending |
| No tasklist text only | 0 | Not yet run | Pending |

Next learner exercise: generate two independent clones of the original positive JSON:
one with Command cmd.exe -> notepad.exe and one with tasklist -> echo LAB_TEST text.
Do not derive one mutation from the other. These are string-condition tests, not
executable task configurations or validated benign activities. Write UTF-8 without BOM,
keep rule/JSON mapping fixed, and test each input separately with expected [] and exit 0.

## Command and tasklist near-misses verified

The learner supplied screenshot 29. The assistant parsed different-command.json and
no-tasklist.json in `reports/runs/case-002-nearmiss-20261212-213707`. Each contains one
event. Compared with the original positive fixture, the first changes only the Command
fragment cmd.exe -> notepad.exe and the second changes only tasklist -> echo LAB_TEST
inside TaskContent. Restoring that field in memory yields equal values elsewhere.

Saved outputs in `reports/runs/case-002-content-tests-20261212-215107` are each valid
two-byte JSON [], with zero alerts. Screenshot 29 directly shows successful loading
and exit code 0 for no-tasklist. The different-command command/exit pairing is cropped;
its saved JSON is verified but its process exit code is not independently visible.
The rule and JSON mapping hashes still match the previously recorded versions.

| Independent JSON fixture | Expected alerts | Verified alerts | Status |
| --- | ---: | ---: | --- |
| Unmodified positive | 1 | 1, correct rule ID and inherited event | Pass |
| Hidden true -> false only | 0 | 0 | Pass |
| SYSTEM UserId -> Local Service only | 0 | 0 | Pass |
| Command cmd.exe -> notepad.exe only | 0 | 0 | Pass for saved alert output |
| tasklist -> echo LAB_TEST only | 0 | 0 | Pass |

These five fixture checks support the intended conjunction on the supplied example.
They are guided, hand-constructed tests, not five independent incidents or five
original rules. They do not establish accuracy, performance, generic discovery coverage,
benign false-positive rate, actual task execution, or malicious intent. Literal XML
format-equivalence testing and authorized administrative task datasets remain pending.
No source EVTX, original search output, rule or test mapping was modified for these tests.

Current case interpretation remains: a short-lived task was created/deleted under the
same recorded administrator session and was configured for process listing. Execution,
authorization and intent remain unresolved. The selected TaskContent rule now has an
initial positive, basic negative, paired deletion-event exclusion and four single-change
content near-misses recorded, with the limitations above.

## XML formatting-equivalence check: compact layout passed

The learner requested step-by-step XML format testing. The assistant inspected the
unchanged CASE-002 rule, JSON mapping and original positive fixture. For the first
test, only whitespace between XML tags is removed (`>\s+<` -> `><`), with text values
and the four literal rule fragments preserved. A read-only in-memory preparation
check on the current source found TaskContent length 1525 -> 1271, changed serialized
text, and equal XmlDocument.OuterXml after loading both with PreserveWhitespace false.
All four required rule strings remain present. No fixture was written and no hunt was
run by this preparation check.

The learner then supplied screenshot 30 and created run
`reports/runs/case-002-xml-format-20261212-215804`. The assistant verified input-compact.json:
TaskContent is exactly the original with whitespace between tags removed, its text
differs, the two XmlDocument.OuterXml values match with PreserveWhitespace false, and
all other parsed event fields match after restoring TaskContent only in memory.
No input file was changed during verification.

Saved result-compact.json contains exactly one alert, CASE-002 rule ID
efb7ec52-b5c3-4c2d-8bb4-4b748d413285, inherited RecordID 566836. Screenshot 30 shows
successful loading and exit code 0. This formatting-equivalence test passed.

- Input SHA-256: `2a9e73c6247fba4e2fa50a40ef18a30452b2efa90a235a4465f88770ae722146`.
- Output SHA-256: `ffe2e781dd69ff1175e3175092cf922e62b1441691bb63314b23c144745d1a40`.

This one equivalence test does not prove robustness to all XML representations,
namespaces or command variants, nor validate registration/execution by Windows Task
Scheduler. The whitespace operation is scoped to this inspected fixture, not a
general-purpose XML normalizer. Benign administrative-task evaluation remains pending.

| JSON fixture / change | Expected detections | Verified | Outcome |
| --- | ---: | ---: | --- |
| Original positive | 1 | 1 | Pass |
| Hidden false only | 0 | 0 after BOM repair | Pass |
| Non-SYSTEM UserId only | 0 | 0 | Pass |
| Different Command only | 0 | 0 in saved JSON | Pass |
| No tasklist text only | 0 | 0 | Pass |
| Equivalent compact XML | 1 | 1 | Pass |

Six fixture alert-count checks are recorded. These are not six independent incidents
and must not be used as a production accuracy or false-positive-rate estimate.

Reference: [XmlDocument.PreserveWhitespace](https://learn.microsoft.com/en-us/dotnet/api/system.xml.xmldocument.preservewhitespace?view=netframework-4.8.1).

## Benign administrative sample: collection plan only

The learner requested a legitimate administrative sample and false-positive testing.
Existing attack-source mutations must not be relabeled verified benign activities.
The next guided exercise is a real, learner-created, visible on-demand process inventory
task under the learner's current account, not SYSTEM, without highest-privilege option.
Audit success coverage for Other Object Access Events must first be checked read-only.
Instructions: `../docs/CASE002_BENIGN_TEST_VI.md`.

No live task, audit-policy change, event export or benign result has been produced by
the assistant. Proposed artifacts are data/raw/case002-admin-visible.evtx and a process
inventory CSV, with purpose/owner/time/configuration/run outcome recorded as ground-truth
context. Both are local raw data, excluded from Git until reviewed/sanitized.
Expected rule result is zero, principally because the task is visible. This would be
one benign lab control, not proof of low false-positive rate on representative benign
data. Overlap with genuinely authorized SYSTEM/hidden inventory remains untested.

## References

- [Event 4698](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4698)
- [Event 4699](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4699)
- [StartBoundary](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-startboundary-triggerbasetype-element)
- [Principal.LogonType](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-logontype)
- [Principal.RunLevel](https://learn.microsoft.com/en-us/windows/win32/taskschd/principal-runlevel)
- [TaskSettings.Hidden](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasksettings-hidden)
- [tasklist](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/tasklist)
- [cmd](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)
- [Standard output/error redirection](https://learn.microsoft.com/en-us/troubleshoot/developer/visualstudio/cpp/language-compilers/redirecting-error-command-prompt)
