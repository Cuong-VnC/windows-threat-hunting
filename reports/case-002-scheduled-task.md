# CASE-002: Short-lived hidden scheduled-task registration

Assessment: suspicious task definition; authorization and execution unresolved.
Source: public EVTX-ATTACK-SAMPLES, pinned/hash-verified in assets.lock.json.
This is offline sample investigation, not an incident collected from the local host.

| UTC | Event / Record | Observation |
| --- | --- | --- |
| 2019-03-19T00:02:04.3199452Z | 4698 / 566836 | Task `\CYAlyNSS` registered |
| 2019-03-19T00:02:04.3512527Z | 4699 / 566840 | Same task deleted |

Both records name the same computer, EXAMPLE\Administrator and Logon ID 0x17e2d2.
TaskContent contains LocalSystem SID S-1-5-18, Hidden=true and a cmd.exe action
invoking tasklist with redirected output. This combination warrants review. The
31.3075 ms interval measures audit-event separation, not task runtime or successful
execution. There is no task-execution/process/output evidence in this two-record file.
Do not infer a particular tool, actor or credential compromise from the name alone.

Chainsaw with the explicit TaskContent mapping and the scoped MVP rule returned one
alert linked to Record 566836 (`ev-995eee66bde0009a0b782266`). The deletion does not
match the creation rule despite carrying the same content. Source hashes and UTC
bounds are retained in [the validation summary](validation/public-validation.json).

Hayabusa 4.5.2 independently returned the same two Record IDs with creation/deletion
semantics (three rule rows across two events). Its ISO output truncated the seventh
fractional digit to microseconds. The original XML and Python/Chainsaw timeline retain
the original precision. Different rule sets mean alert counts are not parity metrics.
Reproduce from `tools/hayabusa/`:

```powershell
.\hayabusa-4.5.2-win-x64.exe dfir-timeline -f '..\..\data\raw\evtx-attack-samples\temp_scheduled_task_4698_4699.evtx' --no-wizard --threads 2 -O -o '..\..\reports\runs\hayabusa-case002.csv'
```

On 2026-12-13 a legitimate on-demand inventory task was collected locally. It ran
visibly under the current user with limited privilege, returned status 0 and created
its expected output. One genuine 4698 record was exported, tested and produced zero
MVP alerts. The task was removed and the original audit Success state restored.
Private account, machine and process inventory remain in ignored raw evidence.
This control establishes behavior for one documented legitimate task only.

Next investigation requests: relevant 4624/4688/Sysmon 1, TaskScheduler Operational
events, output-file evidence and change tickets for this host/session/time. Confirm
whether approved inventory tooling explains the definition before escalating intent.
Review [rule limits](../docs/RULE_CATALOG.md), historical
[reading notes](case-002-scheduled-task-reading-notes.md) and screenshots 15–30.
