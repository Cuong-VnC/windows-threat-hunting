# CASE-002: Short-lived hidden scheduled task

**Assessment:** the task definition is suspicious; execution and authorization remain
unresolved. The two records come from the pinned public EVTX-ATTACK-SAMPLES dataset.

Source: `temp_scheduled_task_4698_4699.evtx`.
SHA-256: `a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70`.

| UTC | Event / Record | Observation |
| --- | --- | --- |
| 2019-03-19T00:02:04.3199452Z | 4698 / 566836 | Task `\CYAlyNSS` registered |
| 2019-03-19T00:02:04.3512527Z | 4699 / 566840 | Same task deleted |

Both name `WIN-77LTAPHIQ1R.example.corp`, `EXAMPLE\Administrator` and Logon ID
`0x17e2d2`. TaskContent specifies LocalSystem SID S-1-5-18, Hidden=true and cmd.exe
running tasklist with output redirected to a temporary file. The 31.3075 ms gap is
audit-event separation; it does not measure command runtime. Execution and file-output
evidence are absent.

## Detection and cross-check

The Case 2 rule returned one alert on 566836, linked to
`ev-995eee66bde0009a0b782266`. The deletion does not match the creation rule.
The source URL and revision are in [assets.lock.json](../config/assets.lock.json).

Hayabusa 4.5.2 returned the same two Record IDs, with three rule rows across those
events. Its ISO output truncates the seventh fractional digit; original XML and the
Python timeline retain it. The two tools use different rule sets, so their alert
counts are not directly comparable.

Run from `tools/hayabusa/` with a new output filename:

```powershell
.\hayabusa-4.5.2-win-x64.exe dfir-timeline -f '..\..\data\raw\evtx-attack-samples\temp_scheduled_task_4698_4699.evtx' --no-wizard --threads 2 -O -o '..\..\reports\runs\hayabusa-case002.csv'
```

## Legitimate-task control

On 2026-12-13, a visible, on-demand inventory task ran under the current user with
Limited privilege. It returned 0 and created the expected output. Its exported 4698
produced zero alerts. The task was removed and audit Success state restored.
The capture and process inventory stay local. This is one control, not a population
false-positive-rate estimate.

## Follow-up

Obtain relevant 4624/4688/Sysmon 1, TaskScheduler Operational history, output-file
evidence and maintenance records. Approved inventory tooling may explain the task.
The sample does not identify a particular tool or actor.

See [testing and reproduction](../docs/TESTING.md),
[rule limits](../docs/RULE_CATALOG.md) and the retained screenshots 16–18 and 23.
