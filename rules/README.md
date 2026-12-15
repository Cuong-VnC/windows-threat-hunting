# Detection rules

`mvp/` contains the five rules used by the pipeline. Conditions, ATT&CK tags,
benign explanations and coverage gaps are listed in the
[rule catalog](../docs/RULE_CATALOG.md).

`custom/` keeps the two earlier exercises:

- `win_security_log_cleared_lab.yml`: 1102/provider match following the upstream
  log-clear rule's branch. Source credit is in [NOTICE](../NOTICE).
- `win_task_hidden_system_tasklist.yml`: the original Case 2 TaskContent rule.
  The MVP version keeps its UUID and adds metadata.

The practice rules are not additional MVP detections. Their manual checks are in
[Case 1](../reports/case-001-security-log-clearing.md) and the
[Case 2 notes](../reports/case-002-scheduled-task-reading-notes.md).

Tests run the rules through Chainsaw with public EVTX and synthetic controls.
All rules are experimental; check actual hunt output for unsupported Sigma features.
