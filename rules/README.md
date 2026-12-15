# Detection rules

`mvp/` contains the five rules used by the pipeline. Conditions, ATT&CK tags,
benign explanations and coverage gaps are in the [rule catalog](../docs/RULE_CATALOG.md).

Tests run the rules through Chainsaw with public EVTX and synthetic controls.
All rules are experimental; check actual hunt output for unsupported Sigma features.
