# Project 1 checklist

The five-rule MVP was verified locally on 2026-12-13. Documentation was revised on
2026-12-15. The repository is published on
[GitHub](https://github.com/Cuong-VnC/windows-threat-hunting), with a successful Verify lab run.

| Requirement | Evidence |
| --- | --- |
| Reproducible setup | Bootstrap script and dependency/asset locks |
| Five rules and five scenarios | rules/mvp, RULE_CATALOG and cases 001–005 |
| Chainsaw and Hayabusa | Run manifests and Case 2 timeline cross-check |
| UTC, host, user, Event ID and evidence IDs | Normalized events and timeline.csv |
| SQLite and provenance | Linked events/alerts and source/tool/rule/output hashes |
| Positive, negative and near-miss tests | 48 passing tests; five Sigma lint checks; Ruff |
| Legitimate-task control | One collected 4698, zero alerts; cleanup and audit restoration checked |
| Dashboard and exports | AppTest, screenshots 31–36 and JSON/CSV downloads |
| Project 2 handoff | Alert schema, contract and synthetic example |
| English investigation reports | Case 1 in-depth report and cases 2–5 |
| Portfolio material | README, source credits, 36 screenshots and 180-second walkthrough |
| License | GPL-3.0-only, NOTICE and upstream license texts |

The public set contains 125 events and six alerts. The separate local inventory
control contains one event and no alerts. Private capture data stays outside Git.
See [validation](../reports/validation/README.md) and [known gaps](RULE_CATALOG.md).

Ten rules/scenarios, three separate English reports, a larger benign corpus and
semantic task matching remain optional extensions. Projects 2 and 3 are separate work.
