# Project 1 MVP completion

Locally verified 2026-12-13 (Asia/Saigon). The owner authorized autonomous completion
after the guided sessions; older guidance-only statements are historical checkpoints.

| Requirement | Status | Evidence |
| --- | --- | --- |
| Reproducible environment | Complete | bootstrap, dependency and asset locks |
| Five scoped rules / five scenarios | Complete | rules/mvp, RULE_CATALOG, cases 001–005 |
| Chainsaw primary / Hayabusa secondary | Complete | run manifests; CASE-002 cross-check |
| UTC, host, user, Event ID and evidence IDs | Complete | src/wth, events.json, timeline.csv |
| SQLite and provenance | Complete | linked events/alerts, source/tool/rule/output hashes |
| Positive/negative/near-miss verification | Complete | 48 passing tests; 5/5 lint; Ruff |
| Legitimate task control | Complete | real 4698: 0 alerts; cleanup and audit restored |
| Dashboard import/filter/timeline/evidence/export | Complete | AppTest; browser screenshots 31–35 |
| alerts.json with IOC leads | Complete | schema, ALERT_CONTRACT, synthetic example |
| In-depth English investigation | Complete | CASE-001 plus reports for remaining cases |
| README, attribution, screenshots | Complete | README, THIRD_PARTY, screenshot index |
| 3–5 minute demo | Delivered as demo/project1-walkthrough.mp4 | 180-second captioned screenshot walkthrough |
| Original-code license | Prepared | GPL-3.0-only, LICENSE/NOTICE and third-party texts |
| GitHub publication | Prepared locally; not published | See GITHUB_RELEASE_VI.md |

The legitimate task ran visibly under the current user with limited privilege and
returned 0 with expected output. Its task was removed and original audit Success
state restored. Private account/machine/process inventory remains in ignored raw
evidence; public validation omits those identifiers. No attack code was executed.

Five public files contain 125 events / 6 scoped alerts. The separate benign control
contains 1 event / 0 alerts. This is functional verification, not production accuracy.
The equivalent CDATA miss is explicitly tested as a known limit. See reports/validation.

The roadmap's ten scenarios are suggested options; CASE-005 uses a registry policy
configuration case instead of claiming persistence. Five distinct behaviors/rules
satisfy the MVP. Optional expansion: ten rules/scenarios, three separate English
reports, a larger benign corpus and semantic task matching. Projects 2/3 remain untouched.
