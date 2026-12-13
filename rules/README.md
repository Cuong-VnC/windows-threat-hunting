# Detection rules

`custom/` contains the practice rule `win_security_log_cleared_lab.yml`,
created by the learner from the assistant's teaching template. It implements the same
basic 1102/provider logic already studied in the upstream rule. It is a learning
exercise and is not counted as a distinct original portfolio detection.
Upstream Sigma rules are downloaded separately to `tools/sigma/` and are not authored here.

Practice rule status: YAML inspected; Chainsaw lint passed 1/1. Saved positive output
has one detection with the learning rule ID and source RecordID 452811; negative output
is []. These two sample controls passed; see CASE-001 report and screenshots 13-14.
This is not a comprehensive evaluation or a measured false-positive rate.

`win_task_hidden_system_tasklist.yml` is an experimental, assistant-guided CASE-002
candidate based on the inspected TaskContent (4698, SYSTEM, hidden, cmd.exe/tasklist).
It has passed lint 1/1 and matched the intended 4698 / RecordID 566836, excluding the
paired 4699 despite identical TaskContent. Both TaskName and TaskContent mappings are
now retained. Positive task-sample and negative log-clearing-sample controls passed.
The positive JSON control passed. After correcting a UTF-8 BOM input-format failure,
the derived Hidden=false near-miss also passed: valid [], exit 0, with only the intended
content change verified. A separate SYSTEM UserId near-miss passed with the other fields
preserved. Independent cmd.exe/tasklist fragment near-misses also produced valid [];
the rule and JSON test mapping stayed unchanged. Five JSON fixture alert-count checks
are recorded (one positive and four single-change near-misses). A sixth JSON check,
equivalent compact XML, also passed with one correct alert and exit 0. Other XML
representations and benign tests remain pending. Literal XML matching has format/structure limitations
documented in CASE-002.

During the lab: write five scoped rules with real positive and benign negative EVTX cases,
document false positives, and associate each alert with source evidence.
Chainsaw supports a subset of Sigma; check actual hunt output for unsupported rules.
