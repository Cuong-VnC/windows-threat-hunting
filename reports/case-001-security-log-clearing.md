# CASE-001: Security Log Clearing - Initial Triage

Status: initial triage assessment reviewed with the learner; further investigation required.
Portfolio verification update (2026-12-13): the MVP pipeline now reproduces one alert
for Record 452811 with evidence ID `ev-49fbeeaf91857c684a98c27a`. The earlier walkthrough
below preserves the original learning history; statements about pending implementation
refer to those checkpoints. The final automated result and source hash are in
[the validation summary](validation/public-validation.json). Assessment of intent is unchanged.
Malicious intent and authorization remain undetermined. This report covers a public
EVTX sample, not an incident observed on the analyst's own endpoint.

## Scope and evidence

- Host: `PC01.example.corp`; channel: Security.
- Source file: `data/raw/evtx-attack-samples/DE_1102_security_log_cleared.evtx`.
- SHA-256: `a0615707b547a2ac254688fd725c3c590f62440fc9b7947c2843dd40498a39e8`.
- Dataset provenance, pinned commit and download URL: `../config/assets.lock.json`,
  asset `sample-log-cleared` (sbousseaden/EVTX-ATTACK-SAMPLES).
- File inventory: 112 events: one 1102, one 5156 and 110 instances of 4663.
- Available UTC bounds: `2019-03-19T23:35:07.5242021Z` to
  `2019-03-19T23:35:15.3654773Z` (approximately 7.84 seconds).
- Manual viewing and screenshots: 2026-12-12, distinct from the historical event date.
- Method: learner inspection in Event Viewer, with assistant read-only verification
  using Get-WinEvent and original XML. The learner's Chainsaw search was verified;
  Sigma hunt analysis remains pending.

| Evidence ID | Source locator | Screenshots |
| --- | --- | --- |
| C001-E001 | Event 1102, RecordID 452811 | 01 (Subject), 02 (System) |
| C001-E002 | Event 5156, RecordID 452812 | 07 (System), 08 (EventData) |
| C001-E003 | Selected Event 4663, RecordID 452922 | 05 (EventData), 06 (System) |
| C001-Q001 | Search for Event 4624 in this saved file: zero results | 03 |

Evidence IDs are local to this case and refer to the source file/hash above.
Screenshot filenames and captions: `../screenshots/README.md`.
Original EVTX is primary evidence. Image 04 records the unfiltered list; complete
counts and exact time bounds were independently checked from the source file.

## Abbreviated timeline

All timestamps are UTC. These are three selected records, not individual analysis of
all 112 events. Chronology does not establish causation.

| Timestamp UTC | Event / RecordID | Factual observation | Evidence |
| --- | --- | --- | --- |
| 2019-03-19T23:35:07.5242021Z | 1102 / 452811 | Security audit log cleared; EXAMPLE\user01; SubjectLogonId 0x17dad | C001-E001 |
| 2019-03-19T23:35:08.7860165Z | 5156 / 452812 | Allowed outbound UDP associated with svchost.exe PID 812, [fe80::80ac:4126:fa58:1b81]:546 to [ff02::1:2]:547 | C001-E002 |
| 2019-03-19T23:35:15.3654773Z | 4663 / 452922 | Registry Key query on \REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa; AccessMask 0x1; NT AUTHORITY\LOCAL SERVICE; SubjectLogonId 0x3e5; svchost.exe PID 1448 | C001-E003 |

## Nhận định đã rà soát

Event 1102 ghi nhận Security audit log trên `PC01.example.corp` bị xóa với tài khoản
`EXAMPLE\user01`. [C001-E001] Tuy nhiên, dữ liệu hiện có chưa đủ để kết luận thao tác
mang mục đích tấn công. Event 5156 phù hợp với lưu lượng DHCPv6; bản ghi 4663 đang xét
(452922) có tài khoản và SubjectLogonId khác với 1102, nên chưa xác lập được liên hệ
cùng phiên đăng nhập. [C001-E002, C001-E003] File chỉ bao phủ khoảng 7,84 giây và không
chứa Event 4624, làm hạn chế khả năng đối chiếu. [Source inventory, C001-Q001]
Cần kiểm tra lịch bảo trì/phê duyệt và thu thập thêm log đăng nhập, tiến trình để xác
minh nguyên nhân xóa log.

**Trạng thái case:** cần điều tra thêm; chưa xác định thao tác được phép hay độc hại.
Chưa phân loại là tấn công đã xác nhận hoặc false positive.

## Reasoning and limitations

- The UDP port pair 546/547 and multicast destination ff02::1:2 are consistent with
  DHCPv6. This is not payload verification, proof of a completed exchange, or proof
  that the executable is trusted.
- Selected 4663 has AccessMask 0x1 on ObjectType Key (KEY_QUERY_VALUE); it does not
  demonstrate a Registry write or credential dumping.
- Network PID 812 numerically matches the System Execution PID of 1102. The fields
  describe different roles; this is a possible process-context pivot, not proof of
  causation or attribution of the flow to EXAMPLE\user01. Process lifetime/service
  context is absent. Selected 4663 has a different application PID, 1448.
- No 4624 is present in this supplied file; that is not proof that no login occurred
  or that a particular login record was maliciously deleted. No 4688 is present either.
- Available data begins at 1102. It does not establish pre-event activity, the clearing
  command, human operator, intent, authorization or the complete incident duration.
- EventRecordID 452813 was an earlier proposed selection; the illustrated 4663 was
  verified as 452922. The report uses the verified record.

## Follow-up evidence to request

1. Maintenance/change approvals: was this account authorized to clear the log at that time?
2. Earlier Security logs from centralized collection or retained archives: can session
   0x17dad be linked to its logon, source and privileges?
3. Historical process-creation and service telemetry, if collected: which process/service
   instances were associated with PID 812, and what evidence identifies the clearing action?

These are proposed follow-ups, not sources already obtained. Do not use current
processes on the analyst's computer to identify PIDs from this 2019 sample.

## Chainsaw search verification and planned Sigma baseline

The learner ran a Chainsaw EventID 1102 search and reported one match. The assistant
read `reports/runs/case-001-20261212-203617/search-1102.json` and verified that it is
a JSON array containing one event with RecordID 452811, UTC timestamp
2019-03-19T23:35:07.5242021Z, host PC01.example.corp, account EXAMPLE\user01 and
SubjectLogonId 0x17dad. These values agree with C001-E001. This confirms the search
output, not successful Sigma detection. Generated search output remains Git-ignored.

The installed upstream Sigma rule is
`tools/sigma/rules/windows/builtin/security/win_security_audit_log_cleared.yml`,
ID `d99b79d2-0a6f-4f46-ad8b-260b6e17f982`, title `Security Eventlog Cleared`.
Chainsaw 2.18.1 `lint --kind sigma` validated 1/1 rule. This checks loading, not
detection coverage or false positives. Rule authorship remains upstream SigmaHQ.

Before the learner's first hunt, mapping inspection found a potential exclusion:
`sigma-event-logs-all.yml` adds a precondition for logsource.service security requiring
Provider Microsoft-Windows-Security-Auditing. The 1102 branch of this rule explicitly
requires Provider_Name Microsoft-Windows-Eventlog, matching the sample event. A
baseline hunt may therefore return zero despite the verified 1102 search match.
The learner's baseline result has now been received: the supplied screenshot shows
one loaded detection rule, one EVTX artefact and zero detections on zero documents.
The assistant read `reports/runs/case-001-hunt-20261212-204155/hunt-baseline.json` and
confirmed the output is `[]`. Screenshot 09 preserves the user's original supplied image.
The rule's 1102 Provider condition conflicts with the added security-service Provider
precondition, consistent with the observed zero result and independently verified event.
The final documents counter must not be interpreted as the EVTX containing zero records;
the original file has 112 records.

Next learner task: copy the bundled mapping into config, retain its upstream license,
and allow an alternate precondition branch for Microsoft-Windows-Eventlog with
EventID 1102, while preserving Microsoft-Windows-Security-Auditing. Leave the original
tool mapping and upstream Sigma rule unchanged. The first modified-mapping run is now
verified below. Instructions are in `../docs/CHAINSAW_MAPPING_1102_VI.md`.

### First modified-mapping result and configuration review

The learner reported one detection on one document and exit code 0. The assistant read
`reports/runs/case-001-hunt-fixed-20261212-204615/hunt-fixed.json` and independently
verified one JSON detection, upstream rule ID d99b79d2-0a6f-4f46-ad8b-260b6e17f982,
title Security Eventlog Cleared, source EventID 1102, RecordID 452811, Computer
PC01.example.corp and original source timestamp 2019-03-19T23:35:07.5242021Z.
The alert timestamp is rendered as 2019-03-19T23:35:07.524202100+00:00, representing
the same instant. Exit code 0 is learner-reported; JSON alone does not establish it.
Result JSON SHA-256: `c509d8724554501b32ad9181be6c955cafe61d7dca9558ed0ef3b503ea8c3162`.

| Run | Mapping state | Verified JSON result |
| --- | --- | --- |
| case-001-hunt-20261212-204155 | Bundled mapping | Empty array (0 detections) |
| case-001-hunt-fixed-20261212-204615 | Learner-edited local copy, with misplaced block | 1 detection referencing the correct 1102 event |

Configuration review with `git diff --no-index` found the changed block was originally
`logsource.service: security-mitigations`, Provider Microsoft-Windows-Security-Mitigations.
It was replaced with the new security/1102 branch, while the original security block
still required Microsoft-Windows-Security-Auditing. The observed positive result is
real, but the current mapping is not the intended narrowly scoped change: it has two
security preconditions and removed the security-mitigations precondition.
Mapping SHA-256 at this review: `4040915ff48447c77cda83d0051f489386247061f11e55072bd0a58bc7e7d300`.

Next learner step: restore the security-mitigations block, update the original security
block instead, verify that the diff only changes that intended block, then rerun the
same hunt into a new output directory. The clean corrected configuration has not yet
been verified. Retain the earlier run. One positive match does not establish broad
detection coverage or a false-positive rate.

### Mapping scope correction verified

The learner supplied screenshot 10. The assistant independently compared the saved
`config/sigma-event-logs-case001.yml` with the bundled original. The only change is
now the intended security filter: keep Microsoft-Windows-Security-Auditing and add
Microsoft-Windows-Eventlog AND EventID 1102 as an alternate branch. The separate
security-mitigations block is restored and matches upstream.
The saved mapping's scope is correct. At this review, no new `case-001-hunt-clean-*`
directory exists; the most recent output remains the earlier hunt-fixed result.
Do not attribute the old positive result to this newly corrected mapping. A new
positive control run is the next learner step, followed by a negative control for this
specific rule. A negative control drawn from another attack-sample EVTX must not be
described as a generally benign dataset or used to claim a false-positive rate.

### Clean positive control passed

The learner then ran the new configuration and supplied screenshot 11. It shows run
`case-001-hunt-clean-20261212-205854`, one loaded rule, one source EVTX, one detection
on one document, and `$LASTEXITCODE` 0. The assistant independently verified the saved
mapping diff remains limited to the intended security filter, and parsed
`reports/runs/case-001-hunt-clean-20261212-205854/hunt-clean.json`:

- One detection; rule ID d99b79d2-0a6f-4f46-ad8b-260b6e17f982.
- Source Event 1102 / RecordID 452811; host PC01.example.corp.
- Alert timestamp 2019-03-19T23:35:07.524202100+00:00, matching the source event.
- JSON SHA-256: `c509d8724554501b32ad9181be6c955cafe61d7dca9558ed0ef3b503ea8c3162`.
- Mapping SHA-256: `215a0ff6fdbab92965333939a9d7baa5af51af0f1edc3c89ef2c2ec8460df21d`.

This passes a positive control for this one public sample and upstream rule with the
corrected mapping. It does not change the unresolved incident-intent assessment.

### Rule-specific negative control passed

Candidate input: `data/raw/evtx-attack-samples/temp_scheduled_task_4698_4699.evtx`.
Read-only Get-WinEvent inspection by the assistant found two records: one 4698 and one
4699, provider Microsoft-Windows-Security-Auditing. This file therefore has no 1102 or
legacy 517 for this rule to match. It comes from an attack-sample dataset and is not
classified as generally benign.

The learner ran the negative control and supplied screenshot 12. The assistant read
`reports/runs/case-001-negative-20261212-210057/search-4698.json` and verified one
4698 event, RecordID 566836. It also read `hunt-negative.json` from the same directory
and verified the output is the empty array `[]`. The screenshot shows the same rule
and corrected mapping being used, one loaded rule, one source artefact, zero detections
and exit code 0. The negative control passed for this input.

- Input EVTX SHA-256: `a7decf0fbabc340e37de7e7c39fddd5398a7106a4f6acded0ea1d2ffa6bf8b70`.
- Search JSON SHA-256: `7220f0edb3ee03ddfe99766216932da93d22f109215947ced3f2627d1907f9e7`.
- Hunt JSON SHA-256: `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`.

| Control | Input | Expected / observed | Result |
| --- | --- | --- | --- |
| Positive, clean mapping | DE_1102_security_log_cleared.evtx | 1 matching 1102 / 1 detection | Pass |
| Negative for this rule | temp_scheduled_task_4698_4699.evtx | No 1102 or 517 / 0 detections | Pass |

These are two manually executed sample-level controls, not comprehensive rule validation
or a measured false-positive rate. They test the upstream SigmaHQ rule and the local
mapping change; no original portfolio rule has yet been authored by the learner.

### Practice rule: lint and two sample controls passed

The learner created `rules/custom/win_security_log_cleared_lab.yml` from the assistant's
teaching template. The assistant inspected the saved YAML: title Security Log Cleared -
Learning Rule, ID 15d57b6c-673f-45be-a49a-766c6e96c027, experimental status, selection
EventID 1102 AND Provider_Name Microsoft-Windows-Eventlog, condition selection.
Screenshot 13 shows Chainsaw lint validating 1/1. This is loading validation, not
evidence by itself that hunts with this particular rule have succeeded.
Rule SHA-256: `2f9dacb8d6c4030f068713f076429bb8406804c9ade0f33ee91903c5525dbef8`.

The learner then supplied screenshot 14. The assistant independently read
`reports/runs/case-001-learning-rule-20261212-210707/positive.json` and `negative.json`.
Positive output has one detection, title Security Log Cleared - Learning Rule, ID
15d57b6c-673f-45be-a49a-766c6e96c027 and source RecordID 452811. Negative output is [].
Screenshot 14 shows the negative hunt exit code 0 and the positive JSON rule/record
checks; the positive process exit code is not visible in this image and cannot be
recovered from JSON alone. Both sample detection-count expectations passed.

| Practice control | Expected detections | Verified detections | Result |
| --- | ---: | ---: | --- |
| Original log-cleared EVTX | 1 | 1, correct practice rule ID and source event | Pass |
| Scheduled-task EVTX | 0 | 0 | Pass |

- Positive output SHA-256: `56b605ffbcf8c8a397723bd1221822b21a9bbda8b1bf6c1906e0493567e81d2e`.
- Negative output SHA-256: `4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945`.

This training template is not counted as a distinct original portfolio rule. Broader
coverage, benign false-positive testing, and additional investigations remain future
work. The assessment of authorization/malicious intent in this case remains unresolved.

## References

- [Event 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [Event 4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663)
- [Event 5156](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5156)
- [Registry access rights](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights)
- [DHCPv6 constants](https://www.rfc-editor.org/rfc/rfc8415.html#section-7)
