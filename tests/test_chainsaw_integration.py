import sqlite3
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from wth.core import ROOT, load_bundle, read_json, run_pipeline, write_json

pytestmark = pytest.mark.integration
RULES = [
    "71ce3d7f-3862-42a2-b2f2-0ff10319b2db",
    "efb7ec52-b5c3-4c2d-8bb4-4b748d413285",
    "6203af57-2069-42ad-802f-b718b6f7abf5",
    "2094883a-4e48-43ad-b5d9-9a867391d59d",
    "2ca59da4-c14c-4306-aa74-df7b438cfa37",
]


def analyze(tmp_path, raw, name):
    input_path = tmp_path / f"{name}.json"
    write_json(input_path, raw)
    return run_pipeline(input_path, tmp_path / name, synthetic=True)


@pytest.mark.parametrize(
    "index,rule_id", [(0, RULES[0]), (1, RULES[1]), (3, RULES[2]), (4, RULES[3]), (5, RULES[4])]
)
def test_each_rule_positive(tmp_path, raw_events, index, rule_id):
    run = analyze(tmp_path, [raw_events[index]], "positive")
    _, _, alerts = load_bundle(Path(run["path"]))
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == rule_id


@pytest.mark.parametrize(
    "case",
    [
        "clear_subject_missing",
        "wrong_provider",
        "account_plain_name",
        "account_other_group",
        "script_no_api",
        "script_no_lsass",
        "registry_other_key",
        "registry_restricted",
    ],
)
def test_required_fields_negative_controls(tmp_path, raw_events, case):
    index = 0
    if case == "clear_subject_missing":
        raw_events[0]["Event"]["UserData"]["LogFileCleared"].pop("SubjectUserSid")
    elif case == "wrong_provider":
        raw_events[0]["Event"]["System"]["Provider_attributes"]["Name"] = "OtherProvider"
    elif case.startswith("account"):
        index = 3
        data = raw_events[index]["Event"]["EventData"]
        data["SamAccountName" if case == "account_plain_name" else "PrimaryGroupId"] = (
            "ordinary_user" if case == "account_plain_name" else "515"
        )
    elif case.startswith("script"):
        index = 4
        raw_events[index]["Event"]["EventData"]["ScriptBlockText"] = (
            "lsass" if case == "script_no_api" else "MiniDumpWriteDump"
        )
    else:
        index = 5
        data = raw_events[index]["Event"]["EventData"]
        data["TargetObject" if case == "registry_other_key" else "Details"] = (
            "HKLM\\Demo\\Other" if case == "registry_other_key" else "RemoteSigned"
        )
    run = analyze(tmp_path, [raw_events[index]], case)
    assert run["alert_count"] == 0


@pytest.mark.parametrize(
    "before,after",
    [
        ("<Hidden>true</Hidden>", "<Hidden>false</Hidden>"),
        ("<UserId>S-1-5-18</UserId>", "<UserId>S-1-5-19</UserId>"),
        ("<Command>cmd.exe</Command>", "<Command>notepad.exe</Command>"),
        ("tasklist", "echo LAB_TEST"),
    ],
)
def test_task_single_change_near_miss(tmp_path, raw_events, before, after):
    data = raw_events[1]["Event"]["EventData"]
    assert data["TaskContent"].count(before) == 1
    data["TaskContent"] = data["TaskContent"].replace(before, after)
    assert analyze(tmp_path, [raw_events[1]], "near-miss")["alert_count"] == 0


def test_deletion_does_not_match_same_task_content(tmp_path, raw_events):
    assert (
        raw_events[1]["Event"]["EventData"]["TaskContent"]
        == raw_events[2]["Event"]["EventData"]["TaskContent"]
    )
    assert analyze(tmp_path, [raw_events[2]], "deletion")["alert_count"] == 0


def test_task_equivalent_compact_layout(tmp_path, raw_events):
    text = raw_events[1]["Event"]["EventData"]["TaskContent"]
    expanded = text.replace("><", ">\n    <")
    assert ET.tostring(ET.fromstring(text)).replace(b"\n    ", b"") == ET.tostring(
        ET.fromstring(expanded)
    ).replace(b"\n    ", b"")
    raw_events[1]["Event"]["EventData"]["TaskContent"] = expanded
    assert analyze(tmp_path, [raw_events[1]], "formatted")["alert_count"] == 1


def test_literal_xml_limitation_is_documented_and_reproduced(tmp_path, raw_events):
    """Equivalent CDATA text is a known coverage gap, not evidence of robustness."""
    text = raw_events[1]["Event"]["EventData"]["TaskContent"]
    alternative = text.replace(
        "<Command>cmd.exe</Command>", "<Command><![CDATA[cmd.exe]]></Command>"
    )
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    assert ET.fromstring(text).findtext(
        "t:Actions/t:Exec/t:Command", namespaces=ns
    ) == ET.fromstring(alternative).findtext("t:Actions/t:Exec/t:Command", namespaces=ns)
    raw_events[1]["Event"]["EventData"]["TaskContent"] = alternative
    assert analyze(tmp_path, [raw_events[1]], "known-gap")["alert_count"] == 0


def test_end_to_end_schema_sqlite_and_tamper_detection(tmp_path):
    run = run_pipeline(
        ROOT / "data/samples/demo-events.json", tmp_path / "complete", synthetic=True
    )
    folder = Path(run["path"])
    manifest, events, alerts = load_bundle(folder)
    assert manifest["state"] == "complete"
    assert len(events) == 8 and len(alerts) == 5
    assert {alert["rule_id"] for alert in alerts} == set(RULES)
    assert all(alert["synthetic"] and alert["disposition"] == "needs_review" for alert in alerts)
    assert len({event["evidence_id"] for event in events}) == 8
    with sqlite3.connect(folder / "evidence.sqlite") as database:
        assert database.execute("SELECT count(*) FROM events").fetchone()[0] == 8
        assert database.execute("SELECT count(*) FROM alert_evidence").fetchone()[0] == 5
    with (folder / "timeline.csv").open("a", encoding="utf-8") as stream:
        stream.write("tampered\n")
    with pytest.raises(ValueError, match="integrity"):
        load_bundle(folder)


def test_synthetic_marker_cannot_be_lost_by_omitting_flag(tmp_path):
    run = run_pipeline(ROOT / "data/samples/demo-events.json", tmp_path / "marked")
    assert run["synthetic"] is True


def test_empty_and_malformed_input_cannot_be_success(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="Empty"):
        run_pipeline(bad, tmp_path / "empty-output")
    assert read_json(tmp_path / "empty-output/manifest.json")["state"] == "failed"
    bad.write_text("{bad-json", encoding="utf-8")
    with pytest.raises(ValueError):
        run_pipeline(bad, tmp_path / "bad-output")
    assert read_json(tmp_path / "bad-output/manifest.json")["state"] == "failed"


@pytest.mark.parametrize(
    "file_name,expected",
    [
        ("DE_1102_security_log_cleared.evtx", 1),
        ("temp_scheduled_task_4698_4699.evtx", 1),
        ("DE_Fake_ComputerAccount_4720.evtx", 2),
        ("Powershell_4104_MiniDumpWriteDump_Lsass.evtx", 1),
        ("de_powershell_execpolicy_changed_sysmon_13.evtx", 1),
    ],
)
def test_public_evtx_regression(tmp_path, file_name, expected):
    source = ROOT / "data/raw/evtx-attack-samples" / file_name
    if not source.is_file():
        pytest.skip("Pinned public input not installed; run bootstrap")
    run = run_pipeline(source, tmp_path / "public")
    assert run["alert_count"] == expected
    assert run["synthetic"] is False


def test_collected_real_benign_control(tmp_path):
    captures = sorted((ROOT / "data/raw").glob("benign-task-*/capture.json"))
    captures = [path for path in captures if read_json(path).get("status") == "captured"]
    if not captures:
        pytest.skip("Private, genuinely collected benign control not available on this machine")
    capture = captures[-1]
    metadata = read_json(capture)
    assert (
        metadata["last_task_result"] == 0
        and metadata["task_removed"]
        and metadata["audit_restored"]
    )
    run = run_pipeline(capture.parent / "admin-visible.evtx", tmp_path / "benign")
    assert run["event_count"] == 1 and run["alert_count"] == 0
