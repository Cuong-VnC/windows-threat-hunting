import csv
import json
import sqlite3

import pytest
from jsonschema import ValidationError

from wth.core import (
    extract_iocs,
    normalize_alert,
    normalize_event,
    stable_id,
    task_summary,
    time_key,
    utc_timestamp,
    validate_alerts,
    write_csv,
    write_sqlite,
)


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2019-03-19T23:35:07.5242021Z", "2019-03-19T23:35:07.5242021Z"),
        ("2019-03-20T06:35:07.5242021+07:00", "2019-03-19T23:35:07.5242021Z"),
        ("2026-01-01T01:00:00+02:00", "2025-12-31T23:00:00Z"),
    ],
)
def test_timestamp_precision_and_offset(value, expected):
    assert utc_timestamp(value) == expected


@pytest.mark.parametrize(
    "value", [None, "2026-01-01T00:00:00", "not-a-time", "2026-99-01T00:00:00Z"]
)
def test_unknown_time_is_rejected_not_invented(value):
    with pytest.raises(ValueError):
        utc_timestamp(value)


def test_whole_second_orders_before_fraction():
    values = ["2026-01-01T00:00:00.001Z", "2026-01-01T00:00:00Z"]
    assert sorted(values, key=time_key)[0].endswith("00Z")


def test_source_and_host_prevent_record_id_collision(raw_events, source):
    original = normalize_event(raw_events[0], source)
    assert original == normalize_event(raw_events[0], source)
    raw_events[0]["Event"]["System"]["Computer"] = "different-host"
    assert original["evidence_id"] != normalize_event(raw_events[0], source)["evidence_id"]
    source["sha256"] = "b" * 64
    assert original["evidence_id"] != normalize_event(raw_events[0], source)["evidence_id"]


def test_cleared_log_subject_not_lost(raw_events, source):
    event = normalize_event(raw_events[0], source)
    assert event["user"] == "LAB\\analyst"
    assert event["logon_id"] == "0x1234"
    assert event["synthetic"] is True


def test_missing_identity_is_not_silently_accepted(raw_events, source):
    raw_events[0]["Event"]["System"].pop("Computer")
    with pytest.raises(ValueError, match="Host"):
        normalize_event(raw_events[0], source)


def test_alert_must_reference_actual_evidence(raw_events, source):
    hit = {"document": {"data": raw_events[0]}, "id": "71ce3d7f-3862-42a2-b2f2-0ff10319b2db"}
    with pytest.raises(ValueError, match="not present"):
        normalize_alert(hit, source, {})


def test_task_parser_decodes_values_and_rejects_declarations(raw_events):
    content = raw_events[1]["Event"]["EventData"]["TaskContent"]
    assert task_summary(content)["command"] == "cmd.exe"
    assert task_summary(content)["hidden"] == "true"
    with pytest.raises(ValueError, match="declarations"):
        task_summary('<!DOCTYPE Task [<!ENTITY x SYSTEM "file:///secret">]><Task>&x;</Task>')
    with pytest.raises(ValueError, match="Malformed"):
        task_summary("<Task>")


def test_iocs_are_leads_not_network_requests():
    iocs = extract_iocs({"text": "IP 198.51.100.10; https://example.invalid/check; " + "a" * 64})
    assert {x["type"] for x in iocs} == {"ipv4", "url", "domain", "sha256"}
    assert next(x for x in iocs if x["type"] == "ipv4")["scope"] == "non_public"
    assert not extract_iocs({"Image": "C:\\Windows\\cmd.exe"})
    extract_iocs({"text": "https://[broken"})  # malformed lead must not abort investigation


def test_csv_does_not_activate_formula_prefixes(tmp_path):
    target = tmp_path / "export.csv"
    write_csv(target, [{"user": " =HYPERLINK(bad)"}], ["user"])
    with target.open(encoding="utf-8-sig", newline="") as stream:
        assert list(csv.DictReader(stream))[0]["user"].startswith("'")


def test_sqlite_links_and_missing_reference_are_enforced(tmp_path, raw_events, source):
    event = normalize_event(raw_events[0], source)
    hit = {
        "document": {"data": raw_events[0]},
        "id": "71ce3d7f-3862-42a2-b2f2-0ff10319b2db",
        "level": "high",
    }
    alert = normalize_alert(hit, source, {event["evidence_id"]: event})
    target = tmp_path / "case.sqlite"
    write_sqlite(target, [event], [alert])
    with sqlite3.connect(target) as db:
        assert db.execute("SELECT count(*) FROM alert_evidence").fetchone()[0] == 1
        assert (
            json.loads(db.execute("SELECT json FROM alerts").fetchone()[0])["disposition"]
            == "needs_review"
        )


def test_schema_rejects_empty_evidence_array(raw_events, source):
    event = normalize_event(raw_events[0], source)
    alert = normalize_alert(
        {"document": {"data": raw_events[0]}, "id": "71ce3d7f-3862-42a2-b2f2-0ff10319b2db"},
        source,
        {event["evidence_id"]: event},
    )
    alert["evidence_ids"] = []
    envelope = {
        "schema_version": "1.0",
        "run_id": "test",
        "generated_at": "2026-01-01T00:00:00Z",
        "sources": [source],
        "alerts": [alert],
    }
    with pytest.raises(ValidationError):
        validate_alerts(envelope)


def test_stable_id_is_key_order_independent():
    assert stable_id("x-", {"a": 1, "b": 2}) == stable_id("x-", {"b": 2, "a": 1})
