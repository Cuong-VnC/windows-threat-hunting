"""Normalize evidence and adapt Chainsaw output without executing event content."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
import sqlite3
import subprocess
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
LEVELS = ["informational", "low", "medium", "high", "critical"]


def read_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n"
    )


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stable_id(prefix: str, *parts) -> str:
    encoded = json.dumps(parts, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return prefix + hashlib.sha256(encoded.encode()).hexdigest()[:24]


def utc_timestamp(value: str) -> str:
    """Normalize offset while retaining the source's sub-microsecond decimal digits."""
    if not isinstance(value, str):
        raise ValueError("Event timestamp must be an explicit ISO-8601 string")
    match = re.fullmatch(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|[+-]\d\d:\d\d)", value)
    if not match:
        raise ValueError(f"Missing timezone or unsupported event timestamp: {value!r}")
    whole, fraction, zone = match.groups()
    instant = datetime.fromisoformat(whole + ("+00:00" if zone == "Z" else zone))
    normalized = instant.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S")
    fraction = (fraction or "").rstrip("0").rstrip(".")
    return normalized + fraction + "Z"


def field_value(value):
    if isinstance(value, dict):
        return value.get("#text", value.get("Value"))
    return value


def time_key(timestamp: str) -> str:
    whole, _, fraction = timestamp.removesuffix("Z").partition(".")
    return whole + "." + fraction.ljust(9, "0")


def event_parts(raw: dict) -> tuple[dict, dict, dict]:
    event = raw.get("Event")
    if not isinstance(event, dict) or not isinstance(event.get("System"), dict):
        raise ValueError("Expected a Windows event object with Event.System")
    system = event["System"]
    data = event.get("EventData") or {}
    subject = (event.get("UserData") or {}).get("LogFileCleared") or data
    if not isinstance(data, dict) or not isinstance(subject, dict):
        raise ValueError("Unsupported EventData layout; expected named fields")
    return system, data, subject


def normalize_event(raw: dict, source: dict) -> dict:
    system, data, subject = event_parts(raw)
    timestamp_field = system.get("TimeCreated_attributes") or system.get("TimeCreated")
    timestamp = (
        timestamp_field.get("SystemTime") if isinstance(timestamp_field, dict) else timestamp_field
    )
    provider = system.get("Provider_attributes") or system.get("Provider")
    provider = provider.get("Name") if isinstance(provider, dict) else provider
    try:
        event_id = int(field_value(system.get("EventID")))
        record_id = int(field_value(system.get("EventRecordID")))
    except (TypeError, ValueError) as error:
        raise ValueError("Missing/invalid EventID or EventRecordID") from error
    domain, name = subject.get("SubjectDomainName"), subject.get("SubjectUserName")
    user = f"{domain}\\{name}" if domain and name else name
    host, channel = system.get("Computer"), system.get("Channel")
    if not host or not channel or not provider:
        raise ValueError("Host, channel and provider are required for evidence attribution")
    return {
        "evidence_id": stable_id("ev-", source["sha256"], host, channel, record_id, raw),
        "source_id": source["source_id"],
        "source_sha256": source["sha256"],
        "source_file": source["file_name"],
        "timestamp": utc_timestamp(timestamp),
        "host": host,
        "channel": channel,
        "provider": provider,
        "event_id": event_id,
        "record_id": record_id,
        "user": user,
        "user_sid": subject.get("SubjectUserSid"),
        "logon_id": subject.get("SubjectLogonId"),
        "synthetic": source["synthetic"],
        "data": data,
        "raw": raw,
    }


def task_summary(content: str) -> dict:
    """Read known task fields; reject declarations; never register or run a task."""
    if not content:
        return {}
    if len(content) > 2_000_000 or re.search(r"<!\s*(DOCTYPE|ENTITY)", content, re.I):
        raise ValueError("Task XML declarations or excessive input are not accepted")
    try:
        document = ET.fromstring(content)
    except ET.ParseError as error:
        raise ValueError("Malformed task XML") from error
    namespace = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    paths = {
        "user_id": "t:Principals/t:Principal/t:UserId",
        "run_level": "t:Principals/t:Principal/t:RunLevel",
        "logon_type": "t:Principals/t:Principal/t:LogonType",
        "hidden": "t:Settings/t:Hidden",
        "command": "t:Actions/t:Exec/t:Command",
        "arguments": "t:Actions/t:Exec/t:Arguments",
        "start_boundary": "t:Triggers/t:CalendarTrigger/t:StartBoundary",
    }
    return {name: document.findtext(path, namespaces=namespace) for name, path in paths.items()}


def extract_iocs(data: dict) -> list[dict]:
    """Extract leads only. No DNS, URL visits, file downloads or TI requests."""
    text = json.dumps(data, ensure_ascii=False)
    found = {}
    for match in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])", text):
        try:
            address = ipaddress.ip_address(match)
            found[("ipv4", match)] = {
                "type": "ipv4",
                "value": match,
                "scope": "public" if address.is_global else "non_public",
            }
        except ValueError:
            continue
    for value in re.findall(r"https?://[^\s<>\"'\\]+", text):
        value = value.rstrip(".,);]")
        found[("url", value)] = {"type": "url", "value": value, "scope": "unclassified"}
        try:
            hostname = urlsplit(value).hostname
        except ValueError:
            hostname = None
        if hostname:
            found[("domain", hostname)] = {
                "type": "domain",
                "value": hostname,
                "scope": "unclassified",
            }
    for value in re.findall(r"\b(?:[A-Fa-f0-9]{64}|[A-Fa-f0-9]{32})\b", text):
        kind = "sha256" if len(value) == 64 else "md5"
        found[(kind, value.lower())] = {
            "type": kind,
            "value": value.lower(),
            "scope": "not_applicable",
        }
    return [found[key] for key in sorted(found)]


def normalize_alert(hit: dict, source: dict, evidence: dict[str, dict]) -> dict:
    raw = hit.get("document", {}).get("data")
    if not isinstance(raw, dict):
        raise ValueError("Chainsaw detection lacks original document.data")
    event = normalize_event(raw, source)
    if event["evidence_id"] not in evidence:
        raise ValueError("Detection evidence is not present in the normalized event collection")
    rule_id = hit.get("id")
    if not rule_id:
        raise ValueError("Detection rule ID is required")
    tags = hit.get("tags") or []
    techniques = sorted(
        {tag[7:].upper() for tag in tags if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", tag, re.I)}
    )
    level = hit.get("level", "medium")
    if level not in LEVELS:
        raise ValueError(f"Unknown detection severity: {level}")
    return {
        "alert_id": stable_id("al-", rule_id, event["evidence_id"]),
        "rule_id": rule_id,
        "rule_title": hit.get("name") or "Untitled rule",
        "level": level,
        "rule_status": hit.get("status") or "unknown",
        "timestamp": event["timestamp"],
        "host": event["host"],
        "user": event["user"],
        "event_id": event["event_id"],
        "evidence_ids": [event["evidence_id"]],
        "attack_techniques": techniques,
        "iocs": extract_iocs(event["data"]),
        "disposition": "needs_review",
        "synthetic": source["synthetic"],
    }


def execute_chainsaw(arguments: list[str], *, timeout: int = 120) -> dict:
    executable = ROOT / "tools/chainsaw/chainsaw.exe"
    if not executable.is_file():
        raise FileNotFoundError("Chainsaw is missing; run scripts/bootstrap.ps1 first")
    completed = subprocess.run(
        [str(executable), "--no-banner", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    record = {
        "arguments": arguments,
        "exit_code": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    if completed.returncode:
        raise RuntimeError(
            f"Chainsaw failed ({completed.returncode}): {completed.stderr or completed.stdout}"
        )
    return record


def validate_alerts(envelope: dict) -> None:
    from jsonschema import Draft202012Validator, FormatChecker

    schema = read_json(ROOT / "config/schemas/alerts.schema.json")
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(envelope)


def write_sqlite(path: Path, events: list[dict], alerts: list[dict]) -> None:
    with sqlite3.connect(path) as database:
        database.execute("PRAGMA foreign_keys=ON")
        database.executescript("""
            CREATE TABLE events (evidence_id TEXT PRIMARY KEY, timestamp TEXT NOT NULL,
                event_id INTEGER NOT NULL, host TEXT NOT NULL, user TEXT, json TEXT NOT NULL);
            CREATE TABLE alerts (alert_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL,
                level TEXT NOT NULL, json TEXT NOT NULL);
            CREATE TABLE alert_evidence (alert_id TEXT REFERENCES alerts(alert_id),
                evidence_id TEXT REFERENCES events(evidence_id), PRIMARY KEY(alert_id,evidence_id));
            CREATE INDEX event_time_host ON events(timestamp,host);
        """)
        database.executemany(
            "INSERT INTO events VALUES (?,?,?,?,?,?)",
            [
                (
                    e["evidence_id"],
                    e["timestamp"],
                    e["event_id"],
                    e["host"],
                    e["user"],
                    json.dumps(e),
                )
                for e in events
            ],
        )
        database.executemany(
            "INSERT INTO alerts VALUES (?,?,?,?)",
            [(a["alert_id"], a["rule_id"], a["level"], json.dumps(a)) for a in alerts],
        )
        database.executemany(
            "INSERT INTO alert_evidence VALUES (?,?)",
            [(a["alert_id"], evidence_id) for a in alerts for evidence_id in a["evidence_ids"]],
        )


def write_csv(path: Path, rows: list[dict], columns: list[str]) -> None:
    with path.open("w", newline="", encoding="utf-8-sig") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            safe = {}
            for key in columns:
                value = row.get(key)
                if isinstance(value, (list, dict)):
                    value = json.dumps(value, ensure_ascii=False)
                if isinstance(value, str) and (
                    value.lstrip().startswith(("=", "+", "-", "@"))
                    or value.startswith(("\t", "\r"))
                ):
                    value = "'" + value
                safe[key] = value
            writer.writerow(safe)


def run_pipeline(input_path: Path, output: Path | None = None, *, synthetic=False) -> dict:
    input_path = input_path.resolve(strict=True)
    if input_path.suffix.lower() not in {".evtx", ".json"}:
        raise ValueError("Only EVTX and raw Windows-event JSON inputs are supported")
    if input_path.stat().st_size > 100 * 1024 * 1024:
        raise ValueError("MVP input limit is 100 MiB per file; split large datasets first")
    output = (
        output
        or ROOT
        / "reports/runs"
        / ("pipeline-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + uuid.uuid4().hex[:6])
    ).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source_hash = digest_file(input_path)
    source = {
        "source_id": "src-" + source_hash[:24],
        "file_name": input_path.name,
        "sha256": source_hash,
        "synthetic": bool(synthetic),
    }
    run = {
        "schema_version": "1.0",
        "run_id": output.name,
        "state": "running",
        "created_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "sources": [source],
        "commands": [],
        "synthetic": bool(synthetic),
    }
    try:
        if input_path.suffix.lower() == ".evtx":
            dump_path = output / "chainsaw-events.json"
            run["commands"].append(
                execute_chainsaw(["dump", str(input_path), "--json", "--output", str(dump_path)])
            )
            raw_events = read_json(dump_path)
            mapping = ROOT / "config/mappings/evtx.yml"
        else:
            raw_events = read_json(input_path)
            mapping = ROOT / "config/mappings/json.yml"
        if not isinstance(raw_events, list):
            raise ValueError("Raw JSON must contain an array of Windows events")
        if not raw_events:
            raise ValueError("Empty event input is not a valid negative-control run")
        if any(raw.get("lab_metadata", {}).get("synthetic") is True for raw in raw_events):
            source["synthetic"] = True
            run["synthetic"] = True
        events = [normalize_event(raw, source) for raw in raw_events]
        events.sort(key=lambda e: (time_key(e["timestamp"]), e["evidence_id"]))
        evidence = {event["evidence_id"]: event for event in events}
        if len(evidence) != len(events):
            raise ValueError("Input contains duplicate source records; review before importing")
        hunt_path = output / "chainsaw-hunt.json"
        run["commands"].append(
            execute_chainsaw(
                [
                    "hunt",
                    str(input_path),
                    "-s",
                    str(ROOT / "rules/mvp"),
                    "--mapping",
                    str(mapping),
                    "--json",
                    "--output",
                    str(hunt_path),
                ]
            )
        )
        hits = read_json(hunt_path)
        if not isinstance(hits, list):
            raise ValueError("Chainsaw hunt output is not an array")
        unique_alerts = {}
        for hit in hits:
            alert = normalize_alert(hit, source, evidence)
            unique_alerts[alert["alert_id"]] = alert
        alerts = sorted(
            unique_alerts.values(), key=lambda a: (time_key(a["timestamp"]), a["alert_id"])
        )
        envelope = {
            "schema_version": "1.0",
            "run_id": run["run_id"],
            "generated_at": run["created_at"],
            "sources": [source],
            "alerts": alerts,
        }
        validate_alerts(envelope)
        write_json(output / "events.json", {"schema_version": "1.0", "events": events})
        write_json(output / "alerts.json", envelope)
        write_csv(
            output / "timeline.csv",
            events,
            [
                "timestamp",
                "host",
                "user",
                "event_id",
                "record_id",
                "provider",
                "evidence_id",
                "source_file",
                "synthetic",
            ],
        )
        write_csv(
            output / "alerts.csv",
            alerts,
            [
                "timestamp",
                "host",
                "user",
                "rule_id",
                "rule_title",
                "level",
                "evidence_ids",
                "disposition",
                "synthetic",
            ],
        )
        write_sqlite(output / "evidence.sqlite", events, alerts)
        run.update(
            state="complete",
            event_count=len(events),
            alert_count=len(alerts),
            rule_ids=sorted({alert["rule_id"] for alert in alerts}),
            mapping_sha256=digest_file(mapping),
            rule_sha256={
                p.name: digest_file(p) for p in sorted((ROOT / "rules/mvp").glob("*.yml"))
            },
        )
        run["tool"] = {
            "name": "Chainsaw",
            "sha256": digest_file(ROOT / "tools/chainsaw/chainsaw.exe"),
            "version_output": execute_chainsaw(["--version"])["stdout"].strip(),
        }
        run["artifacts"] = {
            name: digest_file(output / name)
            for name in (
                "events.json",
                "alerts.json",
                "timeline.csv",
                "alerts.csv",
                "evidence.sqlite",
                "chainsaw-hunt.json",
            )
        }
    except Exception as error:
        run.update(state="failed", error=str(error))
        raise
    finally:
        write_json(output / "manifest.json", run)
    return {"path": str(output), **run}


def load_bundle(path: Path) -> tuple[dict, list[dict], list[dict]]:
    manifest = read_json(path / "manifest.json")
    if manifest.get("state") != "complete":
        raise ValueError("Run is incomplete or failed; it cannot be displayed as success")
    for name, expected_hash in manifest.get("artifacts", {}).items():
        candidate = (path / name).resolve()
        if not candidate.is_relative_to(path.resolve()) or digest_file(candidate) != expected_hash:
            raise ValueError(f"Artifact integrity check failed: {name}")
    events = read_json(path / "events.json")["events"]
    envelope = read_json(path / "alerts.json")
    validate_alerts(envelope)
    ids = {e["evidence_id"] for e in events}
    if any(not set(a["evidence_ids"]).issubset(ids) for a in envelope["alerts"]):
        raise ValueError("Alert references missing evidence")
    return manifest, events, envelope["alerts"]
