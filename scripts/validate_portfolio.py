"""Reproduce public cases and the locally collected legitimate control."""

from collections import Counter
from datetime import UTC, datetime

from wth.core import ROOT, load_bundle, read_json, run_pipeline, write_json

CASES = [
    ("case001", "DE_1102_security_log_cleared.evtx", 112, 1),
    ("case002", "temp_scheduled_task_4698_4699.evtx", 2, 1),
    ("case003", "DE_Fake_ComputerAccount_4720.evtx", 2, 2),
    ("case004", "Powershell_4104_MiniDumpWriteDump_Lsass.evtx", 4, 1),
    ("case005", "de_powershell_execpolicy_changed_sysmon_13.evtx", 5, 1),
]


def main():
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    root = ROOT / "reports/runs" / ("validation-" + stamp)
    root.mkdir()
    summary = {"validated_at": stamp, "cases": [], "benign_control": None}
    for name, filename, event_count, alert_count in CASES:
        run = run_pipeline(ROOT / "data/raw/evtx-attack-samples" / filename, root / name)
        assert (run["event_count"], run["alert_count"]) == (event_count, alert_count)
        _, events, alerts = load_bundle(root / name)
        summary["cases"].append(
            {
                "case": name,
                "file_name": filename,
                "source_sha256": run["sources"][0]["sha256"],
                "events": event_count,
                "alerts": alert_count,
                "event_ids": dict(Counter(str(e["event_id"]) for e in events)),
                "first_utc": events[0]["timestamp"],
                "last_utc": events[-1]["timestamp"],
                "alert_records": [
                    {
                        "event_id": a["event_id"],
                        "timestamp": a["timestamp"],
                        "evidence_ids": a["evidence_ids"],
                        "rule_id": a["rule_id"],
                    }
                    for a in alerts
                ],
                "state": "pass",
            }
        )
    captures = sorted((ROOT / "data/raw").glob("benign-task-*/capture.json"))
    captures = [p for p in captures if read_json(p).get("status") == "captured"]
    if captures:
        capture = captures[-1]
        metadata = read_json(capture)
        run = run_pipeline(capture.parent / "admin-visible.evtx", root / "benign")
        assert (run["event_count"], run["alert_count"]) == (1, 0)
        assert metadata["task_removed"] and metadata["audit_restored"]
        assert metadata["last_task_result"] == 0 and metadata["output_exists"]
        summary["benign_control"] = {
            "synthetic": False,
            "events": 1,
            "alerts": 0,
            "last_task_result": 0,
            "output_exists": True,
            "task_removed": True,
            "audit_restored": True,
            "state": "pass",
            "identifiers": "Private host/account omitted",
        }
    write_json(root / "summary.json", summary)
    write_json(ROOT / "reports/validation/public-validation.json", summary)
    print(root)


if __name__ == "__main__":
    main()
