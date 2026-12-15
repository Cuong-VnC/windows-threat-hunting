"""Build EVTX and JSON mappings from the pinned Chainsaw source."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def main():
    original = yaml.safe_load(
        (ROOT / "tools/chainsaw/mappings/sigma-event-logs-all.yml").read_text(encoding="utf-8-sig")
    )
    for entry in original["extensions"]["preconditions"]:
        if entry["for"].get("logsource.service") == "security":
            entry["filter"] = [
                {"Provider": "Microsoft-Windows-Security-Auditing"},
                {"Provider": "Microsoft-Windows-Eventlog", "int(EventID)": 1102},
            ]
    fields = original["groups"][0]["fields"]
    task_index = next(i for i, field in enumerate(fields) if field["from"] == "TaskName")
    fields.insert(
        task_index + 1,
        {
            "from": "TaskContent",
            "to": "Event.EventData.TaskContent",
            "visible": False,
        },
    )
    additions = {
        "ClearSubjectSid": "Event.UserData.LogFileCleared.SubjectUserSid",
        "TaskContent": "Event.EventData.TaskContent",
        "SamAccountName": "Event.EventData.SamAccountName",
        "PrimaryGroupId": "Event.EventData.PrimaryGroupId",
        "ScriptBlockText": "Event.EventData.ScriptBlockText",
    }
    known = {field["from"] for field in fields}
    for name, target in additions.items():
        if name not in known:
            fields.append({"from": name, "to": target, "visible": False})
    original["name"] = "WTH MVP mapping derived from Chainsaw 2.18.1"
    target = ROOT / "config/mappings"
    target.mkdir(exist_ok=True)
    header = (
        "# Derived from WithSecure Chainsaw 2.18.1 (GPL-3.0).\n"
        "# See ../chainsaw-LICENCE.txt and docs/THIRD_PARTY.md.\n"
        "# Modified 2026-12-13: MVP fields, scoped provider filter and JSON input paths.\n"
        "# Upstream revision and modifications: repository NOTICE.\n"
    )
    (target / "evtx.yml").write_text(
        header + yaml.safe_dump(original, sort_keys=False), encoding="utf-8"
    )
    json_mapping = yaml.safe_load(yaml.safe_dump(original))
    json_mapping["kind"] = "json"
    for group in json_mapping["groups"]:
        group["timestamp"] = "Event.System.TimeCreated_attributes.SystemTime"
        for field in group["fields"]:
            if field["to"] == "Event.System.Provider":
                field["to"] = "Event.System.Provider_attributes.Name"
    (target / "json.yml").write_text(
        header + yaml.safe_dump(json_mapping, sort_keys=False), encoding="utf-8"
    )
    print("Wrote EVTX and JSON mappings from the pinned Chainsaw source.")


if __name__ == "__main__":
    main()
