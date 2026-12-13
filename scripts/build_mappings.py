"""Derive the MVP mappings from the preserved, corrected Chainsaw mapping."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def main():
    original = yaml.safe_load(
        (ROOT / "config/sigma-event-logs-case002.yml").read_text(encoding="utf-8-sig")
    )
    fields = original["groups"][0]["fields"]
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
    print("Wrote explicit EVTX/JSON MVP mappings; teaching mappings unchanged.")


if __name__ == "__main__":
    main()
