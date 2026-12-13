"""Create original, inert, explicitly synthetic examples. No event text is executed."""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def event(event_id, record, data=None, provider="Microsoft-Windows-Security-Auditing"):
    result = {
        "Event": {
            "System": {
                "Provider_attributes": {"Name": provider},
                "EventID": event_id,
                "EventRecordID": record,
                "Computer": "LAB-WIN01.example.invalid",
                "Channel": "Security"
                if event_id not in (13, 4104)
                else (
                    "Microsoft-Windows-Sysmon/Operational"
                    if event_id == 13
                    else "Microsoft-Windows-PowerShell/Operational"
                ),
                "TimeCreated_attributes": {
                    "SystemTime": f"2026-01-12T09:{record // 60:02d}:{record % 60:02d}.1234567Z"
                },
            },
            "EventData": data or {},
        },
        "lab_metadata": {"synthetic": True, "source": "Original inert demonstration fixture"},
    }
    return result


def main():
    subject = {
        "SubjectUserName": "analyst",
        "SubjectDomainName": "LAB",
        "SubjectUserSid": "S-1-5-21-100-200-300-1001",
        "SubjectLogonId": "0x1234",
    }
    task = (
        '<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">'
        "<Principals><Principal><UserId>S-1-5-18</UserId></Principal></Principals>"
        "<Settings><Hidden>true</Hidden></Settings><Actions><Exec><Command>cmd.exe</Command>"
        "<Arguments>tasklist</Arguments></Exec></Actions></Task>"
    )
    clear = event(1102, 1, provider="Microsoft-Windows-Eventlog")
    clear["Event"].pop("EventData")
    clear["Event"]["UserData"] = {"LogFileCleared": subject.copy()}
    task_data = {**subject, "TaskName": "\\LAB_Demo_Inventory", "TaskContent": task}
    account = {
        **subject,
        "SamAccountName": "service$",
        "TargetUserName": "service$",
        "PrimaryGroupId": "513",
    }
    powershell = {
        **subject,
        "ScriptBlockText": (
            "Inert training observation: MiniDumpWriteDump and lsass references. "
            "No executable script."
        ),
        "SourceAddress": "198.51.100.10",
    }
    registry = {
        "EventType": "SetValue",
        "TargetObject": (
            "HKLM\\SOFTWARE\\Microsoft\\PowerShell\\1"
            "\\ShellIds\\Microsoft.PowerShell\\ExecutionPolicy"
        ),
        "Details": "Unrestricted",
        "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    }
    examples = [
        clear,
        event(4698, 2, task_data),
        event(4699, 3, task_data),
        event(4720, 4, account),
        event(4104, 5, powershell, "Microsoft-Windows-PowerShell"),
        event(13, 6, registry, "Microsoft-Windows-Sysmon"),
    ]
    visible = {
        **task_data,
        "TaskName": "\\LAB_Authorized_Visible",
        "TaskContent": task.replace("<Hidden>true", "<Hidden>false"),
    }
    examples.extend(
        [
            event(4698, 7, visible),
            event(
                4720,
                8,
                {**account, "SamAccountName": "ordinary_user", "TargetUserName": "ordinary_user"},
            ),
        ]
    )
    path = ROOT / "data/samples/demo-events.json"
    path.write_text(json.dumps(examples, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"Created {len(examples)} inert synthetic records: {path.name}")


if __name__ == "__main__":
    main()
