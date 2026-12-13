"""Small explicit CLI; event text never becomes a shell command."""

import argparse
import json
from pathlib import Path

from wth.core import ROOT, read_json, run_pipeline, validate_alerts


def main() -> int:
    parser = argparse.ArgumentParser(prog="wth", description="Offline Windows investigation lab")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Analyze one EVTX or Windows-event JSON file")
    run.add_argument("input", type=Path)
    run.add_argument("--output", type=Path)
    run.add_argument("--synthetic", action="store_true", help="Mark derived/test input explicitly")
    demo = commands.add_parser("demo", help="Build the labeled synthetic offline demo")
    demo.add_argument("--output", type=Path)
    validate = commands.add_parser("validate", help="Validate a Project 2 alert envelope")
    validate.add_argument("input", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "validate":
            validate_alerts(read_json(args.input))
            print("PASS: alerts.json schema and formats")
        else:
            source = args.input if args.command == "run" else ROOT / "data/samples/demo-events.json"
            result = run_pipeline(
                source, args.output, synthetic=(args.command == "demo" or args.synthetic)
            )
            print(
                json.dumps(
                    {
                        key: result[key]
                        for key in ("path", "state", "event_count", "alert_count", "synthetic")
                    },
                    indent=2,
                )
            )
        return 0
    except (ValueError, OSError, RuntimeError) as error:
        parser.exit(1, f"ERROR: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
