"""Verify installation only; do not read events, run detections, or start services."""

import importlib
import importlib.metadata
import json
import subprocess
import sys
from pathlib import Path

from install_tools import ROOT, sha256


def main() -> int:
    failures = []
    print(f"Python: {sys.version.split()[0]}")
    if sys.version_info[:2] != (3, 11):
        failures.append("This lock was verified with Python 3.11.")
    if Path(sys.prefix).resolve() != (ROOT / ".venv").resolve():
        failures.append("Run this check with .venv/Scripts/python.exe.")
    for package, module in [
        ("streamlit", "streamlit"),
        ("pandas", "pandas"),
        ("PyYAML", "yaml"),
        ("jsonschema", "jsonschema"),
        ("python-dotenv", "dotenv"),
        ("pytest", "pytest"),
        ("ruff", None),
    ]:
        try:
            if module:
                importlib.import_module(module)
            print(f"{package}: {importlib.metadata.version(package)}")
        except (ImportError, importlib.metadata.PackageNotFoundError) as error:
            failures.append(f"{package}: {error}")

    config = json.loads((ROOT / "config/lab.json").read_text(encoding="utf-8"))
    lock = json.loads((ROOT / "config/assets.lock.json").read_text(encoding="utf-8"))
    for asset in lock["assets"]:
        suffix = ".zip" if asset["kind"] == "zip" else ".bin"
        archive = ROOT / ".cache/downloads" / (asset["name"] + suffix)
        if not archive.is_file() or sha256(archive) != asset["sha256"]:
            failures.append(f"Missing or modified downloaded asset: {asset['name']}")
        if asset["kind"] == "file":
            installed = ROOT / asset["destination"]
            if not installed.is_file() or sha256(installed) != asset["sha256"]:
                failures.append(f"Missing or modified installed asset: {asset['name']}")

    for name in ("mapping", "upstream_sigma", "sample"):
        if not (ROOT / config[name]).exists():
            failures.append(f"Missing {name}: {config[name]}")

    for name, args, expected in [
        ("chainsaw", ["--version"], lock["chainsaw_version"]),
        ("hayabusa", ["help"], lock["hayabusa_version"]),
    ]:
        try:
            completed = subprocess.run(
                [str(ROOT / config[name]), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=True,
            )
            if expected not in completed.stdout:
                failures.append(f"Unexpected {name} version")
            else:
                print(f"{name}: {expected} (executable starts)")
        except (OSError, subprocess.SubprocessError) as error:
            failures.append(f"{name}: {error}")

    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("PASS: dependencies, pinned downloads, sample hashes and tool startup verified.")
    print("Installation check only. No lab investigation has been performed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
