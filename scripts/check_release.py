"""Check files selected for release."""

import argparse
import hashlib
import json
import re
import socket
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = (
    "LICENSE",
    "NOTICE",
    "licenses/DRL-1.1.txt",
    "licenses/EVTX-ATTACK-SAMPLES-GPL.txt",
    "config/chainsaw-LICENCE.txt",
    "README.md",
    "docs/ALERT_CONTRACT.md",
    "docs/RULE_CATALOG.md",
    "docs/TESTING.md",
    "docs/THIRD_PARTY.md",
    ".github/workflows/verify.yml",
    "data/samples/alerts.example.json",
)
FORBIDDEN_SUFFIXES = {
    ".evtx",
    ".evt",
    ".exe",
    ".dll",
    ".pdb",
    ".pem",
    ".key",
    ".pfx",
    ".p12",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".lnk",
    ".zip",
    ".bundle",
}
PATTERNS = {
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "github-token": re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})"),
    "openai-token": re.compile(r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,}"),
    "aws-access-key": re.compile(r"(?:AKIA|ASIA)[A-Z0-9]{16}"),
    "credential-url": re.compile(r"https?://[^\s/:]+:[^\s/@]+@"),
}


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True, capture_output=True).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    names = sorted(
        set(
            name.decode("utf-8")
            for name in git("ls-files", "--cached", "--others", "--exclude-standard", "-z").split(
                b"\0"
            )
            if name
        )
    )
    failures = []
    manifest = []
    private_terms = {socket.gethostname().casefold()}
    email = subprocess.run(
        ["git", "-C", str(ROOT), "config", "--get", "user.email"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    if email and not email.endswith("@users.noreply.github.com"):
        private_terms.add(email.casefold())
    for expected in REQUIRED:
        if expected not in names:
            failures.append({"path": expected, "reason": "required-file-missing"})
    for name in names:
        relative = Path(name)
        file = ROOT / relative
        parts = set(relative.parts)
        forbidden = bool(
            parts
            & {
                ".venv",
                ".cache",
                ".git",
                "__pycache__",
                ".pytest_cache",
                ".ruff_cache",
                ".aws",
                ".ssh",
            }
        )
        forbidden |= relative.suffix.lower() in FORBIDDEN_SUFFIXES
        forbidden |= name.startswith(("reports/runs/", "reports/validation/"))
        forbidden |= relative.name.startswith(".env") and relative.name != ".env.example"
        for prefix in ("data/raw/", "data/processed/", "reports/runs/", "tools/"):
            forbidden |= name.startswith(prefix) and name != prefix + "README.md"
        if forbidden:
            failures.append({"path": name, "reason": "private-or-generated-path"})
            continue
        if file.is_symlink() or not file.resolve().is_relative_to(ROOT.resolve()):
            failures.append({"path": name, "reason": "linked-file"})
            continue
        if not file.is_file():
            failures.append({"path": name, "reason": "candidate-file-missing"})
            continue
        data = file.read_bytes()
        if len(data) > 50 * 1024 * 1024:
            failures.append({"path": name, "reason": "over-50MiB"})
        manifest.append(
            {"path": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        )
        if relative.suffix.lower() in {".png", ".jpg", ".mp4"}:
            continue  # Review media separately; this check does not scan pixels.
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            failures.append({"path": name, "reason": "unexpected-binary"})
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for label, pattern in PATTERNS.items():
                if pattern.search(line):
                    failures.append({"path": name, "line": number, "reason": label})
            if any(term in line.casefold() for term in private_terms if term):
                failures.append({"path": name, "line": number, "reason": "private-local-identity"})
    example_path = ROOT / "data/samples/alerts.example.json"
    demo_path = ROOT / "data/samples/demo-events.json"
    try:
        example = json.loads(example_path.read_text(encoding="utf-8"))
        demo_bytes = demo_path.read_bytes()
        if (
            b"\r" in demo_bytes
            or example["sources"][0]["sha256"] != hashlib.sha256(demo_bytes).hexdigest()
        ):
            failures.append(
                {
                    "path": str(demo_path.relative_to(ROOT)),
                    "reason": "demo-source-hash-or-newline-drift",
                }
            )
        if not example["sources"][0]["synthetic"] or not all(
            alert["synthetic"] for alert in example["alerts"]
        ):
            failures.append(
                {"path": str(example_path.relative_to(ROOT)), "reason": "synthetic-label-missing"}
            )
    except (OSError, ValueError, KeyError, IndexError):
        failures.append({"path": "data/samples", "reason": "invalid-demo-provenance"})
    result = {
        "state": "pass" if not failures else "fail",
        "candidate_files": len(names),
        "bytes": sum(item["bytes"] for item in manifest),
        "findings": failures,
        "files": manifest,
        "limits": (
            "Targeted text/path checks; not exhaustive secret detection. Media reviewed separately."
        ),
    }
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {key: result[key] for key in ("state", "candidate_files", "bytes", "findings")},
            indent=2,
        )
    )
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
