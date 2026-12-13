"""Download pinned lab assets, verify SHA-256, and install inside this repository."""

import hashlib
import json
import shutil
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def contained(path: str) -> Path:
    target = (ROOT / path).resolve()
    if not target.is_relative_to(ROOT):
        raise ValueError(f"Path outside repository: {path}")
    return target


def main() -> None:
    lock = json.loads((ROOT / "config/assets.lock.json").read_text(encoding="utf-8"))
    cache = ROOT / ".cache/downloads"
    cache.mkdir(parents=True, exist_ok=True)
    for asset in lock["assets"]:
        archive = cache / (asset["name"] + (".zip" if asset["kind"] == "zip" else ".bin"))
        if not archive.exists() or sha256(archive) != asset["sha256"]:
            print(f"Downloading {asset['name']} ...", flush=True)
            request = urllib.request.Request(
                asset["url"], headers={"User-Agent": "windows-threat-hunting-lab"}
            )
            with urllib.request.urlopen(request, timeout=120) as response:
                with archive.open("wb") as output:
                    shutil.copyfileobj(response, output)
        if sha256(archive) != asset["sha256"]:
            raise ValueError(f"SHA-256 mismatch: {asset['name']}; asset was NOT installed")
        destination = contained(asset["destination"])
        if asset["kind"] == "zip":
            destination.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(archive) as package:
                for member in package.infolist():
                    parts = Path(member.filename).parts
                    if asset.get("strip_root"):
                        parts = parts[1:]
                    if not parts:
                        continue
                    target = destination.joinpath(*parts).resolve()
                    if not target.is_relative_to(destination):
                        raise ValueError(f"Unsafe archive member: {member.filename}")
                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                    else:
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with package.open(member) as source, target.open("wb") as output:
                            shutil.copyfileobj(source, output)
        else:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(archive, destination)
        print(f"Verified and installed: {asset['name']}", flush=True)


if __name__ == "__main__":
    main()
