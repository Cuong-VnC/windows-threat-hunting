"""Render a captioned walkthrough from genuine UI screenshots, not a live recording."""

import shutil
import subprocess
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
CHAPTERS = [
    (
        "Project 1 / Offline Windows Investigation",
        "31-mvp-dashboard-alerts.jpg",
        "A three-minute captioned screenshot walkthrough of the implemented lab. "
        "The UI uses original inert synthetic data. No attack code is executed.",
    ),
    (
        "01 / Reproducible input and provenance",
        "31-mvp-dashboard-alerts.jpg",
        "Bootstrap installs pinned dependencies and tools, verifies source SHA-256, "
        "then Chainsaw dumps events and runs five scoped Sigma rules. "
        "The public validation set has 125 records across five separate cases.",
    ),
    (
        "02 / Alerts remain investigation leads",
        "31-mvp-dashboard-alerts.jpg",
        "The demo has eight synthetic records and five alerts. Each alert retains its "
        "rule UUID, severity, ATT&CK context and stable evidence ID. "
        "The public samples produce six alerts; neither count establishes compromise.",
    ),
    (
        "03 / Filter before investigating",
        "35-mvp-dashboard-filter.jpg",
        "Select Event ID 4698 to compare two synthetic task registrations. "
        "Only one matches the hidden SYSTEM tasklist predicate. "
        "Host, account, severity, date and text filters also narrow the view.",
    ),
    (
        "04 / Preserve original UTC ordering",
        "32-mvp-dashboard-timeline.jpg",
        "Timeline records retain UTC and fractional seconds. Record IDs and evidence IDs "
        "locate each source. Temporal proximity alone is not causation. "
        "The real 4698/4699 interval is audit-event separation, not task runtime.",
    ),
    (
        "05 / Inspect the source evidence",
        "33-mvp-dashboard-evidence.jpg",
        "The Evidence tab links an alert back to the original parsed record and source "
        "hash. Task XML is parsed for review, never executed. "
        "Missing user context remains unknown rather than being invented.",
    ),
    (
        "06 / Export and validate the handoff",
        "34-mvp-dashboard-export.jpg",
        "Export schema-validated alerts.json for Project 2, plus CSV and SQLite evidence. "
        "Exports contain the full run. The manifest records tool, rule, mapping and "
        "artifact hashes; a changed artifact fails integrity checks.",
    ),
    (
        "07 / Verification and honest limits",
        "31-mvp-dashboard-alerts.jpg",
        "48 automated checks passed locally. A genuine legitimate inventory task yielded "
        "zero alerts and was cleaned up with audit state restored. "
        "Known limit: equivalent CDATA task XML can be missed. "
        "No production FPR or recall is claimed.",
    ),
]


def main():
    executable = shutil.which("ffmpeg")
    if not executable:
        raise SystemExit("Install FFmpeg separately to render this optional video artifact")
    output = ROOT / "demo"
    output.mkdir(exist_ok=True)
    frames = ROOT / "reports/runs/demo-video-frames"
    frames.mkdir(exist_ok=True)
    regular = ImageFont.truetype("C:/Windows/Fonts/segoeui.ttf", 26)
    heading = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", 32)
    small = ImageFont.truetype("C:/Windows/Fonts/segoeui.ttf", 20)
    files = []
    for number, (title, screenshot, caption) in enumerate(CHAPTERS, 1):
        canvas = Image.new("RGB", (1280, 720), "#0e1625")
        draw = ImageDraw.Draw(canvas)
        draw.text((35, 25), title, font=heading, fill="#edf4ff")
        draw.line((35, 85, 1245, 85), fill="#32c9ad", width=3)
        ui = Image.open(ROOT / "screenshots" / screenshot).convert("RGB")
        ui.thumbnail((690, 535), Image.Resampling.LANCZOS)
        canvas.paste(ui, (30, 105))
        y = 115
        for line in textwrap.wrap(caption, width=36):
            draw.text((755, y), line, font=regular, fill="#d1def2")
            y += 38
        draw.text(
            (35, 674),
            "Actual UI screenshots / synthetic demo / captioned walkthrough",
            font=small,
            fill="#91a7c5",
        )
        draw.text((1160, 674), f"{number:02d} / 08", font=small, fill="#32c9ad")
        frame = frames / f"slide-{number:02d}.png"
        canvas.save(frame)
        files.extend([f"file '{frame.as_posix()}'", "duration 22.5"])
    files.append(f"file '{frame.as_posix()}'")
    listing = frames / "frames.txt"
    listing.write_text("\n".join(files) + "\n", encoding="utf-8")
    subprocess.run(
        [
            executable,
            "-hide_banner",
            "-loglevel",
            "error",
            "-y",
            "-f",
            "concat",
            "-safe",
            "0",
            "-i",
            str(listing),
            "-t",
            "180",
            "-r",
            "12",
            "-c:v",
            "libx264",
            "-preset",
            "fast",
            "-crf",
            "24",
            "-pix_fmt",
            "yuv420p",
            "-movflags",
            "+faststart",
            str(output / "project1-walkthrough.mp4"),
        ],
        check=True,
        timeout=180,
    )
    print(output / "project1-walkthrough.mp4")


if __name__ == "__main__":
    main()
