# GitHub preparation

Prepared on 2026-12-13; wording reviewed on 2026-12-15.

- GPL-3.0-only covers original contributions. LICENSE and NOTICE retain upstream
  credits, mapping changes, DRL-1.1 and dataset license references.
- Raw EVTX, private inventory, downloaded tools and run outputs are excluded.
- The editable package rebuilt with license metadata. All 48 tests passed after
  preparation; the targeted release check found no issues in Git-eligible files.
- JSON examples use LF newlines. The release check compares the demo bytes with
  the source hash in its example export.
- The 30 historical PNGs were reviewed; they show public samples and lab commands.
  Six dashboard JPEGs and the walkthrough use synthetic data. Historical screenshots
  retain the original run's wording, hashes and evidence IDs.
- Local commits use a noreply email. The source ZIP and checksum are under ignored
  `dist/`; the ZIP contains committed project files only.

The release check covers selected text patterns, paths and file types, not every
possible secret. Images and video are reviewed separately. The repository was published
on 2026-12-15 and [Verify lab passed](https://github.com/Cuong-VnC/windows-threat-hunting/actions/runs/49504838689).
See the
[publication guide](../../docs/GITHUB_RELEASE_VI.md).
