# Third-party tools and data

Third-party inputs are downloaded locally and are not original portfolio work.
Exact assets, URLs and SHA-256 values are recorded in `config/assets.lock.json`.

| Source | Purpose | License reference |
| --- | --- | --- |
| [Chainsaw](https://github.com/WithSecureOpenSource/chainsaw) | EVTX analysis, Sigma mapping | Release `LICENCE` in `tools/chainsaw/` (GPL-3.0) |
| [Hayabusa](https://github.com/Yamato-Security/hayabusa) | Timeline analysis and bundled detection rules/configuration | Executable/source RPL-1.5 (`LICENSE.txt`); bundled rules have separate terms including DRL-1.1 (`rules/LICENSE.md`) |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Community detection rules for reference | Upstream license files in `tools/sigma/`; rules use Detection Rule License 1.1 |
| [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) | Public offline Windows event logs | `LICENSE.GPL` in `data/raw/evtx-attack-samples/` (GPL-3.0) |

Downloaded EVTX paths at the pinned dataset commit:

- `Defense Evasion/DE_1102_security_log_cleared.evtx`
- `Execution/temp_scheduled_task_4698_4699.evtx`
- `Defense Evasion/DE_Fake_ComputerAccount_4720.evtx`
- `Credential Access/Powershell_4104_MiniDumpWriteDump_Lsass.evtx`
- `Defense Evasion/de_powershell_execpolicy_changed_sysmon_13.evtx`

For setup, only EVTX logs and licenses are downloaded from this dataset. No attack
scripts or malware executables are installed. Preserve source attribution and review
license obligations before redistributing any third-party material or derived datasets.
Original project contributions use GPL-3.0-only. See [LICENSE](../LICENSE),
[NOTICE](../NOTICE) and [license scope](LICENSING.md). Upstream GPL and DRL texts
needed for the included adaptations/excerpts are retained in `licenses/` and
`config/chainsaw-LICENCE.txt`; tools, full upstream rules and raw EVTX are not bundled.

The guided log-clear baseline is Sigma rule `d99b79d2-0a6f-4f46-ad8b-260b6e17f982`,
**Florian Roth (Nextron Systems)**, under DRL-1.1. Its pinned source link is in NOTICE.
Historical screenshots/results preserve the provenance of this upstream baseline.
