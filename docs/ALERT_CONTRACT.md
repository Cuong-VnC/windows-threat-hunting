# Alert handoff, schema 1.0

Project 2 consumes the complete `alerts.json` envelope; it does not need to parse
Chainsaw's internal result format. Validate against
[`config/schemas/alerts.schema.json`](../config/schemas/alerts.schema.json).

The envelope contains `schema_version`, `run_id`, `generated_at`, `sources` and `alerts`.
Each source has a stable source ID, original filename, SHA-256 and `synthetic` flag.
Each alert has a stable ID, Sigma UUID/title/status/severity, UTC timestamp, host,
account (nullable), numeric Event ID, evidence IDs, ATT&CK technique tags, IOC leads,
`disposition: needs_review` and `synthetic`. No incident is automatically confirmed.
Empty alert arrays are valid only after a successfully processed, non-empty source.

Evidence IDs bind source hash, host, channel, Record ID and the original parsed
record. Alert IDs bind a rule UUID to its evidence. The same original input produces
the same evidence IDs; modified fixtures deliberately produce different IDs. Run IDs
and generation times identify executions, not event times. All original fractional
second digits are retained up to nine places; missing timezone/host/record metadata
is rejected rather than silently invented. Missing user context remains null.

The companion `events.json` retains parsed raw records and locators. `evidence.sqlite`
stores events, alerts and foreign-key evidence relationships. `manifest.json` records
tool/version/hash, commands and exit codes, source/rule/mapping hashes and output
hashes. The viewer verifies those hashes before loading. These hashes detect ordinary
artifact changes; they are not signatures and do not protect against an adversary who
can rewrite both files and manifest.

IOC extraction is offline string extraction: IP addresses with address scope,
URLs/domains and hash-like strings. These are investigation leads, not reputation
verdicts. XML namespace URLs can appear and must be treated as context, not C2.
The application never visits URLs or executes commands/script blocks from events.

Exports contain the **full selected run**; sidebar filters affect the view only.
CSV values beginning with formula characters are escaped for spreadsheet review.
The dashboard binds only to loopback and is intended for one trusted analyst.
There is no authentication, multi-user tenancy or remote production deployment.
