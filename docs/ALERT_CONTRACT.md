# Alert format, version 1.0

Project 2 reads `alerts.json`. Validate it against
[alerts.schema.json](../config/schemas/alerts.schema.json).

| Field | Contents |
| --- | --- |
| `schema_version` | `1.0` |
| `run_id`, `generated_at` | Analysis run ID and generation time |
| `sources` | Source ID, filename, SHA-256 and synthetic flag |
| `alerts` | Rule ID/title/status/severity, UTC time, host, nullable user, Event ID, evidence IDs, ATT&CK tags, IOC leads and synthetic flag |

Alerts start with `disposition: needs_review`. An empty alert array is valid after
successful processing of a non-empty input.

## Evidence and time

An evidence ID combines the source hash, host, channel, Record ID and parsed record.
An alert ID combines its rule UUID and evidence ID. Identical input yields identical
IDs; changing a fixture changes its IDs. Run generation time is separate from event time.

UTC timestamps retain up to nine fractional digits. Required time, host and record
metadata must be present. A missing account remains null.

`events.json` includes the parsed source records. `evidence.sqlite` links alerts to
events through foreign keys. `manifest.json` records commands, exit codes, tool
version and source/rule/mapping/output hashes. The viewer checks output hashes before
loading. These checks detect file changes; they are not signed authenticity proofs.

## IOC leads and exports

IP addresses, URLs, domains and hash-like strings are extracted locally. No reputation
service is queried. Namespace URLs in XML may appear as leads and need review.

Downloads include the full selected run. CSV cells with formula prefixes are escaped.
The dashboard runs on loopback for a single trusted user and has no authentication.
