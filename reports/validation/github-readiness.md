# GitHub preparation — 2026-12-13

The original project contributions now have a GPL-3.0-only license with the complete
LICENSE text and NOTICE. Four Chainsaw-derived mappings retain source/revision,
GPL text and modification notices. The Sigma baseline credits Florian Roth
(Nextron Systems) with its pinned source and DRL-1.1 text. Dataset excerpt attribution
and the upstream dataset GPL text are retained. The Hayabusa executable uses RPL-1.5;
it and the other downloaded tools/rules are excluded from the source release.

The editable package rebuilt successfully with the GPL metadata and license files.
All 48 tests passed again after the preparation changes. The release text/path check
returned zero findings for the Git-eligible files. It checks prohibited paths, file
types, file sizes, selected credential formats, local machine identity and the
configured private Git email. It does not guarantee discovery of every secret.
Release preparation also made generated JSON use explicit LF newlines, matching
Git attributes. The bundled synthetic export was regenerated, and the release check
verifies its source hash against the exact demo input bytes. Historical screenshots
retain their original run's evidence identifiers.

All 30 historical PNG screenshots were reviewed in local contact sheets; they show
the public-sample lab and teaching commands. The six dashboard JPEGs and captioned
walkthrough show synthetic data. No raw benign capture or process inventory is part
of the Git candidate set. Historical captures contain generic local paths/account
labels and visible application UI; they are not presented as real attack execution.

The first local commit is prepared with a GitHub noreply email instead of the private
email in the existing Git configuration. Global Git settings are not changed.
The source ZIP and SHA-256 checksum are generated under ignored `dist/`; the ZIP
contains only the committed project files, not the Git directory or local evidence.

No remote is configured and no data has been pushed. Remote GitHub Actions execution
and public repo URL are still pending. A publication guide, proposed About/topics
and release notes are in docs/GITHUB_RELEASE_VI.md and docs/RELEASE_NOTES.md.
