# Licensing and attribution

The repository's default license for original project contributions is
**GPL-3.0-only**. The full unmodified text is in [LICENSE](../LICENSE); scope,
third-party attribution and modifications are in [NOTICE](../NOTICE).

GPLv3 allows use, modification and distribution, including commercial use. Sharing
covered modified works carries source-availability, license/notice-preservation
and change-notice requirements. This choice fits the existing GPL Chainsaw-derived
mappings; it does not make every separately downloaded tool part of this license.
See [GitHub's GPLv3 summary](https://choosealicense.com/licenses/gpl-3.0/) and the
actual LICENSE text for the terms.

| Material | Treatment in this release |
| --- | --- |
| Original Python/PowerShell, local rules, schema, synthetic examples and original prose | GPL-3.0-only default |
| Four modified Chainsaw mappings | Upstream GPLv3 text and source credit retained; modification summary in NOTICE |
| Earlier SigmaHQ baseline and its excerpts/results | Florian Roth (Nextron Systems), pinned rule link and DRL-1.1 text retained in NOTICE/licenses |
| Public dataset observations/screenshots | Pinned source/hashes, dataset GPL text and attribution retained |
| Downloaded Chainsaw/Hayabusa/Sigma/EVTX and Python packages | Not bundled; independent upstream terms remain applicable |
| Third-party application UI/logos/trademarks visible in captures | Respective owners retain their rights; no endorsement claimed |

The full upstream Sigma baseline is not claimed as a local rule. The five MVP rules
are scoped implementations of established behaviors with AI assistance; the
log-clear exercise's upstream reference is explicitly credited. The raw source
dataset can be retrieved exactly through the pinned installer rather than shipping
private or unreviewed logs in Git history.

Repository preparation does not publish a release. Publishing a public copy is a
separate step after review. Preserve LICENSE, NOTICE and the licenses/ directory in
source archives. Do not replace the root license with an MIT template while leaving
the GPL-derived mappings without their applicable terms.
