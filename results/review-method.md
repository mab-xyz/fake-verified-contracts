# Source spot check, November 13, 2026

Twenty source files were retrieved from the live Sourcify API. Each file's
SHA-256 hash was checked against the export's source hash; its character counts
and selection decision were reproduced using `source_scan.measure`. All twenty
matched. This checks export consistency and interpretation, not independent
implementation of the lexical metric or contract safety.

The ten selected files were drawn from the sorted list of 4,220 selected hashes
with compilation associations using Python `random.Random(20261113).sample`.
The first associated compilation and first listed deployment supplied the API
lookup. The four unassociated selected hashes were excluded from this check.

The unselected examples came from the 100 unselected hashes with smallest
DuckDB `hash(source_hash, 20261113)`, retaining ten with a verified deployment.
Within each hash the link was ordered by chain, address and source path.
These reproducible examples are not a deployment-weighted or preregistered
statistical sample. DuckDB's hash ordering may depend on its version.

## Findings

- Two selected PeerCashChunk Yul files emit a literal payload using `verbatim`.
  Their payloads begin with text-like bytes. This establishes raw-runtime
  wrappers, not that their purpose is to conceal executable EVM logic. Intent
  and the surrounding application were not investigated.
- Five selected files are dominated by address lists or address configuration.
- One selected factory embeds child deployment bytecode while its surrounding
  factory logic remains source code.
- One selected file stores compressed application/game and graphics data.
- One selected Poseidon implementation contains cryptographic constants and
  arithmetic assembly.
- All ten unselected files contain ordinary structured source; the spot check
  found no literal-runtime wrapper among them. Their data fractions range from
  zero to approximately 1.92%. This does not establish detector recall.

The selected examples satisfy the source-dominance criterion. Eight illustrate
why this criterion alone does not identify a raw-runtime wrapper. Even the two
wrappers do not establish deceptive or malicious verification. The two come
from the same project, so treating 2/10 as population prevalence would be
especially misleading. No all-population count of deceptive verifications is
inferred.

Machine-readable records in `review.json` give source hashes, paths, deployment
references, fractions, API URLs and the interpretation for each example. Full
third-party source files are not duplicated here.
