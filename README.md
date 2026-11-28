# Fake verified contracts: when the source is the bytecode

A contract can obtain a Sourcify runtime match by submitting a Yul wrapper
that spells out its deployed bytecode as a hex literal. The wrapper reproduces
the bytes while leaving the program's logic buried in those bytes. A user who
interprets “verified” as “the original, inspectable program is available” can
therefore draw a stronger conclusion than the verification supports.

This repository documents that problem, its significance, the evidence for its
scale, and possible mitigations. It also provides a detector and a reproducible
survey. “Fake verified” describes the misleading interpretation of a verification
label; it does not imply that every byte dump is fraudulent.

## The problem

Recompilation is a useful test: compile submitted sources and compare the result
with deployed bytecode. Sourcify distinguishes
[Exact Matches from Matches](https://docs.sourcify.dev/docs/exact-match-vs-match/),
including whether source fingerprints match. Runtime and creation matches are
also separate facts.

But a compiler input can contain the output itself. Yul's
[`verbatim` facility](https://docs.soliditylang.org/en/latest/yul.html#verbatim)
allows raw bytecode inside a program. A wrapper using
`verbatim_0i_0o(hex"...")` can emit the supplied bytes directly. Such a match does
not recover the functions, control flow, names, or intent of the original
assembly or higher-level source.

The concern is the meaning carried by verification to its consumers. Matching
bytes does not prove that the submitted files are the original source, that
they explain the contract, or that the contract is safe. Our demonstrated
wrappers obtain runtime Matches; they do not demonstrate obtaining an Exact
Match to an existing Solidity source fingerprint.

## Why it matters

- **Reviewability:** a hex dump can leave a reviewer doing essentially the same
  reverse engineering as with an unverified contract.
- **Trust signals:** a wallet, explorer, registry, or automated agent that treats
  any verification status as evidence of source transparency can overstate what
  is available. This is a potential downstream failure, not a claim that every
  consumer currently behaves this way.
- **Analysis coverage:** tools expecting Solidity functions and source structure
  may gain little from a wrapper whose behavior is hidden in a literal. A
  successful bytecode comparison is not a substitute for analyzing that behavior.
- **Source provenance:** unsupported source languages can encourage transparent
  byte-dump workarounds even for legitimate contracts. Making the real build
  reproducible is more useful than merely archiving its output inside Yul.

Submitting a wrapper does not change deployed code or confer control of a
contract. These findings establish a transparency and interpretation problem;
they do not establish malicious intent, stolen funds, or an on-chain exploit.

## Evidence

Two Ethereum mainnet examples were checked against the live Sourcify API on
November 13, 2026:

- **EIP-7002 withdrawal requests**, `0x00000961Ef480Eb55e80D19ad83579A64c007002`:
  a Yul `WithdrawalRequestPredeploy` compiled with solc 0.8.30. The API reports
  a runtime `match`, no creation match, and verification time
  `2026-05-28T23:49:21Z`. See the [API record](https://sourcify.dev/server/v2/contract/1/0x00000961Ef480Eb55e80D19ad83579A64c007002?fields=all)
  and [source/bytecode fixture](tests/fixtures/eip7002.json).
- **EIP-4788 beacon roots**, `0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02`:
  our controlled submission uses a Yul `BeaconRootsPredeploy` with solc 0.8.35,
  optimizer disabled. The API reports a runtime `match`, no creation match, and
  verification time `2026-11-13T08:00:35Z`. Its source explicitly identifies the
  byte-dump workaround and links to the real geas program. See the
  [API record](https://sourcify.dev/server/v2/contract/1/0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02?fields=all)
  and [complete wrapper/bytecode fixture](tests/fixtures/eip4788.json).

These examples demonstrate the mechanism on legitimate system contracts. They
do not demonstrate deception by their authors. The tests reproduce high literal
coverage for both and contrast them with ordinary WETH9 and Uniswap V2 sources.

## Magnitude

**The source-content scan and 20-file spot check are complete.** The November
13, 2026 export contains 6,657,560 source records. The scan selected **4,224
distinct data-heavy source files**, linked to **15,581 compilations** and
**828,834 verification/deployment rows** across **149 chains**. Those rows
represent **828,729 distinct (chain, address) pairs**. Four selected source
hashes have no compilation link in the export; their path and compilation fields
are empty in the file listing. See [counts](results/summary.json),
[selected files](results/source-files.csv), and the
[compressed deployment listing](results/source-dominated-deployments.csv.gz).

“Mostly” means **more than 50% of non-comment, non-whitespace source characters
are data digits**. Automated classification of all selected files is complete;
semantic interpretation is being developed through family case studies.
Earlier experimental bytecode-coverage counts measure a different
property and are not used as the magnitude of source dominance.

**The deployment count is not a count of fake verifications.** Three compilations
named `Groth16ProofVerifier`, `FakeProofVerifier`, and `ProofVerifierRouter`
account for 781,067 rows. Their selected dependencies include RISC Zero's
`ControlID.sol` (two constants) and `Util.sol` (byte-order bit masks). A
[live source check](https://sourcify.dev/server/v2/contract/11155420/0x5ca24e35f4189854965716317982951259166820?fields=all)
confirms these ordinary uses of hex literals. They illustrate how a data-heavy
dependency can trigger the screen without making the submitted program an
opaque bytecode wrapper.

The [20-file source review](results/review-method.md) checked ten selected and
ten unselected files against the live API; all hashes and measured scores
matched the export. Among the ten selected files, two PeerCashChunk Yul sources
emit literal runtime payloads. The other eight contain address lists/configuration,
embedded child bytecode, application data, or cryptographic constants. The two
wrappers carry text-like payloads and do not establish deceptive verification.
None of the ten unselected examples showed a literal-runtime wrapper in the
spot check. [Individual records](results/review.json) provide the evidence links
and interpretations. This small sample does not establish population precision,
recall, or malicious-use prevalence.

## Families and actual use

**Current investigation: [malicious contracts on Ethereum mainnet](research/mainnet-search.md).**
No case is promoted as malicious merely because its verified source is opaque.
Reported attacker addresses, actual transaction behavior and verification
provenance take priority over hex-dominance rankings. WorstLLM is not a confirmed
on-chain LLM or malicious application; PeerCashChunk is a data-storage example.

The first corroborated case is
**[NetworkController](families/networkcontroller.md)** on Ethereum mainnet:
independent phishing reports identify the exact address, and chain receipts
confirm reported ETH transfers. Its source is readable Solidity. It demonstrates
malicious use of a verified contract; it does not establish byte-dump verification
abuse or that a verification badge was used in the reported incidents.
The broader lookup found 257 verified addresses present in abuse lists, with
256 others still requiring investigation.

[Family case studies](families/README.md) group related wrappers before counting
independent cases:

- **[WorstLLM](families/worstllm.md):** 34 source hashes and 64 detected deployments
  across mainnet and Hoodi. Its Hoodi engine has five successful calls and one
  failed call; a successful transaction's sampled trace contains 1,250 successful
  calls into 26 family components. Mainnet use is not established by this check.
- **[PeerCashChunk](families/peercash-chunks.md):** 90 Base contracts whose runtime
  payloads reconstruct a 2,204,809-byte HTML/JavaScript demo. All 90 payloads match
  live code at a pinned block. This is on-chain data storage; real user activity
  is not established.

These two families account for 124 of the 163 automated wrapper flags. The top
ten by source opacity are all WorstLLM parts, not ten independent applications.
The next family, PeerCashChunk, illustrates why literal-runtime wrappers must be
interpreted in context before calling them fake source verification.

This is not a prevalence estimate: compilations and deployments have different
denominators, one compilation can appear on multiple chains, and source dominance
does not measure intent or source usefulness. The export also predates our
EIP-4788 submission. The mechanism is demonstrated; its reviewed population
size and false-positive rate remain to be established. No estimate of financial
loss or malicious use is available from this survey.

## Mitigation

The following are proposals, not claims about features already implemented:

1. **Expose what was established.** Keep runtime/creation match status and
   source-fingerprint status visible in UI and API responses. Describe a match
   as reproduction of bytecode; avoid implying an audit, safety, or original
   source provenance when those were not established.
2. **Identify opaque representations.** Add a separate annotation for sources
   dominated by literal bytecode, with the evidence and method behind it.
   Consumers can use that signal when deciding whether source is reviewable.
   Preserve the underlying match result and archived files.
3. **Review rather than blanket-reject.** Use source dominance and `verbatim` as triage
   signals. Embedded child-contract code, constants, and legitimate assembly
   require context. A hard ban on `verbatim` alone misses other encodings and
   penalizes valid uses; a character-fraction cutoff is not a proof of abuse.
4. **Make real builds available.** Support reproducible assembly-language
   verification, including geas, with source files, toolchain versions, build
   settings, and provenance. Related: [Sourcify geas support](https://github.com/argotorg/sourcify/issues/3066).
   This improves the evidence available without guaranteeing readability or safety.
5. **Fix downstream assumptions.** Wallets, explorers, analysis tools, and agents
   should assess the available source and match type before treating a contract
   as transparent or suitable for source-level analysis. Track coverage gaps
   explicitly when behavior remains inside opaque bytes.

Encoding the same bytes differently can evade a literal detector. Durable
mitigation combines precise verification claims, better provenance, and source
review rather than treating one heuristic as a security boundary.

## Reproduce the survey

The detector is one instrument for measuring the problem. A deployment is listed
if any source file associated with its compilation is dominated by data digits.
This means a selected dependency can flag a deployment whose main source is
ordinary code; the output identifies the file and requires interpretation.

```sh
python3 -m venv .venv
.venv/bin/pip install duckdb numpy pytest
.venv/bin/python -m pytest -q tests
.venv/bin/python download.py data --sources-only
.venv/bin/python source_scan.py data results --threshold 0.5 --memory 8GB
```

The downloader retrieves six tables from the public Sourcify v2 Parquet export
with `--sources-only`, omitting the `code` table. The source survey does not
read bytecode. Outputs are `source-files.csv` (selected files
with their fractions and compilation identifiers), `source-dominated-deployments.csv`
(associated verified deployments), and `summary.json` (counts).

## Method and limits

For each source, strip `//`, `/* ... */` and `#` comments while preserving quoted
strings. Exclude whitespace from the denominator. Count data digits in `hex"..."`,
`hex'...'`, `0x...`, `0b...`, and quoted strings made entirely of hex digits,
whitespace or underscores. A literal must contain at least eight digits;
underscores and whitespace do not contribute to its digit count. Divide the
total data digits by the source-character denominator and compare at full
precision. Empty/comment-only files are not selected; exactly 50% is not selected.

Ordinary constants, test vectors, embedded child-contract bytecode and unrelated
hex strings can trigger the measure. Base64, arithmetic encodings and shorter
literals can evade it. The lexical comment rules are a heuristic across source
languages, not a full parser. Dominance does not establish that data is executable
bytecode or that it matches the deployment.

`source-work-v1/` caches scores. Use a fresh output directory if the snapshot or
detector changes. The older `scan.py` and `verify_results.py` remain available
for the separate bytecode-coverage experiment; they are not the source survey.

## Full source analysis on pellow

The full analysis completed successfully on November 13, 2026 at 17:51 CET.
All 4,224 selected sources were classified: 163 literal-runtime wrapper candidates,
216 embedded-deployment data, 1,574 address data, 932 numeric-constant data, and
1,339 unresolved or unclear-purpose data. Live checks matched 4,174 source hashes;
47 lacked verified-deployment links and three lookups failed. See the
[full summary](results/full-analysis/summary.json) and
[per-source records](results/full-analysis/sources.csv).

The detached `fvc-full-analysis` server job uses the original export and checks
available representative live Sourcify sources. It runs entirely on pellow;
the operator's workstation can disconnect. The server has user lingering enabled.

```sh
.venv/bin/python full_analysis.py data source-out-v2 full-analysis-out --verify-live
```

The job saves source text and one checkpoint record per hash. Lexical categories
distinguish `verbatim` wrappers, embedded deployment data, addresses, numeric
constants, and unresolved literal data. These are automated hypotheses; they
do not replace semantic review or establish maliciousness. Live lookups are
cached per deployment, paced at one second between requests, and retried up to
three times. Failures, changed live sources and missing deployment associations
are reported separately.

Server artifacts are under `~/fake-verified-contracts-data/full-analysis-20261113/`:
`out/progress.json`, `out/records/`, `out/sources.csv`, `out/summary.json`,
`run.log`, `run.err`, `exit-status` and `notification.log`. The CSV and summary
are final outputs; per-source records and progress are available while it runs.
The server launcher attempts an operator notification on success or failure.
The manifest records code and survey-summary hashes; restarting the same command
resumes checkpoints, while changed code or inputs require a fresh output directory.
