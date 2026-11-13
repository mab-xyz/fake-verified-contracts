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

**The final population count is pending.** An initial scan of the November 13,
2026 Sourcify v2 export examined 5,978,674 compilations and 6,657,560 source
records. It selected **901 deployment rows associated with 421 compilations
across 32 chains**, using at least 90% runtime or creation literal coverage.

Those numbers are **preliminary screening results**, not 901 confirmed deceptive
contracts. The first filter could miss short literals repeated across bytecode,
and threshold comparisons used rounded coverage. Both defects are corrected;
the full survey is running again. Source review of selected and unselected
examples is also pending. The earlier output remains outside the committed
findings until that validation is complete.

This is not a prevalence estimate: compilations and deployments have different
denominators, one compilation can appear on multiple chains, and literal coverage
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
3. **Review rather than blanket-reject.** Use coverage and `verbatim` as triage
   signals. Embedded child-contract code, constants, and legitimate assembly
   require context. A hard ban on `verbatim` alone misses other encodings and
   penalizes valid uses; a 90% cutoff is not a proof of abuse.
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

The detector is one instrument for measuring the problem. It flags a deployment
when literal hex covers at least 90% of its compilation's runtime or creation
bytecode; each selected source still needs interpretation.

```sh
python3 -m venv .venv
.venv/bin/pip install duckdb pytest
.venv/bin/python -m pytest -q tests
.venv/bin/python download.py data
.venv/bin/python scan.py data results --memory 24GB --threads 8
.venv/bin/python verify_results.py results
```

The downloader retrieves seven tables from the public Sourcify v2 Parquet export
(approximately 107 GiB for the November 13, 2026 snapshot). Outputs are
`byte-dumps.csv` (verified deployments), `candidates.csv` (compilations evaluated),
and `summary.json` (counts). The corrected full survey is running; final counts
and source spot checks are pending.

`verify_results.py` checks counts against the CSVs, threshold decisions, and the
known EIP-7002 mainnet positive. It is silent on success and exits nonzero on a
failed assertion. It validates output consistency, not source interpretation.

## Method and limits

Hex strings and numeric hex literals of at least four bytes are extracted from
all sources associated with each compilation. Coverage is the fraction of code
bytes covered by their byte-aligned occurrences. Repeated occurrences count;
overlapping occurrences count only once. The comparison uses full precision.

The candidate filter retains compilations with hex literals or `verbatim`
references. Literal length is not an upper bound on coverage: a four-byte literal
can cover hundreds of repeated bytes. Coverage is evaluated in batches.

`work-v2/` caches intermediate tables and separates corrected scans from older
results. Reuse an output directory only with the same input snapshot and detector
version; use a fresh directory when either changes.

The detector does not recognize bytecode encoded as base64, arithmetic, or other
computed expressions. Four-byte minimum chunks miss shorter literals. Comments
and strings unrelated to code can contribute coverage, and ordinary sources may
embed complete creation bytecode for other contracts. These cases require source
review before interpreting a selection as an uninformative byte dump. Coverage
alone does not show that the verified source explains contract behavior.
