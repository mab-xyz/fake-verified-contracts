# Fake verified contracts: when the source is the bytecode

A contract can obtain a Sourcify runtime match by submitting a Yul wrapper
that spells out its deployed bytecode as a hex literal. The wrapper reproduces
the bytes while leaving the program's logic buried in those bytes. A user who
interprets “verified” as “the original, inspectable program is available” can
therefore draw a stronger conclusion than the verification supports.

This is the complete “source” of a contract [Sourcify reports](https://sourcify.dev/server/v2/contract/1/0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02?fields=all) as a runtime
`match` (EIP-4788 beacon roots, `0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02`,
comments trimmed):

```yul
object "BeaconRootsPredeploy" {
    code {
        verbatim_0i_0o(hex"60618060095f395ff3")
    }
    object "runtime" {
        code {
            verbatim_0i_0o(hex"3373fffffffffffffffffffffffffffffffffffffffe14604d57602036146024575f5ffd5b5f35801560495762001fff810690815414603c575f5ffd5b62001fff01545f5260205ff35b5f5ffd5b62001fff42064281555f359062001fff015500")
        }
    }
}
```

It compiles to exactly the deployed bytes, so verification succeeds. Yet it
contains no function, no branch, no name: every behavior of the contract, such
as who may write and what is stored where, is inside the hex literal. Reading
this “verified source” is the same work as disassembling an unverified contract.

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

## Examples

Two examples demonstrate the mechanism on legitimate system contracts.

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

## Malicious examples

We have not confirmed malicious fake-source or byte-dump verification abuse
in the wild. The examples above demonstrate the mechanism on legitimate
contracts. Exploitation for malicious purposes remains unproven in this
investigation; this is not proof that it has never occurred.

## Magnitude

The survey uses the November 13, 2026 Sourcify v2 export, containing 6,657,560
source records. The [source-content scanner](source_scan.py) selects files where
hexadecimal or binary data digits occupy **more than 50% of non-comment,
non-whitespace source characters**. A verified deployment enters the candidate
pool if any source file associated with its compilation qualifies, including
dependencies. This does not establish that the literal data is executable code.

On **Ethereum mainnet (chain 1)**, this produces **4,721 distinct contract
addresses**, represented by 4,724 verification/deployment rows and 2,555
compilations. The [selected-file listing](results/source-files.csv) identifies
which files triggered the screen; the [deployment listing](results/source-dominated-deployments.csv.gz)
covers all surveyed chains and can be filtered to `chain_id = 1`.

Automated analysis flags **39 literal-runtime wrapper source hashes at 39
mainnet addresses** within that pool. Of these, **31 belong to WorstLLM** discussed below. 
Other selected sources contain address lists, constants,
embedded child-contract bytecode, or application data.

Neither the 4,721-address
pool seems to be malicious. See the [mainnet investigation](research/mainnet-search.md) for
the evidence checks and limitations.

## Families

[Family case studies](families/README.md) group related wrappers before counting
independent cases. These two families account for 124 of the 163 automated wrapper flags.

- **[WorstLLM](families/worstllm.md):** 34 source hashes and 64 detected deployments
  across mainnet and Hoodi. Its Hoodi engine has five successful calls and one
  failed call; a successful transaction's sampled trace contains 1,250 successful
  calls into 26 family components. Mainnet use is not established by this check.
- **[PeerCashChunk](families/peercash-chunks.md):** 90 Base contracts whose runtime
  payloads reconstruct a 2,204,809-byte HTML/JavaScript demo. All 90 payloads match
  live code at a pinned block. This is on-chain data storage; real user activity
  is not established.


## Mitigation

The following are proposals:

- **Identify opaque representations.** Add a separate annotation for sources
   dominated by literal bytecode, with the evidence and method behind it.
   Consumers can use that signal when deciding whether source is reviewable.
   Preserve the underlying match result and archived files.
- **Fix downstream assumptions.** Wallets, explorers, analysis tools, and agents
   should assess the available source and match type before treating a contract
   as transparent or suitable for source-level analysis. Track coverage gaps
   explicitly when behavior remains inside opaque bytes.

Encoding the same bytes differently can evade a literal detector. Durable
mitigation combines precise verification claims, better provenance, and source
review rather than treating one heuristic as a security boundary.
