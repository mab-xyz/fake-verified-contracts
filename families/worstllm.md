# WorstLLM: one family, confirmed testnet execution

**Used on chain: yes, on Hoodi. Mainnet execution is not established.**
**An LLM running on chain: unverified.** The project name and expensive
multi-contract execution do not establish inference, model architecture,
weights, training, or authorship. Treat WorstLLM as a family label, not a
confirmed description of what the code computes.

The family contains near-empty Yul programs that emit their runtime as a long
hex literal through `verbatim_0i_0o`. This is evidence of source opacity, not
evidence of a malicious application or deceptive submission.

## Membership and representation

The November 13, 2026 export contains 34 detected source hashes associated with
64 distinct chain/address pairs: 31 on Ethereum mainnet (chain 1), and 33 on
Hoodi (560048). Names include `WorstLLMPart1` through `WorstLLMPart32`, plus
`WorstLLMEngine`; the inventories retain the exact per-chain membership.
Some sources are shared across chains. Do not count the 34 source hashes, 64
deployments, or previous top-ten links as independent applications.

The mainnet top-ten opacity ranking consists entirely of this family. Across
the detected family sources, data digits occupy approximately 96.36–99.68% of
non-comment, non-whitespace source characters. Source names suggest an LLM
project, but no model identity, authorship, correctness, or published original
implementation has been established by this investigation.

Representative records:

- [WorstLLMPart1, Ethereum mainnet](https://sourcify.dev/server/v2/contract/1/0x86ac1fdcfb7ff71d8f9686fc0f15a1d831e0f9c3?fields=all)
  — 99.684% data digits.
- [WorstLLMEngine, Hoodi](https://sourcify.dev/server/v2/contract/560048/0xea684992a60507cf5a150fd9f0e7e649bab9f96a?fields=all).

## On-chain usage

Checked November 28, 2026:

- The [Hoodi engine's indexed transaction list](https://eth-hoodi.blockscout.com/api/v2/addresses/0xea684992a60507cf5a150fd9f0e7e649bab9f96a/transactions?filter=to)
  contains its creation and six subsequent direct calls on November 1: five
  successful calls and one reverted call. The creation is excluded from usage.
- The successful call
  [`0x9b2007c3…00ce3`](https://eth-hoodi.blockscout.com/tx/0x9b2007c3adac981246db45221240bfd3e936770481d83d8ef3ab5e2ffb200ce3)
  is in block 3,931,089 and used 16,088,645 gas. Independent Hoodi JSON-RPC
  receipts confirm the explorer's status and block for all seven transactions.
- The first 25 pages of that transaction's
  [internal-call trace](https://eth-hoodi.blockscout.com/api/v2/transactions/0x9b2007c3adac981246db45221240bfd3e936770481d83d8ef3ab5e2ffb200ce3/internal-transactions)
  contain 1,250 successful `STATICCALL` records from the engine to 26 detected
  family addresses. This is a deliberately incomplete trace sample: 1,250 is
  an observed lower bound, not the transaction's total call count.
- All 31 detected mainnet members have zero direct transactions in the checked
  Blockscout counters. This **does not establish that they are unused**:
  internal calls, off-chain `eth_call`, unverified parent contracts, and indexer
  gaps are not excluded. A checked mainnet internal-transactions response
  explicitly warns that some internal transactions have not been processed.
  A later [mainnet case check](networkcontroller.md) found a false-zero counter
  for a demonstrably active phishing contract. Do not use these counters to
  infer inactivity; the WorstLLM mainnet usage question remains unresolved.

The evidence supports successful execution of a multi-contract computation on
testnet. It does not establish real customers, economically meaningful use,
mainnet execution, or the intended semantics of the computation.

## Evidence and checks

[worstllm-evidence.json](worstllm-evidence.json) records the complete detected
inventory, counter URLs/results for all 64 deployments, normalized transaction
receipts, and trace-target counts. The usage checks distinguish a successful
call, a creation transaction, and a reverted call against independent RPC
receipts. These controls prevent deployment or a failed attempt being mistaken
for successful use.

## Significance and mitigation

This is a substantive example of Sourcify matching runtime bytes while the
verified program's behavior remains opaque in the submitted source. The
testnet trace also shows that these are executable components, not merely a
collection of uncalled hex blobs. The verification itself does not recover the
original program, and the `WorstLLM` names alone do not explain it.

Group related components in any prevalence report. Expose the literal-runtime
representation alongside the match status, and seek the original build inputs
and reproducible toolchain before treating the family as source-transparent.

The current malicious-contract search prioritizes Ethereum mainnet. This family
is not a maliciousness finding; further work is driven by abuse evidence rather
than its name or opacity rank. See [mainnet search](../research/mainnet-search.md).
