# PeerCashChunk: HTML/JavaScript stored as contract code

**The next family is a data-storage case, not evidence of concealed EVM logic.**
Its 90 Base contracts store successive pieces of an HTML/JavaScript page in
their deployed runtime. Their Yul wrappers emit those pieces using `verbatim`.

## Membership and reconstruction

The detected family comprises `PeerCashChunk0` through `PeerCashChunk89`, with
90 distinct source hashes and 90 deployments on Base (chain 8453). The first
89 payloads are 24,576 bytes each; the final payload is 17,545 bytes. Joining
the literal payloads in numeric filename order produces:

- Size: **2,204,809 bytes**, valid UTF-8.
- HTML title: **Peer Cash Demo**.
- Prefix: `<!doctype html>`.
- Printable ASCII/ASCII whitespace: approximately **99.9992%** of bytes.
- SHA-256: `08b48896cbf7b30a59900808b3111e8a8e2e0f5ae81831046c37d12306447ee4`.

The page contains application code and references to
[`zkp2p/peer-cash`](https://github.com/zkp2p/peer-cash), `@zkp2p/cash`, and
`peer.xyz/cash-sdk`. These embedded links do not authenticate the deployer's
identity or establish official project affiliation. This family is not linked
by this investigation to similarly named chains or tokens.

Representative [Sourcify record for chunk 0](https://sourcify.dev/server/v2/contract/8453/0xf5020bd9afa2bc656492f0e85342f24a50956614?fields=all).
The full HTML is not executed, republished, or used to connect a wallet during
this investigation.

## Is it on chain and used?

**Stored on chain: confirmed for all 90 chunks.** On November 28, 2026, Base
JSON-RPC `eth_getCode` at pinned block **63,302,167** returned exactly the literal
payload from each source file. This is stronger than merely finding source text
in a verification registry. The zero address returned empty code as a negative
control; the shorter final chunk matched its exact size as a boundary control.

**Application use: not established.** The Base Blockscout API returned HTTP 403
in this environment, and no historical transactions or traces are used to claim
real usage. Retrieving the code proves that the content is stored, not that a
user loaded the page or completed an application workflow. Read-only code
retrieval can also occur without an on-chain transaction.

[peercash-chunks-evidence.json](peercash-chunks-evidence.json) records the inventory,
pinned block, per-chunk runtime sizes and hashes, equality checks, reconstruction
hash, and limitations. No transaction was submitted.

## Why this changes the interpretation

These files satisfy the source-dominance screen and use the same `verbatim`
mechanism as opaque executable wrappers. However, the literal bytes here are
the application asset being stored: the wrapper is an honest description of
that storage representation. Removing the hex payload would remove the asset,
not reveal a hidden EVM program.

Treat this as one 90-component code-as-data application when reporting the
survey. Before labeling a wrapper suspicious, distinguish executable logic
from stored content. A blanket ban on `verbatim` or a raw-hex threshold would
misclassify this family; the better annotation describes the storage role and
links the reconstructed content's integrity information.
