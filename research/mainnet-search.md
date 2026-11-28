# Ethereum mainnet: search for malicious verified contracts

Scope: Ethereum chain 1. The objective is to find evidence of malicious behavior
in contracts with misleadingly opaque verified source. Source opacity, deployment,
contract names and testnet activity alone do not meet that objective.

## What counts as a finding

A malicious-use case needs an exact mainnet address and verification record,
independent incident evidence distinguishing attacker infrastructure from a
victim or ordinary dependency, and corroborating chain transactions. An additional
fake-source-verification claim needs analysis showing how the submitted source
conceals relevant behavior. Verify receipts and available traces, and use incident
evidence rather than assuming every successful transfer was theft.

Distinguish a malicious historical runtime submitted later by an archivist from
an attacker using verification to mislead users. An opaque wrapper can demonstrate
the verification problem without establishing malicious submission intent.

## Initial screen, November 28, 2026

The existing source-dominance export contains 4,724 mainnet rows representing
4,721 distinct addresses and 2,555 compilations. Of these, 39 source hashes at
39 addresses have literal-runtime wrapper signals:

- 31 are WorstLLM parts. They are one family, with no established mainnet abuse.
  The name does not establish an on-chain LLM; confirmed testnet computation
  is not proof of model inference or malicious mainnet use.
- Seven other wrapper sources describe historical reproduction or a system
  contract in their comments: FutureBlockCall, two Bot variants, Sweeper,
  UserWallet, Currency and the EIP-7002 predeploy. Those comments are provenance
  claims, not independent proof of who submitted the verification. Their source
  opacity alone is not evidence of attacker-initiated verification abuse.
- Moo remains an unexplained small wrapper; no malicious use has been established.

PeerCashChunk is excluded from this mainnet EVM investigation: it is on Base
and stores HTML/JavaScript. Its code-as-data representation is not evidence of
concealed executable EVM logic; the web application's safety was not audited.

## Independent evidence checks

- Exact-address matching of all 4,721 addresses against 4,598 unique valid
  ScamSniffer address entries and 652 MEW darklist addresses produced no matches.
  These lists are incomplete and the absence of a match does not establish safety.
- A scan of 960 Solidity/Markdown incident files in a pinned DeFiHackLabs archive
  found four overlapping addresses: the Indexed Finance controller and DEFI5,
  the Aztec TurboVerifier, and USM. Their roles in the incident source are
  targets/protocol components, not the stated attacker contracts. Being named
  in an exploit reproduction is not evidence of being malicious.
- Extracting explicit attacker-contract annotations from Ethereum-linked incident
  files produced 54 distinct leads. All 54 live Sourcify chain-1 lookups returned
  HTTP 404. The endpoint was checked with a verified EIP-7002 positive (200),
  empty-address negative (404), and malformed-address boundary (400). This means
  no verification record was retrieved, not that those addresses never existed,
  were never malicious, or were never verified elsewhere.

The attacker-lead extractor checks the first 100 lines of Solidity incident files
for explicit attack/exploit-contract address annotations and requires an
`etherscan.io` transaction/address link in the file. Other header formats and
unannotated attackers are missed. An Ethereum link is only a lead for chain
identity; the actual address's chain and incident role still need validation.
The address lists can also refer to other EVM chains. Full lookup results are
restricted to chain 1, but a cross-chain blacklist entry alone does not prove
malicious activity on Ethereum.

The source selection itself has limited recall: a malicious contract written in
ordinary Solidity may contain little hex and never enter the source-heavy pool.

## Name-based leads that require care

- [EthDrainer](https://sourcify.dev/server/v2/contract/1/0xa642e5fc60a03bf7e37952308852e0005d82add9?fields=all)
  has readable, exact-matched Solidity. Its exposed withdrawals move the
  contract's own ETH/token holdings to its owner. Its name does not demonstrate
  theft from other wallets. The checked explorer counter reports zero direct
  transactions; internal calls or indexer gaps are not excluded.
- [BatchDrainAnnotated](https://sourcify.dev/server/v2/contract/1/0x45c961ec8b1544036cf146c8289f019ffcf74994?fields=all)
  has readable, exact-matched Solidity describing an NFT-draining demonstration.
  Comments claim an educational/fork-only purpose. Neither the comments nor
  the code prove benign intent, but no successful malicious transaction has been
  established. The checked explorer counter reports zero direct transactions.

Neither is promoted as a confirmed malicious or fake-verified contract.

## Reverse lookup against the full export

`abuse_lookup.py` matches independently reported address leads against the full
mainnet verification metadata, without the source-dominance prefilter. Inputs
include 5,304 distinct addresses, retaining separate source attributions and
incident links. The detached pellow job writes results under
`~/fake-verified-contracts-data/mainnet-abuse-20261128/`.

The lookup completed successfully with its controls passing. It matched **257
distinct verified mainnet addresses**: 124 MEW darklist entries and 133
ScamSniffer entries, with no overlap between those sets in this result. None
of the 54 incident attacker-contract leads matched the snapshot. See
[summary](../results/mainnet-abuse/summary.json),
[verified leads](../results/mainnet-abuse/verified-leads.csv) and
[input provenance](../results/mainnet-abuse/input-provenance.json).

```sh
.venv/bin/python abuse_lookup.py data lookup-leads.json lookup-out --json
```

An EIP-7002 positive control must match and the zero-address negative control
must not. Malformed addresses and transaction-hash prefixes are rejected. A
synthetic end-to-end test exercises the join without a bytecode table.

Matches remain leads: check live mainnet code, the incident address's role,
receipts/traces and submitted source before alleging maliciousness. Lists can
contain stale or incorrect reports and are not an adjudication of every address.

## First corroborated malicious-use case

[NetworkController](../families/networkcontroller.md),
`0x00000f312c54d0dd25888ee9cdc3dee988700000`, has an independent security-vendor
attribution, a separate victim report, and RPC-confirmed payments in the exact
reported transactions. Its current code matches Sourcify's recorded bytecode.
This is a real mainnet phishing-infrastructure case with a normal readable
Solidity verification, not a byte-dump verification-abuse finding. The published
verification date follows the cited incidents, so badge-assisted deception is
not established.

The original source-heavy pool missed all 257 abuse-list matches. This provides
a concrete reason to drive the malicious-contract hunt from incident evidence
rather than from hex density. The other 256 matched addresses remain leads,
not confirmed maliciousness findings from this investigation.

## Counter reliability

NetworkController's checked explorer counter returns zero transactions, while
the transaction-list endpoint and independent Ethereum RPC receipts show
successful calls. Therefore zero explorer counters are not reliable absence
evidence. In particular, they cannot establish that WorstLLM mainnet contracts
are unused. Mainnet transaction history must be checked through stronger sources.
