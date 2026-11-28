# NetworkController: documented mainnet phishing infrastructure

**A real malicious-use case, independently reported and corroborated on chain.**
Ethereum address: [`0x00000f312c54d0dd25888ee9cdc3dee988700000`](https://etherscan.io/address/0x00000f312c54d0dd25888ee9cdc3dee988700000).
This is not a hex-dump wrapper: its verified source is readable Solidity.

## Why it is a stronger lead

[Blockaid's first-party account](https://blockaid.io/blog/wallet-drainers-vitalik-metamask)
identifies this exact address as drainer infrastructure used in the September
2023 compromise of Vitalik Buterin's social-media account. This supplies an
independent malicious-use attribution, rather than relying on a contract name
or an unannotated blacklist entry.

A separate [SSV community victim report](https://forum.ssv.network/t/compensation-for-victim-of-the-ssv-network-discord-hack-on-2023-08-30/1165)
names the same receiving address and a specific transaction after a fraudulent
claim site was promoted through a compromised community channel. We use the
report for the deception context, and chain data for the transfer facts; a
successful payment alone does not prove that the sender was deceived.

## Verified transaction evidence

Ethereum JSON-RPC independently confirms these successful calls to the address:

- [`0xd39694af…3089b`](https://etherscan.io/tx/0xd39694af121f794b36d9461bc6adba6684afbb7e395345c97d8116686893089b),
  cited in the SSV victim report: **14.909763369267460108 ETH**, block 18,030,769.
- [`0x10b20e6b…19346`](https://etherscan.io/tx/0x10b20e6b106ee60a46314265ab20524d6cf328f6c59a08ebbf38242ec1139346):
  **4.478338509693224171 ETH**, block 19,009,067. This transaction is also
  identified in a [MetaSleuth phishing report](https://metasleuth.io/report/36917d879833eef57a6abee3b8569c8f).

Both have receipt status 1 and calldata beginning `0x9c9316c5`, the selector of
`NetworkMerge()`. That function is absent from the submitted contract's ABI.
The actual source has a payable fallback that routes incoming funds through
its holding/forwarding mechanism. A reassuring transaction label therefore
does not describe a network upgrade performed by the code.

The source permits privileged withdrawals and an owner-controlled forwarding
beneficiary. This mechanism can be used legitimately in other contexts; the
malicious-use assessment here rests on the incident evidence and exact address
match, not on declaring every withdrawal contract malicious.

## What verification establishes here

The live [Sourcify record](https://sourcify.dev/server/v2/contract/1/0x00000f312c54d0dd25888ee9cdc3dee988700000?fields=all)
reports runtime and creation Matches, with `verifiedAt` August 8, 2024 at
16:33:48 UTC. Current Ethereum code matches the on-chain bytecode recorded by
Sourcify (4,557 bytes; SHA-256
`9c84da199ccf736e830557b03d9755b4427deeb6e46e2a041c91b63cb68da601`).

All four submitted source files have zero qualifying data digits under our
source-dominance metric. The original hex-heavy screen therefore excluded this
contract. Its source also contains a self-asserted audit comment; this
investigation does not authenticate that claim.

The cited incidents precede the displayed Sourcify verification date. **This
does not show that a Sourcify badge was used to deceive those victims**, or
that the submitter was the attacker. It demonstrates that a contract with
documented malicious use can have a normal source-verification record.

## Instrument correction

The checked Blockscout counter endpoint returned zero direct transactions for
this address even though its transaction-list endpoint and independent RPC
receipts show successful calls. Zero counters are unreliable as absence
evidence. This also prevents treating the WorstLLM mainnet zero counters as
evidence of inactivity.

[networkcontroller-evidence.json](networkcontroller-evidence.json) retains the
verification metadata, source hashes, current-code hash, normalized RPC
transactions/receipts, external references and the counter discrepancy. No
transaction was submitted and no phishing site was opened during this analysis.
