# Families of literal-runtime wrappers

Review date: November 28, 2026. These are groups of related source files, not
independent incidents or confirmed fraud. Membership covers detected wrappers
in the November 13 export, not every contract belonging to a project.

1. [WorstLLM](worstllm.md): 34 distinct source hashes, 64 chain/address pairs.
   Successful on-chain execution is confirmed on Hoodi. Mainnet usage remains
   unresolved despite zero direct-transaction counters for the 31 detected parts.
2. [PeerCashChunk](peercash-chunks.md): 90 distinct sources and Base contracts.
   The deployed payloads reconstruct a 2,204,809-byte HTML/JavaScript demo.
   This is a code-as-data case; real application usage is not established.

Together these two families account for 124 of the 163 automatically flagged
wrapper source hashes. Counting each chunk as a separate suspicious application
would greatly exaggerate the number of independent cases. The remaining 39
wrapper hashes are not classified by these two case studies.
