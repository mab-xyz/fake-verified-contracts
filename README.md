# Byte-dump verifications in Sourcify

This detector measures how much compiled bytecode is spelled out as literal hex
in verified source files. A deployment is selected when runtime or creation
coverage is at least 90%. Selection describes source representation; it does not
establish malicious intent or a vulnerability in the deployed contract.

## Usage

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
