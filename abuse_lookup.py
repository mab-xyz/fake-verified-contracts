#!/usr/bin/env python3
"""Match independently reported abuse/attacker leads against verified Ethereum mainnet.

Metadata-only lookup. A match is an investigation lead, not a maliciousness verdict.
Runs control lookups for EIP-7002 and the zero address before accepting results.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

import duckdb


def address_bytes(value: str) -> bytes:
    """Reject malformed addresses and transaction-hash prefixes."""
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        raise ValueError(f"Invalid Ethereum address: {value!r}")
    return bytes.fromhex(value[2:])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("leads", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--memory", default="8GB")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)

    def progress(stage: str) -> None:
        (args.out / "progress.json").write_text(json.dumps({"stage": stage, "updated_at": datetime.now(timezone.utc).isoformat()}) + "\n")

    progress("read-leads")
    leads = json.loads(args.leads.read_text())
    records = [(address_bytes(row["address"]), row["provenance"], row["reference"]) for row in leads]
    # Positive/negative source identities come from the original survey and chain.
    records.extend([(address_bytes("0x00000961ef480eb55e80d19ad83579a64c007002"), "control-positive", "EIP-7002"),
                    (bytes(20), "control-negative", "zero address")])
    con = duckdb.connect(str(args.out / "lookup.duckdb"))
    con.execute("SET memory_limit = ?", [args.memory])
    con.execute("SET threads=2")
    con.execute("SET temp_directory = ?", [str(args.out / "spill")])
    for table in ("contract_deployments", "verified_contracts", "sourcify_matches", "compiled_contracts"):
        con.read_parquet(str(args.data / "v2" / table / "*.parquet")).create_view(table, replace=True)
    con.execute("CREATE OR REPLACE TABLE leads (address BLOB, provenance VARCHAR, reference VARCHAR)")
    con.executemany("INSERT INTO leads VALUES (?, ?, ?)", records)
    progress("match-mainnet-verifications")
    con.execute("""CREATE OR REPLACE TABLE matches AS
        SELECT DISTINCT '0x' || lower(hex(l.address)) AS address, l.provenance, l.reference,
               vc.compilation_id, cc.name, cc.language, m.runtime_match, m.creation_match,
               m.created_at AS verified_at
        FROM leads l JOIN contract_deployments d ON d.address=l.address AND d.chain_id='1'
        JOIN verified_contracts vc ON vc.deployment_id=d.id
        JOIN sourcify_matches m ON m.verified_contract_id=vc.id
        JOIN compiled_contracts cc ON cc.id=vc.compilation_id""")
    controls = dict(con.sql("SELECT provenance, count(*) FROM matches WHERE starts_with(provenance, 'control-') GROUP BY 1").fetchall())
    assert controls.get("control-positive", 0) >= 1, "Positive control absent; do not trust lookup"
    assert controls.get("control-negative", 0) == 0, "Unexpected zero-address verification; investigate before accepting output"
    con.execute("COPY (SELECT * FROM matches WHERE NOT starts_with(provenance, 'control-') ORDER BY provenance, address) TO ? (HEADER, FORMAT csv)", [str(args.out / "verified-leads.csv")])
    counts = dict(con.sql("SELECT provenance, count(DISTINCT address) FROM matches WHERE NOT starts_with(provenance, 'control-') GROUP BY 1").fetchall())
    summary = {"chain_id": 1, "input_records": len(leads), "input_addresses": len({row[0] for row in records[:-2]}),
               "matched_addresses_by_provenance": counts, "controls": controls,
               "leads_sha256": hashlib.sha256(args.leads.read_bytes()).hexdigest(),
               "completed_at": datetime.now(timezone.utc).isoformat(),
               "limitation": "Reported leads matched to verification metadata; incident roles, malicious behavior and source opacity require investigation."}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    progress("complete")
    if args.json:
        print(json.dumps(summary))


if __name__ == "__main__":
    main()
