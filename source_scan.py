#!/usr/bin/env python3
"""Survey source files dominated by literal hex/binary data, without reading bytecode.

Silence on success. Sources with more than --threshold (default 0.5) of their
non-comment, non-whitespace characters in data literals are selected.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

import duckdb

# Quoted strings are consumed first so comment markers inside strings survive.
TOKENS = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|//[^\n]*|/\*[\s\S]*?\*/|\#[^\n]*''')
LITERALS = re.compile(r'''\bhex(?:"([0-9a-fA-F_\s]+)"|'([0-9a-fA-F_\s]+)')|\b0x([0-9a-fA-F_]+)\b|\b0b([01_]+)\b|"([0-9a-fA-F_\s]+)"|'([0-9a-fA-F_\s]+)' ''', re.VERBOSE)


def measure(content: str) -> dict[str, int]:
    """Count source characters and data digits; comments and whitespace do not count."""
    code = TOKENS.sub(lambda m: " " if m[0].startswith(("//", "/*", "#")) else m[0], content)
    count = 0
    for match in LITERALS.finditer(code):
        payload = next(group for group in match.groups() if group is not None)
        digits = re.sub(r"[\s_]", "", payload)
        if len(digits) >= 8:
            count += len(digits)
    return {"code_chars": len(re.sub(r"\s", "", code)), "data_chars": count}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--memory", default="8GB")
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--json", action="store_true", help="print the final summary as JSON")
    args = parser.parse_args()
    if not 0 <= args.threshold <= 1:
        parser.error("threshold must be between zero and one")
    args.out.mkdir(parents=True, exist_ok=True)
    work = args.out / "source-work-v1"
    work.mkdir(exist_ok=True)
    con = duckdb.connect(str(work / "scan.duckdb"))
    con.execute("SET memory_limit = ?", [args.memory])
    con.execute("SET threads = ?", [args.threads])
    con.execute("SET temp_directory = ?", [str(work / "spill")])
    con.execute("SET preserve_insertion_order = false")
    for name in ("sources", "compiled_contracts_sources", "compiled_contracts", "verified_contracts",
                 "contract_deployments", "sourcify_matches"):
        con.read_parquet(str(args.data / "v2" / name / "*.parquet")).create_view(name, replace=True)
    con.create_function("measure_source", measure, ["VARCHAR"],
                        duckdb.struct_type({"code_chars": "BIGINT", "data_chars": "BIGINT"}))
    scores = work / "source-scores.parquet"
    if not scores.exists():
        temporary = work / "source-scores.tmp.parquet"
        con.execute("""COPY (SELECT source_hash, m.code_chars AS code_chars, m.data_chars AS data_chars
                       FROM (SELECT source_hash, measure_source(coalesce(content, '')) AS m FROM sources))
                       TO ? (FORMAT parquet)""", [str(temporary)])
        temporary.replace(scores)
    con.read_parquet(str(scores)).create_view("raw_scores", replace=True)
    con.execute("CREATE OR REPLACE VIEW scores AS SELECT *, data_chars::DOUBLE / nullif(code_chars, 0) AS data_fraction FROM raw_scores")
    con.execute(f"CREATE OR REPLACE VIEW selected AS SELECT * FROM scores WHERE data_chars >= 8 AND data_fraction > {args.threshold}")
    con.execute("""CREATE OR REPLACE TABLE selected_compilations AS
        SELECT ccs.compilation_id, count(*) AS dominant_source_files, max(s.data_fraction) AS max_source_data_fraction
        FROM compiled_contracts_sources ccs JOIN selected s USING (source_hash) GROUP BY 1""")
    con.execute("""CREATE OR REPLACE TABLE deployments AS
        SELECT d.chain_id, '0x' || lower(hex(d.address)) AS address, c.*, cc.language, cc.name,
               m.runtime_match, m.creation_match, m.created_at AS verified_at
        FROM selected_compilations c JOIN compiled_contracts cc ON cc.id = c.compilation_id
        JOIN verified_contracts vc USING (compilation_id)
        JOIN contract_deployments d ON d.id = vc.deployment_id
        JOIN sourcify_matches m ON m.verified_contract_id = vc.id""")
    con.execute("""COPY (SELECT ccs.compilation_id, ccs.path, lower(hex(s.source_hash)) AS source_hash,
                        s.code_chars, s.data_chars, s.data_fraction
                        FROM selected s LEFT JOIN compiled_contracts_sources ccs USING (source_hash))
                   TO ? (HEADER, FORMAT csv)""", [str(args.out / "source-files.csv")])
    con.execute("COPY deployments TO ? (HEADER, FORMAT csv)", [str(args.out / "source-dominated-deployments.csv")])
    count = lambda name: con.sql(f"SELECT count(*) FROM {name}").fetchall()[0][0]
    summary = {"measure": "source-data-character-fraction-v1", "threshold_exclusive": args.threshold,
               "sources": count("scores"), "selected_sources": count("selected"),
               "selected_compilations": count("selected_compilations"),
               "selected_deployments": count("deployments"),
               "deployments_by_chain": dict(con.sql("SELECT cast(chain_id AS VARCHAR), count(*) FROM deployments GROUP BY 1").fetchall())}
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    if args.json:
        print(json.dumps(summary))


if __name__ == "__main__":
    main()
