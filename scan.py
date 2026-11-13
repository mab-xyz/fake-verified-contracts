#!/usr/bin/env python3
"""Find Sourcify verifications whose sources spell out the bytecode (byte dumps).

Usage: scan.py DATA_DIR OUT_DIR [--threshold 0.9]

DATA_DIR holds the Parquet export (`download.py`), OUT_DIR receives:
  work-v2/*.parquet    intermediate tables (resumable: a step is skipped when its file exists)
  byte-dumps.csv       one row per verified deployment whose runtime or creation coverage >= threshold
  candidates.csv       every compilation that reached the coverage step, with both coverages
  summary.json         counts

Pipeline:
  1. per source: has `verbatim_*`, bytes of literal hex
  2. per compilation: keep sources containing literal bytes or verbatim;
     a short literal can cover arbitrarily many repeated bytecode occurrences
  3. exact coverage (fvc.coverage) for the kept compilations
  4. join deployments and matches
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

import duckdb

import fvc

LIT_RE_STR = r"""hex["'][0-9a-fA-F_]{8,}["']"""
LIT_RE_NUM = r"0x[0-9a-fA-F]{8,64}"


def step(con: duckdb.DuckDBPyConnection, path: Path, sql: str) -> None:
    if not path.exists():
        tmp = path.with_suffix(".tmp.parquet")
        con.sql(f"COPY ({sql}) TO '{tmp}' (FORMAT parquet)")
        tmp.replace(path)
    con.sql(f"CREATE OR REPLACE VIEW {path.stem} AS SELECT * FROM read_parquet('{path}')")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--threshold", type=float, default=0.9)
    ap.add_argument("--memory", default="24GB", help="DuckDB memory_limit")
    ap.add_argument("--threads", type=int, default=8)
    a = ap.parse_args()
    v2 = a.data / "v2"
    work = a.out / "work-v2"
    work.mkdir(parents=True, exist_ok=True)
    con = duckdb.connect(str(work / "scan.duckdb"))
    con.sql("SET preserve_insertion_order=false")
    con.sql(f"SET memory_limit='{a.memory}'")
    con.sql(f"SET threads={a.threads}")
    con.sql(f"SET temp_directory='{work / 'spill'}'")
    t = {n: f"read_parquet('{v2}/{n}/*.parquet')" for n in
         ("sources", "compiled_contracts_sources", "compiled_contracts", "verified_contracts",
          "sourcify_matches", "contract_deployments", "code")}

    step(con, work / "src.parquet", f"""
        SELECT source_hash,
               regexp_matches(content, 'verbatim_[0-9]+i_[0-9]+o') AS has_verbatim,
               (coalesce(list_sum(list_transform(regexp_extract_all(content, '{LIT_RE_STR.replace("'", "''")}'),
                                                 lambda x: length(x) - 5)), 0)
              + coalesce(list_sum(list_transform(regexp_extract_all(content, '{LIT_RE_NUM}'),
                                                 lambda x: length(x) - 2)), 0)) // 2 AS lit_bytes
        FROM {t['sources']}""")
    step(con, work / "codelen.parquet", f"SELECT code_hash, octet_length(code) AS len FROM {t['code']}")
    step(con, work / "comp.parquet", f"""
        WITH s AS (
          SELECT ccs.compilation_id, bool_or(src.has_verbatim) AS has_verbatim, sum(src.lit_bytes) AS lit_bytes
          FROM {t['compiled_contracts_sources']} ccs JOIN src USING (source_hash)
          GROUP BY ccs.compilation_id)
        SELECT cc.id AS compilation_id, cc.language, cc.compiler, cc.version, cc.name, cc.fully_qualified_name,
               cc.runtime_code_hash, cc.creation_code_hash, s.has_verbatim, s.lit_bytes,
               r.len AS runtime_len, c.len AS creation_len
        FROM {t['compiled_contracts']} cc JOIN s ON s.compilation_id = cc.id
        LEFT JOIN codelen r ON r.code_hash = cc.runtime_code_hash
        LEFT JOIN codelen c ON c.code_hash = cc.creation_code_hash""")
    step(con, work / "cand.parquet", """
        SELECT * FROM comp
        WHERE has_verbatim OR lit_bytes > 0""")
    step(con, work / "cand_src.parquet", f"""
        SELECT ccs.compilation_id, ccs.path, s.content
        FROM {t['compiled_contracts_sources']} ccs JOIN {t['sources']} s USING (source_hash)
        WHERE ccs.compilation_id IN (SELECT compilation_id FROM cand)""")
    step(con, work / "cand_code.parquet", f"""
        SELECT code_hash, code FROM {t['code']}
        WHERE code_hash IN (SELECT runtime_code_hash FROM cand UNION SELECT creation_code_hash FROM cand)""")

    cov_path = work / "cov.parquet"
    if not cov_path.exists():
        cursor = con.execute("""
            SELECT cand.compilation_id, s.contents, r.code, c.code
            FROM cand
            JOIN (SELECT compilation_id, list(content) AS contents FROM cand_src GROUP BY 1) s
              USING (compilation_id)
            LEFT JOIN cand_code r ON r.code_hash = cand.runtime_code_hash
            LEFT JOIN cand_code c ON c.code_hash = cand.creation_code_hash
        """)
        tmp_csv = work / "cov.csv"
        with tmp_csv.open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(("compilation_id", "runtime_cov", "creation_cov"))
            while batch := cursor.fetchmany(32):
                for cid, contents, runtime, creation in batch:
                    chunks = [chunk for content in contents for chunk in fvc.literals(content or "")]
                    w.writerow((cid, fvc.coverage(runtime.hex(), chunks) if runtime else None,
                                fvc.coverage(creation.hex(), chunks) if creation else None))
        step(con, cov_path, f"""SELECT * FROM read_csv('{tmp_csv}', header=true,
            columns={{'compilation_id': 'VARCHAR', 'runtime_cov': 'DOUBLE', 'creation_cov': 'DOUBLE'}})""")
    else:
        step(con, cov_path, "")

    con.sql(f"""CREATE OR REPLACE VIEW candidates AS
        SELECT cand.compilation_id, language, compiler, version, name, has_verbatim, lit_bytes,
               runtime_len, creation_len, runtime_cov, creation_cov
        FROM cand JOIN cov USING (compilation_id)""")
    con.sql(f"""CREATE OR REPLACE VIEW dumps AS
        SELECT d.chain_id, '0x' || lower(hex(d.address)) AS address, c.*,
               m.creation_match, m.runtime_match, m.created_at AS verified_at,
               '0x' || lower(hex(d.transaction_hash)) AS creation_tx, d.block_number,
               '0x' || lower(hex(d.deployer)) AS deployer
        FROM candidates c
        JOIN {t['verified_contracts']} vc ON vc.compilation_id = c.compilation_id
        JOIN {t['contract_deployments']} d ON d.id = vc.deployment_id
        JOIN {t['sourcify_matches']} m ON m.verified_contract_id = vc.id
        WHERE coalesce(c.runtime_cov, 0) >= {a.threshold} OR coalesce(c.creation_cov, 0) >= {a.threshold}""")

    for name, q in (("candidates", "SELECT * FROM candidates ORDER BY runtime_cov DESC NULLS LAST"),
                    ("byte-dumps", "SELECT * FROM dumps ORDER BY chain_id, verified_at")):
        rel = con.sql(q)
        with (a.out / f"{name}.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(rel.columns)
            w.writerows(rel.fetchall())

    one = lambda q: con.sql(q).fetchall()  # noqa: E731
    summary = {
        "threshold": a.threshold,
        "sources": one(f"SELECT count(*) FROM src")[0][0],
        "sources_with_verbatim": one("SELECT count(*) FROM src WHERE has_verbatim")[0][0],
        "compilations": one("SELECT count(*) FROM comp")[0][0],
        "compilations_by_language": dict(one("SELECT language, count(*) FROM comp GROUP BY 1 ORDER BY 2 DESC")),
        "candidate_compilations": one("SELECT count(*) FROM candidates")[0][0],
        "dump_compilations": one("SELECT count(DISTINCT compilation_id) FROM dumps")[0][0],
        "dump_deployments": one("SELECT count(*) FROM dumps")[0][0],
        "dump_deployments_by_language": dict(one("SELECT language, count(*) FROM dumps GROUP BY 1 ORDER BY 2 DESC")),
        "dump_deployments_by_chain": {str(k): v for k, v in one("SELECT chain_id, count(*) FROM dumps GROUP BY 1 ORDER BY 2 DESC")},
        "dump_deployments_with_verbatim": one("SELECT count(*) FROM dumps WHERE has_verbatim")[0][0],
        "dump_deployments_by_match": [list(r) for r in one(
            "SELECT runtime_match, creation_match, count(*) FROM dumps GROUP BY 1, 2 ORDER BY 3 DESC")],
    }
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2, default=str) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
