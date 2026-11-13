"""End-to-end run of scan.py on a synthetic export with one byte dump (4788) and one real source (WETH9)."""
from __future__ import annotations

import csv
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import duckdb

ROOT = Path(__file__).parent.parent
FIX = Path(__file__).parent / "fixtures"


def build_export(v2: Path) -> None:
    con = duckdb.connect()
    rows = {k: [] for k in ("sources", "ccs", "cc", "code", "vc", "cd", "m")}
    for i, name in enumerate(("eip4788", "weth9"), start=1):
        d = json.loads((FIX / f"{name}.json").read_text())
        rt = bytes.fromhex(d["runtime"][2:])
        rows["code"].append((hashlib.sha256(rt).digest(), rt))
        for path, content in d["sources"].items():
            h = hashlib.sha256(content.encode()).digest()
            rows["sources"].append((h, content))
            rows["ccs"].append((f"c{i}", h, path))
        rows["cc"].append((f"c{i}", d["language"].lower(), "solc", "0.8.35", name, hashlib.sha256(rt).digest(), None))
        rows["vc"].append((i, f"d{i}", f"c{i}"))
        rows["cd"].append((f"d{i}", 1, bytes.fromhex(d["address"][2:]), b"\x11" * 32, 1, b"\x22" * 20))
        rows["m"].append((i, i, None, "match", "2026-11-13"))
    specs = {
        "sources": ("source_hash BLOB, content VARCHAR", rows["sources"]),
        "compiled_contracts_sources": ("compilation_id VARCHAR, source_hash BLOB, path VARCHAR", rows["ccs"]),
        "compiled_contracts": ("id VARCHAR, language VARCHAR, compiler VARCHAR, version VARCHAR, name VARCHAR, "
                               "runtime_code_hash BLOB, creation_code_hash BLOB", rows["cc"]),
        "code": ("code_hash BLOB, code BLOB", rows["code"]),
        "verified_contracts": ("id BIGINT, deployment_id VARCHAR, compilation_id VARCHAR", rows["vc"]),
        "contract_deployments": ("id VARCHAR, chain_id BIGINT, address BLOB, transaction_hash BLOB, "
                                 "block_number BIGINT, deployer BLOB", rows["cd"]),
        "sourcify_matches": ("id BIGINT, verified_contract_id BIGINT, creation_match VARCHAR, runtime_match VARCHAR, "
                             "created_at TIMESTAMP", rows["m"]),
    }
    for table, (schema, data) in specs.items():
        con.sql(f"CREATE TABLE {table} ({schema})")
        con.executemany(f"INSERT INTO {table} VALUES ({', '.join('?' * len(data[0]))})", data)
        (v2 / table).mkdir(parents=True)
        con.sql(f"COPY {table} TO '{v2 / table / (table + '_0_1.parquet')}' (FORMAT parquet)")
    con.sql("ALTER TABLE compiled_contracts ADD COLUMN fully_qualified_name VARCHAR")
    con.sql(f"COPY compiled_contracts TO '{v2 / 'compiled_contracts' / 'compiled_contracts_0_1.parquet'}' (FORMAT parquet)")


def test_scan_end_to_end(tmp_path: Path):
    build_export(tmp_path / "data" / "v2")
    subprocess.run([sys.executable, str(ROOT / "scan.py"), str(tmp_path / "data"), str(tmp_path / "out")], check=True)
    dumps = list(csv.DictReader((tmp_path / "out" / "byte-dumps.csv").open()))
    assert [r["address"] for r in dumps] == ["0x000f3df6d732807ef1319fb7b8bb8522d0beac02"]
    assert float(dumps[0]["runtime_cov"]) > 0.98
    s = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert s["compilations"] == 2 and s["dump_deployments"] == 1 and s["dump_deployments_with_verbatim"] == 1


def test_repeated_literal_is_not_filtered_out(tmp_path: Path):
    build_export(tmp_path / "data" / "v2")
    con = duckdb.connect()
    v2 = tmp_path / "data" / "v2"
    # Independent reference: one four-byte literal covers all 400 repeated bytes.
    con.sql(f"CREATE TABLE s AS SELECT * FROM read_parquet('{v2}/sources/*.parquet')")
    con.sql("UPDATE s SET content = 'hex\"aabbccdd\"'")
    con.sql(f"COPY s TO '{v2}/sources/sources_0_1.parquet' (FORMAT parquet)")
    con.sql(f"CREATE TABLE c AS SELECT * FROM read_parquet('{v2}/code/*.parquet')")
    con.execute("UPDATE c SET code = ?", [bytes.fromhex("aabbccdd" * 100)])
    con.sql(f"COPY c TO '{v2}/code/code_0_1.parquet' (FORMAT parquet)")
    subprocess.run([sys.executable, str(ROOT / "scan.py"), str(tmp_path / "data"), str(tmp_path / "out")], check=True)
    summary = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert summary["dump_deployments"] == 2


def test_threshold_uses_unrounded_coverage(tmp_path: Path):
    build_export(tmp_path / "data" / "v2")
    v2 = tmp_path / "data" / "v2"
    con = duckdb.connect()
    con.sql(f"CREATE TABLE s AS SELECT * FROM read_parquet('{v2}/sources/*.parquet')")
    con.sql("UPDATE s SET content = 'hex\"aabbccdd\"'")
    con.sql(f"COPY s TO '{v2}/sources/sources_0_1.parquet' (FORMAT parquet)")
    con.sql(f"CREATE TABLE c AS SELECT * FROM read_parquet('{v2}/code/*.parquet')")
    con.execute("UPDATE c SET code = ?", [bytes.fromhex("aabbccdd" * 5000 + "ff")])
    con.sql(f"COPY c TO '{v2}/code/code_0_1.parquet' (FORMAT parquet)")
    exact = 20000 / 20001
    assert round(exact, 4) > exact
    subprocess.run([sys.executable, str(ROOT / "scan.py"), str(tmp_path / "data"),
                    str(tmp_path / "out"), "--threshold", str(exact + 0.000001)], check=True)
    summary = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert summary["dump_deployments"] == 0
