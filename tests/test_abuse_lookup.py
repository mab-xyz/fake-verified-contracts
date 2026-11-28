"""Strict address handling for incident/abuse leads, not transaction hashes."""
from __future__ import annotations

import pytest

from abuse_lookup import address_bytes


def test_address_controls():
    assert address_bytes("0x" + "Ab" * 20) == bytes.fromhex("ab" * 20)
    with pytest.raises(ValueError):
        address_bytes("0x" + "ab" * 32)
    with pytest.raises(ValueError):
        address_bytes("0x" + "ab" * 19)


def test_metadata_lookup_controls(tmp_path):
    import json
    import shutil
    import subprocess
    import sys
    from pathlib import Path

    import duckdb
    from test_scan import build_export

    data = tmp_path / "data"
    build_export(data / "v2")
    shutil.rmtree(data / "v2/code")
    deployment_file = data / "v2/contract_deployments/contract_deployments_0_1.parquet"
    con = duckdb.connect()
    con.read_parquet(str(deployment_file)).create("d")
    con.execute("UPDATE d SET address=? WHERE id=?", [address_bytes("0x00000961ef480eb55e80d19ad83579a64c007002"), "d1"])
    con.execute("COPY d TO ? (FORMAT parquet)", [str(deployment_file)])
    weth = json.loads((Path(__file__).parent / "fixtures/weth9.json").read_text())["address"]
    leads = tmp_path / "leads.json"
    leads.write_text(json.dumps([dict(address=weth, provenance="test-lead", reference="independent fixture")]))
    subprocess.run([sys.executable, "abuse_lookup.py", str(data), str(leads), str(tmp_path / "out")], check=True)
    summary = json.loads((tmp_path / "out/summary.json").read_text())
    assert summary["matched_addresses_by_provenance"] == {"test-lead": 1}
    assert summary["controls"] == {"control-positive": 1}
