"""Source dominance measured independently of compilation output."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import source_scan
from test_scan import build_export


def test_source_measure():
    # Independent counts: eight data digits, thirteen non-whitespace code characters.
    assert source_scan.measure('hex"aabbccdd"') == {"code_chars": 13, "data_chars": 8}
    assert source_scan.measure('// hex"aabbccdd"\nx = 1;')["data_chars"] == 0
    assert source_scan.measure('/* ignored */ 0b01010101')["data_chars"] == 8
    assert source_scan.measure('"https://example.org"')["data_chars"] == 0
    assert source_scan.measure('/* nothing */')["code_chars"] == 0
    assert source_scan.measure('# 0xdeadbeef\nx = 1')["data_chars"] == 0
    assert source_scan.measure('hex"aabbccdd";ab') == {"code_chars": 16, "data_chars": 8}


def test_known_sources():
    fixtures = Path(__file__).parent / "fixtures"
    for name, expected in (("eip4788", True), ("eip7002", True), ("weth9", False), ("univ2router", False)):
        sources = json.loads((fixtures / f"{name}.json").read_text())["sources"]
        scores = [source_scan.measure(content) for content in sources.values()]
        assert any(s["data_chars"] / max(s["code_chars"], 1) > 0.5 for s in scores) == expected


def test_export_without_bytecode(tmp_path: Path):
    build_export(tmp_path / "data" / "v2")
    import shutil

    shutil.rmtree(tmp_path / "data" / "v2" / "code")
    subprocess.run([sys.executable, "source_scan.py", str(tmp_path / "data"), str(tmp_path / "out")], check=True)
    summary = json.loads((tmp_path / "out" / "summary.json").read_text())
    assert summary["selected_compilations"] == 1
    assert summary["selected_deployments"] == 1
