"""Independent examples for the offline source classifier."""
from __future__ import annotations

import full_analysis


def test_pipeline_resumes_without_bytecode(tmp_path):
    import json
    import shutil
    import subprocess
    import sys
    from test_scan import build_export

    build_export(tmp_path / "data/v2")
    shutil.rmtree(tmp_path / "data/v2/code")
    subprocess.run([sys.executable, "source_scan.py", str(tmp_path / "data"), str(tmp_path / "survey")], check=True)
    command = [sys.executable, "full_analysis.py", str(tmp_path / "data"),
               str(tmp_path / "survey"), str(tmp_path / "analysis")]
    for _ in range(2):
        subprocess.run(command, check=True)
        summary = json.loads((tmp_path / "analysis/summary.json").read_text())
        assert summary["selected_sources"] == 1
        assert summary["categories"] == {"literal-runtime-wrapper": 1}
        assert json.loads((tmp_path / "analysis/progress.json").read_text())["stage"] == "complete"


def test_raw_runtime_wrapper():
    result = full_analysis.classify('object "x" { code { verbatim_0i_0o(hex"6001600055") } }')
    assert result["category"] == "literal-runtime-wrapper"
    assert result["verbatim_calls"] == 1


def test_addresses_are_not_runtime_wrappers():
    source = 'address x=0x' + '12' * 20 + '; address y=0x' + '34' * 20 + ';'
    assert full_analysis.classify(source)["category"] == "address-data"


def test_comments_and_strings_are_not_verbatim_calls():
    assert full_analysis.classify('// verbatim_0i_0o(hex"6001600055")')["category"] == "unresolved"
    assert full_analysis.classify('string s="verbatim_0i_0o(hex)";')["verbatim_calls"] == 0


def test_boundary_mixed_wrapper():
    source = 'contract X { function f() public { /* verbatim_0i_0o */ } }'
    assert full_analysis.classify(source)["category"] == "unresolved"
