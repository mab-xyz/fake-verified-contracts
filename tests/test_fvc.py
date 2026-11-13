"""Validate the byte-dump measure on known cases fetched from Sourcify (tests/fixtures)."""
from __future__ import annotations

import json
from pathlib import Path

import fvc

FIX = Path(__file__).parent / "fixtures"


def cov(name: str, which: str = "runtime") -> float:
    d = json.loads((FIX / f"{name}.json").read_text())
    chunks = [c for s in d["sources"].values() for c in fvc.literals(s)]
    return fvc.coverage(d[which], chunks)


def test_positive_verbatim_dumps():
    assert cov("eip7002") > 0.98
    assert cov("eip4788") > 0.98


def test_negative_plain_solidity():
    assert cov("weth9") == 0.0


def test_boundary_solidity_with_hex_constant():
    # UniswapV2Library hard-codes the pair init code hash (hex"96e8ac42…"): a literal, not a dump.
    d = json.loads((FIX / "univ2router.json").read_text())
    assert any(len(c) == 64 for s in d["sources"].values() for c in fvc.literals(s))
    assert cov("univ2router") < 0.01


def test_coverage_alignment_and_edges():
    assert fvc.coverage("0x", ["aabb"]) == 0.0
    assert fvc.coverage("0aabbc", ["aabb"]) == 0.0  # odd offset: not byte-aligned
    assert fvc.coverage("aabbccdd", ["aabbccdd"]) == 1.0
    assert fvc.literals('x hex"aa_bb_cc_dd" y') == ["aabbccdd"]
