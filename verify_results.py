#!/usr/bin/env python3
"""Validate survey counts and threshold decisions; silent on success."""
from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    summary = json.loads((args.results / "summary.json").read_text())
    with (args.results / "byte-dumps.csv").open() as stream:
        dumps = list(csv.DictReader(stream))
    threshold = summary["threshold"]
    candidate_count = 0
    selected = set()
    with (args.results / "candidates.csv").open() as stream:
        for row in csv.DictReader(stream):
            candidate_count += 1
            if max(float(row["runtime_cov"] or 0), float(row["creation_cov"] or 0)) >= threshold:
                selected.add(row["compilation_id"])
    assert candidate_count == summary["candidate_compilations"], "candidate count"
    assert len(dumps) == summary["dump_deployments"], "deployment count"
    assert len({row["compilation_id"] for row in dumps}) == summary["dump_compilations"], "compilation count"
    assert dict(Counter(row["chain_id"] for row in dumps)) == summary["dump_deployments_by_chain"], "chain counts"
    assert dict(Counter(row["language"] for row in dumps)) == summary["dump_deployments_by_language"], "language counts"
    for row in dumps:
        assert row["compilation_id"] in selected, "deployment without selected compilation"
        assert max(float(row["runtime_cov"] or 0), float(row["creation_cov"] or 0)) >= threshold, "threshold"
    assert any(row["chain_id"] == "1" and row["address"].lower() ==
               "0x00000961ef480eb55e80d19ad83579a64c007002" for row in dumps), "known positive missing"


if __name__ == "__main__":
    main()
