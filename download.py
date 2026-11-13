#!/usr/bin/env python3
"""Download the tables of Sourcify's public Parquet export (v2) needed by scan.py.

Usage: download.py DATA_DIR [--workers N]

Files already present with the listed size are skipped; output is silent on success.
"""
from __future__ import annotations

import argparse
import sys
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

LIST = "https://export.sourcify.dev/"
BUCKET = "https://storage.googleapis.com/sourcify-production-parquet-export/"
TABLES = ("sources", "compiled_contracts_sources", "compiled_contracts", "verified_contracts",
          "sourcify_matches", "contract_deployments", "code")


def objects(table: str) -> list[tuple[str, int]]:
    out, marker = [], None
    while True:
        q = {"prefix": f"v2/{table}/", "max-keys": "1000"} | ({"marker": marker} if marker else {})
        root = ET.fromstring(urllib.request.urlopen(LIST + "?" + urllib.parse.urlencode(q), timeout=60).read())
        ns = {"s": root.tag.split("}")[0].lstrip("{")}
        page = [(n.findtext("s:Key", namespaces=ns), int(n.findtext("s:Size", namespaces=ns)))
                for n in root.findall("s:Contents", ns)]
        out += page
        if root.findtext("s:IsTruncated", namespaces=ns) != "true" or not page:
            return out
        marker = page[-1][0]


def fetch(data: Path, key: str, size: int) -> None:
    dst = data / key
    if dst.exists() and dst.stat().st_size == size:
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp = dst.with_suffix(".part")
    with urllib.request.urlopen(BUCKET + key, timeout=120) as r, tmp.open("wb") as f:
        while chunk := r.read(1 << 20):
            f.write(chunk)
    if tmp.stat().st_size != size:
        raise RuntimeError(f"{key}: size {tmp.stat().st_size} != {size}")
    tmp.replace(dst)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("data", type=Path)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--sources-only", action="store_true", help="omit the code table for the source-content survey")
    a = ap.parse_args()
    tables = tuple(t for t in TABLES if not (a.sources_only and t == "code"))
    todo = [o for t in tables for o in objects(t)]
    with ThreadPoolExecutor(a.workers) as ex:
        errors = [e for e in ex.map(lambda o: _safe(a.data, *o), todo) if e]
    for e in errors:
        print(e, file=sys.stderr)
    return 1 if errors else 0


def _safe(data: Path, key: str, size: int) -> str | None:
    for _ in range(3):
        try:
            fetch(data, key, size)
            return None
        except Exception as e:  # noqa: BLE001 - retried, then reported
            err = f"{key}: {e}"
    return err


if __name__ == "__main__":
    sys.exit(main())
