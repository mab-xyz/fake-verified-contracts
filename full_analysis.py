#!/usr/bin/env python3
"""Classify every selected source and optionally verify live source hashes.

Reads the completed source survey and its original export, never bytecode.
Writes resumable per-source records, progress.json, sources.csv and summary.json.
Categories are lexical hypotheses, not semantic or maliciousness verdicts.
"""
from __future__ import annotations

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import time
import urllib.request

import duckdb
import source_scan


def classify(content: str) -> dict:
    """Return conservative lexical signals; ambiguous sources remain unresolved."""
    code = source_scan.TOKENS.sub(lambda m: " " if m[0].startswith(("//", "/*", "#")) else m[0], content)
    syntax = source_scan.TOKENS.sub(" ", code)
    measured = source_scan.measure(content)
    numeric = re.findall(r"\b0x([0-9a-fA-F_]+)\b", syntax)
    numeric = [value.replace("_", "") for value in numeric]
    addresses = sum(len(value) for value in numeric if len(value) == 40)
    hex_strings = re.findall(r'''\bhex["']([0-9a-fA-F_\s]+)["']''', code)
    longest = max((len(re.sub(r"[\s_]", "", value)) for value in hex_strings), default=0)
    verbatim = len(re.findall(r"\bverbatim_\d+i_\d+o\s*\(", syntax))
    creates = len(re.findall(r"\bcreate2?\s*\(", syntax))
    if verbatim and longest >= 8:
        category = "literal-runtime-wrapper"
    elif creates and longest >= 64:
        category = "embedded-deployment-data"
    elif addresses and addresses >= measured["data_chars"] * 0.6:
        category = "address-data"
    elif numeric and sum(map(len, numeric)) >= measured["data_chars"] * 0.6:
        category = "numeric-constant-data"
    elif longest >= 64:
        category = "literal-data-unresolved-purpose"
    else:
        category = "unresolved"
    return dict(measured, category=category, verbatim_calls=verbatim, create_calls=creates,
                address_digits=addresses, longest_hex_literal_digits=longest,
                interpretation="automated lexical hypothesis; not a maliciousness verdict")


def save(path: Path, data: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(data, indent=2) + "\n")
    temporary.replace(path)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("data", type=Path)
    parser.add_argument("survey", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--verify-live", action="store_true")
    parser.add_argument("--request-interval", type=float, default=1.0)
    parser.add_argument("--memory", default="8GB")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    args.data, args.survey, args.out = args.data.resolve(), args.survey.resolve(), args.out.resolve()
    args.out.mkdir(parents=True, exist_ok=True)
    for directory in ("records", "source-text", "api-cache"):
        (args.out / directory).mkdir(exist_ok=True)
    manifest = args.out / "manifest.json"
    identity = {"script_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "measure_sha256": hashlib.sha256(Path(source_scan.__file__).read_bytes()).hexdigest(),
                "survey_summary_sha256": hashlib.sha256((args.survey / "summary.json").read_bytes()).hexdigest()}
    if manifest.exists():
        assert json.loads(manifest.read_text())["identity"] == identity, "Use a new output directory for changed code or survey"
    else:
        save(manifest, {"identity": identity, "started_at": datetime.now(timezone.utc).isoformat(),
                        "data": str(args.data), "survey": str(args.survey),
                        "verify_live": args.verify_live, "duckdb": duckdb.__version__})
    con = duckdb.connect()
    con.execute("SET memory_limit = ?", [args.memory])
    con.execute("SET threads=2")
    con.execute("SET temp_directory = ?", [str(args.out / "spill")])
    con.read_parquet(str(args.survey / "source-work-v1/source-scores.parquet")).create_view("scores")
    threshold = json.loads((args.survey / "summary.json").read_text())["threshold_exclusive"]
    con.execute(f"CREATE VIEW selected AS SELECT * FROM scores WHERE data_chars >= 8 AND data_chars::DOUBLE / nullif(code_chars,0) > {float(threshold)}")
    expected = con.sql("SELECT count(*) FROM selected").fetchall()[0][0]

    def progress(stage: str, done: int) -> None:
        save(args.out / "progress.json", {"stage": stage, "processed": done, "total": expected,
                                          "updated_at": datetime.now(timezone.utc).isoformat()})

    extracted = args.out / "selected-content.parquet"
    if not extracted.exists():
        progress("extract-selected-sources", 0)
        con.read_parquet(str(args.data / "v2/sources/*.parquet")).create_view("source_export")
        temporary = args.out / "selected-content.tmp.parquet"
        con.execute("COPY (SELECT s.source_hash, s.content FROM source_export s JOIN selected USING (source_hash)) TO ? (FORMAT parquet)", [str(temporary)])
        temporary.replace(extracted)
    cursor = con.execute("SELECT source_hash, content FROM read_parquet(?)", [str(extracted)])
    done = 0
    while batch := cursor.fetchmany(8):
        for raw_hash, content in batch:
            source_hash = bytes(raw_hash).hex()
            record = args.out / "records" / f"{source_hash}.json"
            if not record.exists():
                assert hashlib.sha256(content.encode()).hexdigest() == source_hash, "Export source hash mismatch"
                (args.out / "source-text" / f"{source_hash}.txt").write_text(content)
                signals = classify(content)
                save(record, dict(signals, source_hash=source_hash,
                                  source_data_fraction=signals["data_chars"] / max(signals["code_chars"], 1)))
            done += 1
            progress("classify-sources", done)
    assert done == expected
    # One representative deployment per compilation, then one association per source.
    con.read_csv(str(args.survey / "source-files.csv")).create_view("files")
    con.read_csv(str(args.survey / "source-dominated-deployments.csv")).create_view("deployments")
    links = con.sql("""WITH d AS (
        SELECT compilation_id, first(chain_id ORDER BY chain_id, address) AS chain_id,
               first(address ORDER BY chain_id, address) AS address
        FROM deployments GROUP BY 1)
        SELECT f.source_hash, f.path, d.chain_id, d.address
        FROM files f JOIN d USING (compilation_id)
        QUALIFY row_number() OVER (PARTITION BY f.source_hash ORDER BY d.chain_id, d.address, f.path)=1
        """).fetchall()
    linked = {h: (path, chain, address) for h, path, chain, address in links}
    done = 0
    for record_path in sorted((args.out / "records").glob("*.json")):
        record = json.loads(record_path.read_text())
        source_hash = record["source_hash"]
        if source_hash in linked:
            path, chain, address = linked[source_hash]
            record.update(path=path, chain_id=chain, address=address)
            if args.verify_live and "live_status" not in record:
                url = f"https://sourcify.dev/server/v2/contract/{chain}/{address}?fields=sources"
                record["api_url"] = url
                cache = args.out / "api-cache" / f"{chain}-{address}.json"
                try:
                    if cache.exists():
                        payload = json.loads(cache.read_text())
                    else:
                        for attempt in range(3):
                            try:
                                time.sleep(args.request_interval)
                                request = urllib.request.Request(url, headers={"User-Agent": "fake-verified-contracts-source-survey/1"})
                                with urllib.request.urlopen(request, timeout=45) as response:
                                    payload = json.load(response)
                                save(cache, payload)
                                break
                            except Exception:
                                if attempt == 2:
                                    raise
                                time.sleep(5 * (attempt + 1))
                    live_hash = hashlib.sha256(payload["sources"][path]["content"].encode()).hexdigest()
                    record.update(live_status="hash-matched" if live_hash == source_hash else "different-live-source", live_source_hash=live_hash)
                except Exception as error:
                    record.update(live_status="lookup-failed", live_error=str(error))
        else:
            record["live_status"] = "no-verified-deployment-link"
        save(record_path, record)
        done += 1
        progress("verify-live-sources" if args.verify_live else "link-sources", done)
    records = [json.loads(path.read_text()) for path in sorted((args.out / "records").glob("*.json"))]
    assert len(records) == expected
    fields = sorted({key for record in records for key in record})
    with (args.out / "sources.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(records)
    summary = {"selected_sources": expected, "categories": dict(Counter(row["category"] for row in records)),
               "live_status": dict(Counter(row.get("live_status", "not-requested") for row in records)),
               "completed_at": datetime.now(timezone.utc).isoformat(),
               "limitation": "Automated source-only signals, not confirmed fake-verification counts or semantic audits"}
    assert sum(summary["categories"].values()) == expected
    save(args.out / "summary.json", summary)
    progress("complete", expected)
    if args.json:
        print(json.dumps(summary))


if __name__ == "__main__":
    main()
