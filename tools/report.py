#!/usr/bin/env python3
"""Generate an offline HTML report from local observer metadata."""
import argparse
import collections
import html
from pathlib import Path

def summarize(path):
    counts = collections.Counter()
    previous = path.with_suffix(".previous")
    if previous == path:
        previous = path.with_suffix(".previous.previous")
    for p in (previous, path):
        if not p.exists():
            continue
        with p.open("rb") as f:
            data = f.read(8 * 1024 * 1024)
        for line in data.splitlines():
            fields = line.split()
            if len(fields) == 2 and fields[0].isdigit() and fields[1] in (b"http", b"tcp"):
                counts[fields[1].decode()] += 1
            else:
                counts["invalid"] += 1
    return counts

def main():
    p = argparse.ArgumentParser()
    p.add_argument("journal", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    counts = summarize(a.journal)
    rows = "".join(f"<tr><th>{html.escape(k)}</th><td>{counts[k]}</td></tr>" for k in ("http", "tcp", "invalid"))
    a.output.write_text('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Observer report</title><style>body{font:16px system-ui;max-width:680px;margin:48px auto;padding:16px;color:#172033}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:16px;border-bottom:1px solid #ddd}</style><h1>Observer report</h1><p>Local retained metadata snapshot</p><table>'+rows+'</table>', encoding="utf-8")
if __name__ == "__main__":
    main()
