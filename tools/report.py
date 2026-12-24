#!/usr/bin/env python3
"""Generate an offline HTML report from local observer metadata."""
import argparse
import collections
import html
from pathlib import Path

KINDS = ("http", "tls", "ssh", "tcp", "silent", "login", "ratelimited")

def summarize(path):
    kinds, sources, requests = collections.Counter(), collections.Counter(), collections.Counter()
    invalid = 0
    for p in (path.with_suffix(".previous"), path):
        if not p.exists():
            continue
        with p.open("rb") as f:
            data = f.read(64 * 1024 * 1024)
        for line in data.decode("utf-8", "replace").splitlines():
            fields = line.split("\t")
            if len(fields) != 8 or not fields[0].isdigit() or fields[4] not in KINDS:
                invalid += 1
                continue
            kinds[fields[4]] += 1
            sources[fields[1]] += 1
            if fields[4] == "http" and fields[6] != "-":
                requests[fields[6]] += 1
    return kinds, sources, requests, invalid

def table(title, rows):
    body = "".join(f"<tr><th>{html.escape(str(k))}</th><td>{n}</td></tr>" for k, n in rows)
    return f"<h2>{html.escape(title)}</h2><table>{body}</table>" if rows else ""

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("journal", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    kinds, sources, requests, invalid = summarize(a.journal)
    # Journal fields are attacker-controlled; everything is HTML-escaped in table().
    body = (table("By kind", [(k, kinds[k]) for k in KINDS] + [("unparseable lines", invalid)])
            + table("Top sources", sources.most_common(20)) + table("Top HTTP requests", requests.most_common(20)))
    a.output.write_text('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Observer report</title><style>body{font:16px system-ui;max-width:760px;margin:48px auto;padding:16px;color:#172033}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px 16px;border-bottom:1px solid #ddd;word-break:break-all}td{width:6em}</style><h1>Observer report</h1><p>Local retained metadata snapshot</p>' + body, encoding="utf-8")

if __name__ == "__main__":
    main()
