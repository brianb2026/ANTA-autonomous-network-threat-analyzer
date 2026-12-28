#!/usr/bin/env python3
"""Checks an ANTA flow log handed over as evidence. Needs only Python 3, nothing installed.

    python3 verify.py                      check every line in flows/
    python3 verify.py HASH ...             also: does a line have this hash (a copy you kept elsewhere)?
    python3 verify.py "fingerprints.txt"   the same, for each hash in that file

Each line holds the SHA-256 of its own text and the hash of the line before it, so a line that
was changed, removed or put in afterwards shows here. A hash kept off the recording computer
proves every line up to that one is as it was when the copy was made.
"""
import hashlib
import json
import os
import re
import sys

LINE = re.compile(r'^(.*),"h":"([0-9a-f]{64})"\}$')
HERE = os.path.dirname(os.path.abspath(__file__))


def main(args):
    folder = os.path.join(HERE, "flows")
    names = sorted(n for n in os.listdir(folder) if re.fullmatch(r"flows-\d{4}-\d{2}-\d{2}\.jsonl", n))
    bad, by_hash, prev, first = [], {}, None, None
    for name in names:
        with open(os.path.join(folder, name), encoding="utf-8", errors="replace") as fh:
            for i, raw in enumerate(fh, 1):
                raw = raw.rstrip("\n")
                m = LINE.match(raw)
                if not raw or not m:
                    continue  # (a line cut short by a power cut, or written before lines were chained)
                body = m.group(1) + "}"
                try:
                    rec = json.loads(body)
                except ValueError:
                    continue
                if hashlib.sha256(body.encode()).hexdigest() != m.group(2) or not isinstance(rec.get("n"), int):
                    bad.append(f"{name} line {i}: changed after it was written")
                    continue
                if prev is None:
                    first = rec
                elif rec["n"] != prev[0] + 1 or rec.get("p") != prev[1]:
                    bad.append(f"{name} line {i}: doesn't follow the line before it (number {prev[0]}); "
                               "lines were removed, replaced or put in")
                prev = (rec["n"], m.group(2))
                by_hash[m.group(2)] = rec["n"]
    if prev is None:
        print("No chained lines found in flows/.")
        return 2
    print(f"Lines {first['n']} to {prev[0]} checked: " + ("all intact." if not bad else f"{len(bad)} problem(s):"))
    for b in bad[:50]:
        print("  " + b)
    print(f"Newest line: {prev[0]}, SHA-256 {prev[1]}")
    kept = []
    for a in args:
        kept += re.findall(r"[0-9a-f]{64}", open(a, encoding="utf-8").read()) if os.path.isfile(a) else [a.lower()]
    for h in kept:
        n = by_hash.get(h)
        print(f"Kept hash {h[:16]}…: " + (f"matches line {n}: every line up to it is as it was when the copy was made."
                                         if n else "no line here has it (made before these lines, or they were changed)."))
    return 1 if bad or any(h not in by_hash for h in kept) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
