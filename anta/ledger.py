"""The recorded history as evidence: "did anything leave the network between these two times?"

The flow log (flowlog.py) keeps one chained line per connection and, while a live capture
runs, a heartbeat every few minutes. This reads it back and says:

  whether the lines are intact: each line's hash, and that each follows the one written before
    it, across every file (an edited, deleted or inserted line shows; days removed
    only by retention show as a missing start);
  whether the recorder was running throughout a stretch of time (heartbeats), so silence there
    means silence;
  what each device on the network sent out in that stretch, to where, how much of it encrypted,
    and the largest single transfers.

Files are read straight through; the chain check keeps only the ends of each run of consecutive
lines, remembered per file until the file changes.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
import re
import threading
import zipfile

from .flowlog import FILE_RE, HEARTBEAT
from .netmap import scope_of as _scope_of
from .features import registered_domain
from .quiet import DEVICE, ENCRYPTED_APPS, LOCAL, add_to, dest_name, dns_room

LINE = re.compile(r'^(.*),"h":"([0-9a-f]{64})"\}$')
ANCHOR = "ANTA flow log fingerprints.txt"  # in a folder the user chose, off this computer
_cache: dict[str, tuple] = {}  # file path -> ((size, mtime), its chain summary)
_cache_lock = threading.Lock()


def _files(directory: str) -> list[str]:
    return sorted(n for n in os.listdir(directory) if FILE_RE.fullmatch(n)) if os.path.isdir(directory) else []


def _lines(path: str):
    """(line number, record or None, problem) for each line, its own hash checked."""
    with open(path, encoding="utf-8", errors="replace") as fh:
        for i, raw in enumerate(fh, 1):
            raw = raw.rstrip("\n")
            if not raw:
                continue
            m = LINE.match(raw)
            try:
                if not m:
                    yield i, json.loads(raw), "unsealed"  # (written before the log was chained)
                    continue
                body = m.group(1) + "}"
                rec = json.loads(body)
            except ValueError:
                yield i, None, "unreadable"
                continue
            if hashlib.sha256(body.encode()).hexdigest() != m.group(2) or not isinstance(rec.get("n"), int):
                yield i, rec, "changed"
                continue
            rec["h"] = m.group(2)
            yield i, rec, ""


def _summary(directory: str, name: str) -> dict:
    """One file's runs of consecutive lines ([first n, its p, last n, its h]) and its problems."""
    path = os.path.join(directory, name)
    st = os.stat(path)
    key = (st.st_size, st.st_mtime_ns)
    with _cache_lock:
        hit = _cache.get(path)
    if hit and hit[0] == key:
        return hit[1]
    runs, problems, unsealed, cut = [], [], 0, 0
    for i, rec, problem in _lines(path):
        if problem == "unsealed":
            unsealed += 1
        elif problem == "unreadable":
            cut += 1  # (half a line from a power cut; a line really missing still shows as a gap in the numbers)
        elif problem:
            problems.append({"file": name, "line": i, "n": rec.get("n"), "what": "this line was changed after it was written"})
        elif runs and rec["n"] == runs[-1][2] + 1 and rec.get("p") == runs[-1][3]:
            runs[-1][2], runs[-1][3] = rec["n"], rec["h"]
        else:
            runs.append([rec["n"], rec.get("p"), rec["n"], rec["h"], name])
    out = {"runs": runs, "problems": problems, "unsealed": unsealed, "cut": cut}
    with _cache_lock:
        _cache[path] = (key, out)
    return out


def verify(directory: str) -> dict:
    """Whether the whole log is intact, and its newest line (the one to keep a copy of)."""
    runs, problems, unsealed, cut = [], [], 0, 0
    for name in _files(directory):
        s = _summary(directory, name)
        runs += s["runs"]
        problems += s["problems"]
        unsealed += s["unsealed"]
        cut += s["cut"]
    runs.sort(key=lambda r: r[0])
    changed = {p["n"] for p in problems if isinstance(p.get("n"), int)}
    missing = []
    for a, b in zip(runs, runs[1:], strict=False):
        if b[0] <= a[2]:
            problems.append({"file": b[4], "n": b[0], "what": f"line {b[0]} appears twice"})
        elif b[0] > a[2] + 1:
            gap = range(a[2] + 1, b[0])
            if len(gap) > len(changed) or not set(gap) <= changed:  # (a changed line is reported once, as changed)
                missing.append([a[2] + 1, b[0] - 1])
        elif b[1] != a[3]:
            problems.append({"file": b[4], "n": b[0],
                             "what": f"line {b[0]} doesn't follow line {a[2]}: lines were replaced or removed"})
    head = max(runs, key=lambda r: r[2]) if runs else None
    return {"intact": not problems and not missing, "problems": problems[:50], "missing": missing[:50], "unsealed": unsealed,
            "cut": cut,
            "lines": sum(r[2] - r[0] + 1 for r in runs), "starts_at": runs[0][0] if runs else None,
            "head": {"n": head[2], "h": head[3], "file": head[4]} if head else None}


def anchor(directory: str, folder: str) -> dict | None:
    """Add the log's newest line and its hash to a file in `folder` (a synced or removable folder):
    kept off this computer, it later proves nothing written before then was changed, even by someone
    who rewrote the whole log. Nothing is added when no line was written since the last one."""
    v = verify(directory)
    head = v["head"]
    if not head:
        return None
    path = os.path.join(folder, ANCHOR)
    try:
        with open(path, "rb") as fh:
            fh.seek(max(0, os.fstat(fh.fileno()).st_size - 4096))
            done = re.findall(rb"line (\d+):", fh.read())
    except FileNotFoundError:
        done = []
    if done and int(done[-1]) == head["n"]:
        return None
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    line = f"{stamp}  ANTA flow log, line {head['n']}: SHA-256 {head['h']}" + \
        ("" if v["intact"] else "  (the log was not intact when this was written)") + "\n"
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(line)
    return {"n": head["n"], "h": head["h"], "file": path, "line": line.strip()}


CHECKER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence", "verify.py")


def package(directory: str, first: float, last: float, out_path: str, result: dict) -> dict:
    """An evidence package (zip): the log's files from the stretch's first day to its newest line,
    the answer for that stretch, a checker anyone can run with plain Python, and a README with
    each file's SHA-256."""
    day = _day(first).isoformat()
    names = [n for n in _files(directory) if FILE_RE.fullmatch(n).group(1) >= day]
    v = verify(directory)
    sums, utc = [], lambda t: datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
        def put(arc: str, data: bytes) -> None:
            z.writestr(arc, data)
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {arc}")
        for n in names:
            with open(os.path.join(directory, n), "rb") as fh:
                put(f"flows/{n}", fh.read())
        with open(CHECKER, "rb") as fh:
            put("verify.py", fh.read())
        put("answer.json", json.dumps(result, indent=1, default=str).encode())
        head = v["head"]
        z.writestr("README.txt", "\n".join([
            "ANTA flow log: evidence package",
            "",
            f"The question: what left the network between {utc(first)} and {utc(last)}.",
            "answer.json is ANTA's answer; flows/ holds the recorded lines it was read from, one per connection,",
            "with heartbeats showing the recorder was running.",
            "",
            "To check the lines weren't changed: python3 verify.py",
            "If a hash of the log was kept elsewhere (for example 'ANTA flow log fingerprints.txt' in a synced",
            "folder), give it too: python3 verify.py HASH, or python3 verify.py \"ANTA flow log fingerprints.txt\"",
            "",
            f"When packaged the log was {'intact' if v['intact'] else 'NOT intact: see verify.py'}; "
            + (f"newest line {head['n']}, SHA-256 {head['h']}." if head else "it had no lines."),
            "",
            "SHA-256 of each file:",
            *sums, ""]))
    return {"files": len(names), "head": head, "intact": v["intact"]}


def span(directory: str) -> tuple[float | None, float | None]:
    """The first and last moment the log's lines cover (the demo's whole recording)."""
    lo = hi = None
    for name in _files(directory):
        for _, rec, problem in _lines(os.path.join(directory, name)):
            if rec is None or problem in ("changed", "unreadable"):
                continue
            ts = float(rec.get("ts") or 0)
            lo, hi = min(lo or ts, ts), max(hi or ts, ts + float(rec.get("duration") or 0))
    return lo, hi


def _day(ts: float) -> datetime.date:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).date()


def _out(rec: dict, scope_of):
    """What one live flow-log line says left the network: (device, where, bytes, encrypted, via,
    the outside address), with names looked up through the office resolver as (..., None)."""
    if rec.get("type") not in (None, "other") or rec.get("replayed"):
        return
    src, dst = str(rec.get("src") or ""), str(rec.get("dst") or "")
    if scope_of(src) in DEVICE and scope_of(dst) in LOCAL and rec.get("dns"):
        # Names looked up through the office resolver: it passes them on, so data can leave in them.
        for q in rec["dns"]:
            n = dns_room(str(q.get("query") or ""))
            if n:
                yield src, registered_domain(str(q["query"])), n, False, "name lookups", None
    for me, peer, sent in ((src, dst, rec.get("orig_bytes")), (dst, src, rec.get("resp_bytes"))):
        sent = int(sent or 0)
        if not sent or scope_of(me) not in DEVICE or scope_of(peer) in LOCAL:
            continue
        where = (dest_name(rec) if me == src else "") or peer  # (an incoming connection names the device itself)
        enc = bool(rec.get("tls")) or str(rec.get("service") or "").lower() in ENCRYPTED_APPS
        yield me, where, sent, enc, "" if rec.get("type") is None else str(rec.get("service") or ""), peer


def _seen(directory: str, name: str, scope_of) -> dict:
    """{(device, where): the first time it sent there} in one file, remembered until the file changes."""
    path = os.path.join(directory, name)
    st = os.stat(path)
    key = ("seen", st.st_size, st.st_mtime_ns, scope_of)
    with _cache_lock:
        hit = _cache.get(path + "\0seen")
    if hit and hit[0] == key:
        return hit[1]
    seen: dict = {}
    for _, rec, problem in _lines(path):
        if rec is None or problem in ("changed", "unreadable"):
            continue
        ts = float(rec.get("ts") or 0)
        for me, where, *_ in _out(rec, scope_of):
            seen[(me, where)] = min(ts, seen.get((me, where), ts))
    with _cache_lock:
        _cache[path + "\0seen"] = (key, seen)
    return seen


def answer(directory: str, first: float, last: float, scope_of=_scope_of) -> dict:
    """What left between `first` and `last`, whether the record is intact, and whether the
    recorder was running all along."""
    beats, out, largest = [], {}, []
    for name in _files(directory):
        day = datetime.date.fromisoformat(FILE_RE.fullmatch(name).group(1))
        # Files are by the day lines were written: a connection is written when it ends.
        # shortcut: connections ending over a day after the stretch aren't counted; read further on if long ones matter
        if not _day(first) <= day <= _day(last) + datetime.timedelta(days=1):
            continue
        for _, rec, problem in _lines(os.path.join(directory, name)):
            if rec is None or problem in ("changed", "unreadable"):
                continue  # (reported by verify; a changed line's numbers aren't trusted)
            ts = float(rec.get("ts") or 0)
            if rec.get("type") == "heartbeat":
                if first <= ts <= last:
                    beats.append((ts, int(rec.get("dropped") or 0)))
                continue
            if not (first <= ts <= last or ts < first <= ts + float(rec.get("duration") or 0)):
                continue
            for me, where, sent, enc, via, peer in _out(rec, scope_of):
                d = out.setdefault(me, {"ip": me, "sent": 0, "encrypted": 0, "connections": 0, "in_names": 0, "to": {}})
                add_to(d["to"], where, sent, enc, via)
                if peer is None:
                    d["in_names"] += sent
                    continue
                d["sent"] += sent
                d["encrypted"] += sent if enc else 0
                d["connections"] += 1
                largest.append({"ts": ts, "device": me, "to": where, "address": peer, "bytes": sent, "encrypted": enc,
                                "service": rec.get("service") or "", "uid": rec.get("uid")})
                if len(largest) > 400:
                    largest = sorted(largest, key=lambda x: -x["bytes"])[:200]

    # Coverage: the recorder ran wherever heartbeats come no further apart than twice their interval.
    beats.sort()
    missed = 0  # packets the capture dropped: each heartbeat has the running count (it restarts with the capture)
    for (_, a), (_, b) in zip(beats, beats[1:], strict=False):
        missed += b - a if b >= a else b
    gaps, edge = [], first
    for t in [b[0] for b in beats] + [last]:
        if t - edge > 2 * HEARTBEAT:
            gaps.append({"from": edge, "to": t, "seconds": t - edge})
        edge = t
    covered = max(0.0, (last - first) - sum(g["seconds"] for g in gaps))
    users: dict[str, int] = {}  # (destinations no other device uses first: see quiet.py)
    for d in out.values():
        for w in d["to"]:
            users[w] = users.get(w, 0) + 1
    # First time: places a device had never sent to in the log before this stretch (a leak's new home).
    earliest: dict = {}
    for name in _files(directory):
        for k, ts in _seen(directory, name, scope_of).items():
            earliest[k] = min(ts, earliest.get(k, ts))
    since = min(earliest.values(), default=None)
    remembers = since is not None and since < first
    devices, fresh = [], []
    for d in out.values():
        for w, t in d["to"].items():
            t["devices"] = users[w]
            t["new"] = remembers and earliest.get((d["ip"], w), first) >= first
            if t["new"]:
                fresh.append({"device": d["ip"], **t})
        d["to"] = sorted(d["to"].values(), key=lambda t: (t["devices"] > 1, not t["new"], -t["bytes"]))[:10]
        devices.append(d)
    devices.sort(key=lambda d: -(d["sent"] + d["in_names"]))
    return {
        "from": first, "to": last, "chain": verify(directory),
        "heartbeats": len(beats), "gaps": gaps[:100], "covered": covered, "missed_packets": missed,
        "coverage": covered / (last - first) if last > first else 0.0,
        "devices": devices[:500], "largest": sorted(largest, key=lambda x: -x["bytes"])[:25],
        "since": since if remembers else None,
        "first_time": sorted(fresh, key=lambda t: (t["devices"] > 1, -t["bytes"]))[:50],
        "totals": {"sent": sum(d["sent"] for d in devices), "encrypted": sum(d["encrypted"] for d in devices),
                   "in_names": sum(d["in_names"] for d in devices),
                   "devices": len(devices)},
        "notes": [
            "Only what crossed the point where ANTA records is covered: a phone hotspot, or one cloud service copying "
            "to another, never passes it.",
            "A connection that overlaps the stretch counts in full, since the log keeps its totals, not when each byte went.",
            "The log proves itself back to its newest line. Keep a copy of that line's hash somewhere else (send it to "
            "someone you trust): later it shows nothing written before then was changed, even by someone who rewrote "
            "the whole log.",
        ],
    }
