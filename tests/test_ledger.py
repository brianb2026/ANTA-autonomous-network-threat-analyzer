"""The flow log as evidence: chained lines, heartbeats, and "what left between these times"
(flowlog.py, ledger.py)."""
import asyncio
import datetime
import hashlib
import json
import struct

import pytest

from anta import flowlog, ledger, quiet, seal
from test_inventory import session
from test_server import AUTH, make_client

T = 1_790_000_000.0  # (2026-09-21 UTC)


@pytest.fixture(autouse=True)
def written_at_t(monkeypatch):
    """Lines are filed by the day they're written: write them on T's day."""
    monkeypatch.setattr(flowlog, "_now", lambda: T)


def log_of(tmp_path, n=5, beats=True):
    log = flowlog.FlowLog(str(tmp_path / "flows"))
    for i in range(n):
        log.write(session(src="10.0.0.5", dst="198.51.100.66", start=T + i * 60, end=T + i * 60 + 5, flow_id=i,
                          app="tls", tls={"sni": "files.example"}))
    if beats:
        for k in range(13):
            log.heartbeat(T + k * flowlog.HEARTBEAT)
    log.close()
    return log, tmp_path / "flows" / "flows-2026-09-21.jsonl"


def test_an_intact_log_and_its_answer(tmp_path):
    log, _ = log_of(tmp_path)
    r = ledger.answer(log.dir, T - 1, T + 3600)
    assert r["chain"]["intact"] and r["chain"]["lines"] == 18 and r["chain"]["head"]["n"] == 18
    d = r["devices"][0]
    assert (d["ip"], d["sent"], d["encrypted"], d["connections"]) == ("10.0.0.5", 5 * 1500, 5 * 1500, 5)
    assert d["to"][0]["to"] == "files.example" and r["largest"][0]["bytes"] == 1500
    assert r["heartbeats"] == 13 and r["coverage"] == 1.0 and not r["gaps"] and r["missed_packets"] == 0
    # A new FlowLog (a restart) continues the chain.
    log2 = flowlog.FlowLog(log.dir)
    log2.write(session(start=T + 900, end=T + 905))
    log2.close()
    assert ledger.verify(log.dir)["intact"] and ledger.verify(log.dir)["head"]["n"] == 19


def test_edits_deletions_and_forgeries_show(tmp_path):
    log, path = log_of(tmp_path, beats=False)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:1] + [lines[1].replace('"orig_bytes":1500', '"orig_bytes":15')] + lines[2:]) + "\n")
    v = ledger.verify(log.dir)
    assert not v["intact"] and v["problems"][0]["what"].startswith("this line was changed") and v["missing"] == []
    # Deleting a line leaves a hole in the numbers.
    path.write_text("\n".join(lines[:2] + lines[3:]) + "\n")
    v = ledger.verify(log.dir)
    assert v["missing"] == [[3, 3]] and not v["intact"]
    # Rewriting a line with a fresh hash breaks the link to the next one.
    body = json.loads(lines[1].rsplit(',"h":', 1)[0] + "}")
    body["orig_bytes"] = 15
    text = json.dumps(body, separators=(",", ":"))
    forged = f'{text[:-1]},"h":"{hashlib.sha256(text.encode()).hexdigest()}"}}'
    path.write_text("\n".join(lines[:1] + [forged] + lines[2:]) + "\n")
    v = ledger.verify(log.dir)
    assert not v["intact"] and "doesn't follow" in v["problems"][0]["what"]


def test_gaps_in_recording_and_unsealed_lines(tmp_path):
    log = flowlog.FlowLog(str(tmp_path / "flows"))
    for k in list(range(4)) + list(range(10, 13)):  # (no heartbeats from 15 to 50 minutes in)
        log.heartbeat(T + k * flowlog.HEARTBEAT)
    log.close()
    path = tmp_path / "flows" / "flows-2026-09-21.jsonl"
    path.write_text('{"ts":1790000000.0,"src":"10.0.0.9","dst":"203.0.113.1","orig_bytes":5}\n' + path.read_text())
    r = ledger.answer(log.dir, T, T + 3600)
    assert [(g["from"] - T, g["to"] - T) for g in r["gaps"]] == [(900.0, 3000.0)]
    assert r["chain"]["unsealed"] == 1 and r["chain"]["intact"] and round(r["coverage"], 3) == round(1 - 2100 / 3600, 3)
    assert [(g["from"] - T, g["to"] - T) for g in ledger.answer(log.dir, T, T + 5000)["gaps"]][-1] == (3600.0, 5000.0)


def test_retention_keeps_the_chain_intact(tmp_path, monkeypatch):
    # A connection from before midnight is written after midnight, among the next day's lines.
    day1 = datetime.datetime(2026, 9, 1, 23, 50, tzinfo=datetime.timezone.utc).timestamp()
    log = flowlog.FlowLog(str(tmp_path / "flows"), days=30)
    monkeypatch.setattr(flowlog, "_now", lambda: day1 - 30)
    log.write(session(start=day1 - 60, end=day1 - 30))
    monkeypatch.setattr(flowlog, "_now", lambda: day1 + 1800)  # (00:20 the next day)
    for k, start in enumerate((day1 + 900, day1, day1 + 1200)):  # (00:05, then 23:50 the day before, then 00:10)
        log.write(session(start=start, end=day1 + 1700, flow_id=k))
    log.close()
    assert [f["name"] for f in log.files()] == ["flows-2026-09-01.jsonl", "flows-2026-09-02.jsonl"]
    log.prune(today=datetime.date(2026, 10, 2))  # (the first day passes the 30-day retention)
    v = ledger.verify(log.dir)
    assert v["intact"] and v["starts_at"] == 2 and not v["missing"]


def test_a_power_cut_mid_line(tmp_path):
    log, path = log_of(tmp_path, n=2, beats=False)
    with open(path, "a") as fh:
        fh.write('{"ts":1790000000.0,"uid":"F9-00')  # (the power went mid-write)
    log2 = flowlog.FlowLog(log.dir)
    log2.write(session(start=T + 600, end=T + 605))
    log2.close()
    v = ledger.verify(log.dir)
    assert v["intact"] and v["cut"] == 1 and v["head"]["n"] == 3
    assert json.loads(path.read_text().splitlines()[-1])["n"] == 3  # (the new line is whole, on its own line)


def test_replayed_lines_and_dropped_packets(tmp_path):
    log = flowlog.FlowLog(str(tmp_path / "flows"))
    log.write(session(start=T + 10, end=T + 15), replayed=True)  # (from a capture file opened later)
    for k, dropped in enumerate((0, 10, 25, 5)):  # (the count restarts with a new capture)
        log.heartbeat(T + k * flowlog.HEARTBEAT, dropped)
    log.close()
    r = ledger.answer(log.dir, T, T + 900)
    assert r["devices"] == [] and r["missed_packets"] == 10 + 15 + 5 and r["chain"]["intact"]


def test_heartbeats_need_a_running_engine(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))

    async def go():
        dash, c = await make_client()
        try:
            class Live:
                state = {"mode": "live", "state": "running"}
            dash.sessions = Live()
            now = __import__("time").time()
            dash.analyzer.engine_stats = {"ts": now - 2}
            fresh = dash._capturing()
            dash.analyzer.engine_stats = {"ts": now - 600}  # (the engine stopped reporting: killed or stalled)
            stalled = dash._capturing()
            Live.state = {"mode": "live", "state": "authorizing"}
            dash.analyzer.engine_stats = {"ts": now - 2}
            return fresh, stalled, dash._capturing()
        finally:
            await c.close()
    assert asyncio.run(go()) == (True, False, False)


def test_the_endpoint(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))

    async def go():
        dash, c = await make_client()
        try:
            dash.flowlog.write(session(start=T, end=T + 5))
            bad = await c.get("/api/ledger?from=x", headers=AUTH)
            assert bad.status == 400
            return await (await c.get(f"/api/ledger?from={T - 10}&to={T + 600}", headers=AUTH)).json()
        finally:
            await c.close()
    r = asyncio.run(go())
    assert r["chain"]["intact"] and r["devices"][0]["sent"] == 1500 and r["recording"] is False


def test_destination_names():
    def name(host):
        return quiet.dest_name({"http": [{"host": host}]})
    assert name("Files.Example.com:8080") == "files.example.com" and name("[2001:db8::1]:8080") == "2001:db8::1"
    assert name("2001:db8::1") == "2001:db8::1" and quiet.dest_name({"tls": {"sni": "x.example"}}) == "x.example"


def test_a_section_header_claiming_too_much(tmp_path):
    path = tmp_path / "huge.pcapng"
    path.write_bytes(struct.pack("<II", seal.PCAPNG_SHB, 0x7FFFFFF0) + b"\x4d\x3c\x2b\x1a" + bytes(64))
    w = seal.walk(str(path))
    assert "bad_block" in w.issues and w.sections == 0


def test_the_server_writes_heartbeats_only_while_capturing(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(flowlog, "HEARTBEAT", 0.05)
    monkeypatch.setattr(flowlog, "_now", __import__("time").time)

    async def go():
        dash, c = await make_client()
        task = asyncio.create_task(dash.flusher())
        try:
            class Live:
                state = {"mode": "live", "state": "running"}
            dash.sessions = Live()
            now = __import__("time").time
            dash.analyzer.engine_stats = {"ts": now(), "kernel_dropped": 7, "if_dropped": 1}
            await asyncio.sleep(0.6)
            dash.analyzer.engine_stats = {"ts": now() - 600}  # (the engine went quiet)
            await asyncio.sleep(0.1)
            dash.flowlog.flush()
            before = ledger.verify(dash.flowlog.dir)["lines"]
            await asyncio.sleep(0.6)
            dash.flowlog.flush()
            return dash.flowlog.dir, before, ledger.verify(dash.flowlog.dir)["lines"]
        finally:
            task.cancel()
            await c.close()
    directory, before, after = asyncio.run(go())
    beats = [json.loads(line) for f in sorted((tmp_path / "data" / "flows").iterdir()) for line in f.read_text().splitlines()]
    assert before >= 2 and after == before and all(b["type"] == "heartbeat" and b["dropped"] == 8 for b in beats)
    assert ledger.verify(directory)["intact"]


def test_the_server_marks_lines_from_opened_files(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))

    async def go():
        dash, c = await make_client()
        try:
            class Sessions:
                state = {"mode": "file"}
            dash.sessions = Sessions()
            dash.settings["flowlog_files"] = True
            dash._log_flow(session(start=T, end=T + 5))
            Sessions.state = {"mode": "live"}
            dash._log_flow(session(start=T + 10, end=T + 15, flow_id=2))
            dash.flowlog.flush()
            return dash.flowlog.dir
        finally:
            await c.close()
    directory = asyncio.run(go())
    lines = [json.loads(x) for x in (tmp_path / "data" / "flows" / "flows-2026-09-21.jsonl").read_text().splitlines()]
    assert [x.get("replayed") for x in lines] == [True, None]
    assert ledger.answer(directory, T - 1, T + 60)["devices"][0]["connections"] == 1  # (only the live one counts)


def test_first_time_destinations(tmp_path):
    """A place a device never sent to before the stretch is marked first time; a place it used the
    day before is not, even if another device uses it for the first time."""
    log = flowlog.FlowLog(str(tmp_path / "flows"))
    day = 86400
    for k, (src, sni, start) in enumerate([("10.0.0.5", "files.example", T - day),          # (yesterday)
                                           ("10.0.0.5", "files.example", T + 60),
                                           ("10.0.0.5", "drop.example", T + 120),
                                           ("10.0.0.6", "files.example", T + 180)]):
        log.write(session(src=src, dst="198.51.100.66", start=start, end=start + 5, flow_id=k, app="tls", tls={"sni": sni}))
    log.close()
    r = ledger.answer(log.dir, T, T + 3600)
    assert r["since"] == T - day
    assert [(t["device"], t["to"]) for t in r["first_time"]] == [("10.0.0.5", "drop.example"), ("10.0.0.6", "files.example")]
    five = next(d for d in r["devices"] if d["ip"] == "10.0.0.5")
    assert {t["to"]: t["new"] for t in five["to"]} == {"drop.example": True, "files.example": False}
    # With nothing recorded before the stretch, nothing can be called new.
    r = ledger.answer(log.dir, T - day - 1, T + 3600)
    assert r["since"] is None and r["first_time"] == [] and not any(t["new"] for d in r["devices"] for t in d["to"])


def test_the_daily_fingerprint_in_a_folder(tmp_path, monkeypatch):
    """The newest line's hash goes into a file in a folder the user chose, once a day and only when
    something new was written; a log that isn't intact says so there. The folder must exist."""
    import os
    log, path = log_of(tmp_path, n=2, beats=False)
    keep = tmp_path / "usb"
    keep.mkdir()
    first = ledger.anchor(log.dir, str(keep))
    assert first["n"] == 2 and ledger.anchor(log.dir, str(keep)) is None  # (nothing new: nothing added)
    log2 = flowlog.FlowLog(log.dir)
    log2.write(session(start=T + 600, end=T + 605))
    log2.close()
    assert ledger.anchor(log.dir, str(keep))["n"] == 3
    path.write_text(path.read_text().replace('"orig_bytes":1500', '"orig_bytes":15', 1))
    log3 = flowlog.FlowLog(log.dir)
    log3.write(session(start=T + 700, end=T + 705))
    log3.close()
    ledger.anchor(log.dir, str(keep))
    lines = (keep / ledger.ANCHOR).read_text().splitlines()
    assert [ln.split("line ")[1].split(":")[0] for ln in lines] == ["2", "3", "4"]
    assert "not intact" in lines[-1] and "not intact" not in lines[1] and first["h"] in lines[0]

    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))

    async def go():
        dash, c = await make_client()
        try:
            dash.flowlog.write(session(start=T, end=T + 5))
            missing = (await c.put("/api/settings", headers=AUTH, json={"settings": {"anchor_dir": str(tmp_path / "nope")}})).status
            ok = await (await c.put("/api/settings", headers=AUTH, json={"settings": {"anchor_dir": str(keep)}})).json()
            (keep / ledger.ANCHOR).unlink()
            written = await (await c.post("/api/ledger/anchor", headers=AUTH, json={})).json()
            dash.flowlog.write(session(start=T + 9, end=T + 15, flow_id=2))
            fresh = await dash._anchor()  # (written less than a day ago: not again yet)
            old = __import__("time").time() - 2 * 86400
            os.utime(keep / ledger.ANCHOR, (old, old))
            due = await dash._anchor()
            return missing, ok["settings"]["anchor_dir"], written, fresh, due
        finally:
            await c.close()
    missing, saved, written, fresh, due = asyncio.run(go())
    assert missing == 400 and saved == str(keep) and written["written"]["n"] == 1 and written["error"] == ""
    assert fresh is None and due["n"] == 2


def test_an_evidence_package_anyone_can_check(tmp_path, monkeypatch):
    """The package holds the stretch's days of the log, the answer and a checker that runs on
    plain Python: it passes an intact log, matches a hash kept elsewhere, and catches an edit or
    a whole rewritten log. Days before the stretch stay out."""
    import subprocess
    import sys
    import zipfile
    monkeypatch.setattr(flowlog, "_now", lambda: T - 86400)
    log, _ = log_of(tmp_path, n=1, beats=False)  # (the day before: not in the package)
    monkeypatch.setattr(flowlog, "_now", lambda: T)
    log, path = log_of(tmp_path, n=3)
    kept = ledger.verify(log.dir)["head"]["h"]
    out = tmp_path / "evidence.zip"
    done = ledger.package(log.dir, T - 1, T + 3600, str(out), ledger.answer(log.dir, T - 1, T + 3600))
    assert done["files"] == 1 and done["intact"]

    def check(*args, edit=None):
        where = tmp_path / f"open{len(list(tmp_path.glob('open*')))}"
        zipfile.ZipFile(out).extractall(where)
        if edit:
            f = where / "flows" / path.name
            f.write_text(edit(f.read_text()))
        r = subprocess.run([sys.executable, "-I", str(where / "verify.py"), *args], capture_output=True, text=True, timeout=60)
        return r.returncode, r.stdout, where
    code, text, where = check(kept)
    assert code == 0 and "all intact" in text and f"matches line {done['head']['n']}" in text
    assert sorted(p.name for p in where.iterdir()) == ["README.txt", "answer.json", "flows", "verify.py"]
    assert [p.name for p in (where / "flows").iterdir()] == [path.name]
    readme = (where / "README.txt").read_text()
    for name in ("answer.json", "verify.py", f"flows/{path.name}"):
        data = (where / name).read_bytes()
        assert f"{hashlib.sha256(data).hexdigest()}  {name}" in readme
    assert json.loads((where / "answer.json").read_text())["devices"][0]["ip"] == "10.0.0.5"
    code, text, _ = check(edit=lambda t: t.replace('"orig_bytes":1500', '"orig_bytes":15', 1))
    assert code == 1 and "changed after it was written" in text
    code, text, _ = check(edit=lambda t: "".join(t.splitlines(True)[:1] + t.splitlines(True)[2:]))  # (a line removed)
    assert code == 1 and "doesn't follow the line before it" in text
    # A rewritten log (every hash redone) is intact on its own, but doesn't have the kept hash.
    other = flowlog.FlowLog(str(tmp_path / "forged"))
    for i in range(4):
        other.write(session(src="10.0.0.5", dst="198.51.100.66", start=T + i * 60, end=T + i * 60 + 5, flow_id=i))
    other.close()
    forged = (tmp_path / "forged" / path.name).read_text()
    code, text, _ = check(kept, edit=lambda t: forged)
    assert code == 1 and "all intact" in text and "no line here has it" in text

    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))

    async def go():
        dash, c = await make_client()
        try:
            dash.flowlog.write(session(start=T, end=T + 5))
            bad = (await c.post("/api/ledger/package", headers=AUTH, json={"from": "x"})).status
            r = await (await c.post("/api/ledger/package", headers=AUTH, json={"from": T - 60, "to": T + 60})).json()
            body = await (await c.get(r["download"], headers=AUTH)).read()
            return bad, r, body
        finally:
            await c.close()
    bad, r, body = asyncio.run(go())
    assert bad == 400 and r["name"] == "ANTA evidence 2026-09-21.zip" and r["files"] == 1 and body[:4] == b"PK\x03\x04"
