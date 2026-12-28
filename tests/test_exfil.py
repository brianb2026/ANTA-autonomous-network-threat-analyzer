"""An office whose ordinary browsing hides seven small leaks (samples.exfil_lab): each must show,
with where it went, both in the checkup report of the capture and in What left (recorded), the
flow log a live capture keeps. The leaks: a DNS tunnel through the office's own resolver, ICMP
payloads, a slow HTTPS drip, an outside connection answered with data, a stuffed web address,
UDP over IPv6, and an unusual IP protocol."""
import asyncio

import pytest

from anta import flowlog, ledger, sessions
from anta.tools import samples
from anta.tools.gen_traffic import QUIET_LEAKS
from conftest import run_engine
from test_server import AUTH, make_client

T0 = 1_700_000_000.0  # (the capture's first second)


@pytest.fixture
def office(tmp_path):
    path = tmp_path / "exfil.pcap"
    samples.write_pcap(str(path), samples.exfil_lab())
    return path


def caught(devices: dict, label: str, leaks=samples.EXFIL):
    """Each leak's device sent at least 98% of what it leaked (headers aside), and the leak's
    destination is among the first five the report shows for it, marked as only this device's."""
    for dev, how, leaked, where in leaks:
        d = devices.get(dev)
        assert d, f"{label}: {how} from {dev} wasn't seen at all"
        assert d["sent"] + d["in_names"] >= 0.98 * leaked, f"{label}: {how} from {dev} counted short"
        shown = [t for t in d["to"][:5] if where in t["to"]]
        assert shown and shown[0]["devices"] == 1, f"{label}: {how} from {dev} isn't shown going to {where}"


def test_the_checkup_report_catches_every_leak(engine, office):
    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(office))
            return await (await c.get("/api/checkup", headers=AUTH)).json()
        finally:
            await c.close()
    r = asyncio.run(go())["report"]
    caught({d["ip"]: d for d in r["left"]}, "checkup")
    # The cover traffic is there too, and outweighs most leaks: they were hidden, not obvious.
    assert all(any(d["ip"] == ip for d in r["left"]) for ip in ("192.168.70.10", "192.168.70.11", "192.168.70.12"))


def test_what_left_recorded_catches_every_leak(engine, office, tmp_path, monkeypatch):
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(flowlog, "_now", lambda: T0)
    records = run_engine(engine, "-r", str(office))
    assert any(r.get("type") == "other" for r in records)  # (the engine reports ICMP and other protocols' totals)

    async def go():
        dash, c = await make_client()
        try:
            await feed(dash, records, {"mode": "live", "state": "running"})  # (as if captured live)
            dash.flowlog.flush()
            return ledger.answer(dash.flowlog.dir, T0 - 10, T0 + 2000)
        finally:
            await c.close()
    r = asyncio.run(go())
    assert r["chain"]["intact"]
    caught({d["ip"]: d for d in r["devices"]}, "what left (recorded)")


async def feed(dash, records, state):
    """The engine's records through the server's pipeline, during a session in `state`."""
    class Sessions:
        generation = 0
    Sessions.state = state
    dash.sessions = Sessions()
    queue = asyncio.Queue()
    task = asyncio.create_task(dash.consume(queue))
    for r in records:
        queue.put_nowait(r)
    while not queue.empty():
        await asyncio.sleep(0.02)
    await asyncio.sleep(0.1)
    task.cancel()


def test_the_demo_records_apart_from_the_real_log(engine, office, tmp_path, monkeypatch):
    """The demo is a capture file, but What left (recorded) shows it: it's recorded as if live, with
    heartbeats on the capture's clock, into a log of its own that the real one never sees."""
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(flowlog, "_now", lambda: T0)
    records = run_engine(engine, "-r", str(office))

    async def go():
        dash, c = await make_client()
        try:
            dash.demolog.heartbeat(T0 - 99999)  # (left from an earlier run of the demo)
            dash.reset_demolog()
            await feed(dash, records, {"mode": "file", "state": "running", "demo": True})
            r = await (await c.get("/api/ledger", headers=AUTH)).json()
            return r, dash.flowlog.files()
        finally:
            await c.close()
    r, real = asyncio.run(go())
    assert real == [] and r["demo"] and r["chain"]["intact"]
    assert r["from"] >= T0 and r["heartbeats"] >= 2 and r["coverage"] == 1.0  # (the whole demo, nothing older)
    caught({d["ip"]: d for d in r["devices"]}, "the demo's recording")


def test_the_demo_hides_quiet_leaks_the_report_still_shows(engine, tmp_path):
    """The in-app demo: five workstations that browse like the rest also leak a little, slowly,
    somewhere plausible. Each is buried by size under everyday traffic; the report shows it first."""
    path = tmp_path / "demo.pcap"
    sessions._generate_demo(str(path))

    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(path))
            return await (await c.get("/api/checkup", headers=AUTH)).json()
        finally:
            await c.close()
    r = asyncio.run(go())["report"]
    left = {d["ip"]: d for d in r["left"]}
    caught(left, "demo", QUIET_LEAKS)
    for dev, _, leaked, _ in QUIET_LEAKS:  # (hidden: each device sent far more in ordinary traffic)
        assert left[dev]["sent"] > 10 * leaked
