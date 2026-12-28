"""The checkup report: a network checkup for an IT client and a device report for a maker, built
from ANTA's own findings, with the recording's fingerprint, escaped HTML and no passwords."""
import asyncio
import json
import os
import shutil
import subprocess

import pytest

from anta import checkup
from anta.tools import samples
from conftest import run_engine
from test_server import AUTH, make_client

WEB = os.path.join(os.path.dirname(checkup.__file__), "web")


def fetch(tmp_path, query=""):
    path = tmp_path / "office.pcap"
    samples.write_pcap(str(path), samples.software_lab())

    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(path))
            return await (await c.get(f"/api/checkup{query}", headers=AUTH)).json()
        finally:
            await c.close()
    return asyncio.run(go())


def test_network_checkup(engine, tmp_path):
    d = fetch(tmp_path)
    r = d["report"]
    assert r["kind"] == "network" and d["file_name"] == "network_checkup_network.html"
    assert r["counts"]["1"] == 7 and r["findings"][0]["label"] == "Fix now" and len(r["fingerprint"]) == 64
    what = {f["what"] for f in r["findings"]}
    assert {"vsftpd 2.3.4", "Windows 7 6.1", "FTP offered"} <= what
    left = {x["ip"]: x for x in r["left"]}
    assert left["192.168.50.12"]["to"][0]["to"] == "pypi.org"  # (where it went, by name)
    assert r["fingerprint"] in d["html"] and "<script" not in d["html"]


def test_device_report_and_etsi(engine, tmp_path):
    r = fetch(tmp_path, "?device=192.168.50.22")["report"]
    assert r["kind"] == "device" and {f["devices"][0] for f in r["findings"]} == {"192.168.50.22"}
    etsi = {x["id"]: x["status"] for x in r["etsi"]}
    assert etsi == {"5.1": "Not seen in traffic", "5.3": "Concern", "5.5": "Concern", "5.6": "Concern",
                    "5.8": "Not seen in traffic"}
    assert fetch(tmp_path, "?device=not-an-ip") == {"error": "device must be an IP address"}


def test_logins_alerts_and_escaping():
    login = {"client": "10.0.0.5", "server": "10.0.0.9", "service": "Telnet", "user": "<admin>", "anonymous": False,
             "logins": 2, "accepted": 1, "default_secret": True, "safer": "SSH"}
    alerts = [{"id": "A1", "severity": "high", "title": "Beacon", "headline": "x", "src_ip": "10.0.0.5", "dst_ip": "203.0.113.9"},
              {"id": "A2", "severity": "high", "title": "Dismissed", "src_ip": "10.0.0.5",
               "triage": {"status": "false_positive"}}]
    assets = [{"ip": "10.0.0.9", "scope": "private", "services": ["Telnet (TCP 23)"], "ports": [["tcp", 23]]},
              {"ip": "10.0.0.5", "scope": "private", "name": "<b>pc</b>"}]
    quiet = {"devices": [{"ip": "10.0.0.5", "open": 5000, "encrypted": 1000, "icmp": 0, "connections": 2, "silent": False,
                          "to": [{"to": "evil<x>.example", "bytes": 4000, "encrypted": 0, "connections": 1}]}]}
    r = checkup.build(assets, {}, {"logins": [login]}, quiet, None, alerts)
    assert [f["what"] for f in r["findings"]] == ["Beacon", "Clear-text Telnet login", "Telnet offered"]
    assert "well-known default" in r["findings"][1]["why"] and "change that password" in r["findings"][1]["fix"]
    page = checkup.render(r)
    assert "&lt;admin&gt;" in page and "&lt;b&gt;pc&lt;/b&gt;" in page and "evil&lt;x&gt;" in page
    assert "<admin>" not in page and "<b>pc" not in page
    dev = checkup.build(assets, {}, {"logins": [login]}, quiet, None, alerts, device="10.0.0.9")
    etsi = {x["id"]: x for x in dev["etsi"]}
    assert etsi["5.1"]["status"] == "Concern" and etsi["5.6"]["status"] == "Concern"
    assert etsi["5.8"]["status"] == "Not seen in traffic"


def test_saving_the_report(engine, tmp_path):
    path = tmp_path / "office.pcap"
    samples.write_pcap(str(path), samples.software_lab())

    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(path))
            d = await (await c.get("/api/checkup?device=192.168.50.22", headers=AUTH)).json()
            offer = await (await c.post("/api/save/text", json={"name": d["file_name"], "type": "html", "content": d["html"]},
                                        headers=AUTH)).json()
            r = await c.get(offer["download"], headers=AUTH)
            return d, offer, r.headers, await r.text()
        finally:
            await c.close()
    d, offer, headers, body = asyncio.run(go())
    assert offer["name"] == "device_report_192.168.50.22.html" and body == d["html"]
    assert headers["Content-Type"].startswith("text/html") and headers["Content-Disposition"].startswith("attachment")


@pytest.mark.skipif(not shutil.which("node"), reason="needs Node.js")
def test_the_command_bar_opens_the_new_windows(tmp_path):
    src = open(os.path.join(WEB, "command.js"), encoding="utf-8").read()
    start = src.index("function cmdRead(")
    script = tmp_path / "cmd.js"
    script.write_text("""
const ADDR_TOKEN = /^(?:\\d{1,3}(?:\\.\\d{1,3}){3}|[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7})$/i;
""" + src[src.index("const cmdState"):src.index("const CMD_KEY")] + src[src.index("const CMD_FILTER"):src.index("\ntry {")]
        + src[start:src.index("\n}\n", start) + 3] + """
const asked = ["same device", "devices that changed address", "mac randomization", "checkup", "device report",
               "ETSI EN 303 645", "did they take our data?", "what left", "flow log", "who talked the most?"];
console.log(JSON.stringify(asked.map((t) => { const r = cmdRead(t); return r.kind === "tool" ? r.tool : r.kind; })));
""")
    r = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=20)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == ["moves"] * 3 + ["checkup"] * 3 + ["ledger"] * 3 + ["ask"]


def test_weaknesses_a_setting_fixes(engine, tmp_path):
    """samples.hygiene_lab: SMB1, TLS 1.0 and expired or expiring certificates on local servers,
    name broadcasts, a WPAD lookup and lookups skipping the office resolver are on the fix list;
    SMB2, the resolver's own forwarding and an outside site's expired certificate are not."""
    path = tmp_path / "hygiene.pcap"
    samples.write_pcap(str(path), samples.hygiene_lab())
    sessions = [r for r in run_engine(engine, "-r", str(path)) if r.get("type") == "session"]
    found = {f["what"]: (f["priority"], f["devices"]) for f in checkup.build([], {}, {}, {}, None, [], None, sessions)["findings"]}
    assert found == {
        "SMB version 1 offered": (1, ["192.168.80.30"]),
        "TLS 1.0 offered": (2, ["192.168.80.32"]),
        "LLMNR and NetBIOS name broadcasts": (2, ["192.168.80.21", "192.168.80.22"]),
        "Looks for a web proxy by name (WPAD)": (3, ["192.168.80.23"]),
        "Lookups that skip the office's resolver": (3, ["192.168.80.24", "192.168.80.25"]),
        "Remote Desktop reachable from the internet": (1, ["192.168.80.40"]),
        "A web server reachable from the internet": (3, ["192.168.80.41"]),
        "Expired certificate": (2, ["192.168.80.33"]),
        "Certificate about to expire": (3, ["192.168.80.34"]),
    }
    # With no office resolver in sight, asking an outside one is simply how the network works.
    alone = [s for s in sessions if s["dst_ip"] != "192.168.80.1"]
    assert "Lookups that skip the office's resolver" not in {f["what"] for f in checkup.build(
        [], {}, {}, {}, None, [], None, alone)["findings"]}
    # The printer's own report counts TLS 1.0 against communicating securely (ETSI 5.5).
    etsi = {x["id"]: x for x in checkup.build([], {}, {}, {}, None, [], "192.168.80.32", sessions)["etsi"]}
    assert etsi["5.5"]["status"] == "Concern" and "TLS 1.0" in etsi["5.5"]["evidence"]
    # The NAS's certificate: expired, signed by itself; the printer's: 10 days left.
    full = {f["what"]: f for f in checkup.build([], {}, {}, {}, None, [], None, sessions)["findings"]}
    nas, printer = full["Expired certificate"], full["Certificate about to expire"]
    assert "“nas.office.example”" in nas["why"] and "signed itself" in nas["fix"]
    assert "in 10 days" in printer["why"] and "with Office CA" in printer["fix"]
    # Remote Desktop open to the internet is attack surface (ETSI 5.6).
    etsi = {x["id"]: x for x in checkup.build([], {}, {}, {}, None, [], "192.168.80.40", sessions)["etsi"]}
    assert etsi["5.6"]["status"] == "Concern" and "203.0.113" not in etsi["5.6"]["evidence"]


def test_compared_with_an_earlier_checkup(engine, tmp_path, monkeypatch):
    """Each network checkup's findings are kept (only them, owner-only); a later checkup compared with
    it lists what is no longer seen, what is new and what is still open."""
    import socket
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    lab = samples.hygiene_lab()
    without = lambda ip, t=0.0: [(ts + t, f) for ts, f in lab if socket.inet_aton(ip) not in f]  # noqa: E731
    march, april = tmp_path / "march.pcap", tmp_path / "april.pcap"
    samples.write_pcap(str(march), without("192.168.80.23"))         # (no WPAD lookup yet)
    samples.write_pcap(str(april), without("192.168.80.30", 86400))  # (the SMB1 NAS gone, a day later)

    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(march))
            assert (await c.get("/api/checkup", headers=AUTH)).status == 200
            dash.packets.reset(str(april))
            first = await (await c.get("/api/checkup", headers=AUTH)).json()
            earlier = first["history"][0]["id"]
            then = await (await c.get(f"/api/checkup?since={earlier}", headers=AUTH)).json()
            bad = (await c.get("/api/checkup?since=nope", headers=AUTH)).status
            gone = (await c.get("/api/checkup?since=0123456789abcdef", headers=AUTH)).status
            return first, then, bad, gone, dash.prefs_dir
        finally:
            await c.close()
    first, then, bad, gone, prefs = asyncio.run(go())
    assert [h["findings"] for h in first["history"]] == [8] and (bad, gone) == (400, 404)
    since = then["report"]["since"]
    assert [(g["what"], g["devices"]) for g in since["gone"]] == [("SMB version 1 offered", ["192.168.80.30"])]
    assert [(g["what"], g["devices"]) for g in since["new"]] == [("Looks for a web proxy by name (WPAD)", ["192.168.80.23"])]
    assert len(since["still"]) == 7 and "Since the checkup of" in then["html"]
    path = os.path.join(prefs, checkup.HISTORY)
    kept = json.load(open(path))
    assert len(kept) == 2 and set(kept[0]["findings"][0]) == {"kind", "priority", "label", "what", "devices"}
    assert os.stat(path).st_mode & 0o777 == 0o600


def test_sites_keep_clients_apart(engine, tmp_path, monkeypatch):
    """A recording named for a site keeps that name; comparing offers only that site's earlier
    checkups, so two clients' offices are never compared."""
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    lab = samples.hygiene_lab()
    paths = {}
    for name, shift in (("acme-march", 0), ("bolt-march", 3600), ("acme-april", 86400 * 30)):
        paths[name] = tmp_path / f"{name}.pcap"
        samples.write_pcap(str(paths[name]), [(ts + shift, f) for ts, f in lab])

    async def go():
        dash, c = await make_client()
        try:
            async def report(name, site=None):
                dash.packets.reset(str(paths[name]))
                q = "" if site is None else "?site=" + site
                return await (await c.get(f"/api/checkup{q}", headers=AUTH)).json()
            await report("acme-march", "Acme%20Dental")
            await report("bolt-march", "Bolt%20Law%0A")
            april = await report("acme-april", "acme dental")
            again = await report("acme-march")  # (no site given: it keeps the one it had)
            return april, again
        finally:
            await c.close()
    april, again = asyncio.run(go())
    assert [h["site"] for h in april["history"]] == ["Acme Dental"]
    assert again["report"]["site"] == "Acme Dental" and "Network checkup: Acme Dental" in again["html"]
    assert again["file_name"] == "network_checkup_Acme_Dental_network.html"
    assert checkup.clean_site(" Bolt\x00 Law\n" + "x" * 99) == ("Bolt Law" + "x" * 99)[:80]


def test_your_name_and_logo_on_reports(engine, tmp_path, monkeypatch):
    """An IT provider's name and logo go on every report; the logo must really be a PNG or JPEG
    of at most 256 KB, and is kept owner-only."""
    import base64
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    path = tmp_path / "office.pcap"
    samples.write_pcap(str(path), samples.hygiene_lab())
    png = b"\x89PNG\r\n\x1a\n" + bytes(64)

    async def go():
        dash, c = await make_client()
        try:
            dash.packets.reset(str(path))
            put = lambda data: c.put("/api/report/logo", headers=AUTH, json={"data": data})  # noqa: E731
            refused = [(await put(x)).status for x in ("not base64!", base64.b64encode(b"<svg onload=x>").decode(),
                                                      base64.b64encode(png + bytes(256 * 1024)).decode(), 7)]
            assert (await put(base64.b64encode(png).decode())).status == 200
            assert os.stat(os.path.join(dash.prefs_dir, checkup.LOGO)).st_mode & 0o777 == 0o600
            await c.put("/api/settings", headers=AUTH, json={"settings": {"report_by": "Northside IT\n<b>"}})
            branded = await (await c.get("/api/checkup", headers=AUTH)).json()
            assert (await put(None)).status == 200
            plain = await (await c.get("/api/checkup", headers=AUTH)).json()
            return refused, branded, plain, dash.prefs_dir
        finally:
            await c.close()
    refused, branded, plain, prefs = asyncio.run(go())
    assert refused == [400, 400, 400, 400]
    assert branded["brand"] == {"by": "Northside IT<b>", "logo": True}
    assert "by Northside IT&lt;b&gt;" in branded["html"] and 'src="data:image/png;base64,' in branded["html"]
    assert plain["brand"]["logo"] is False and "data:image" not in plain["html"]
    assert not os.path.exists(os.path.join(prefs, checkup.LOGO))


def test_a_server_certificate_is_checked():
    """tls.cert keeps its names (capped) and dates only when they're whole numbers."""
    from anta.security import validate_session
    base = {"type": "session", "flow_id": 1, "proto": "tcp", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 5,
            "dst_port": 443, "start": 1.0, "end": 2.0}
    good = {"subject": "x" * 500, "issuer": "CA", "not_before": 1, "not_after": 2, "self_signed": 1}
    out = validate_session({**base, "tls": {"cert": good}})["tls"]["cert"]
    assert out == {"subject": "x" * 128, "issuer": "CA", "not_before": 1, "not_after": 2, "self_signed": False}
    for bad in ({**good, "not_after": "2"}, {**good, "not_before": True}, {**good, "not_after": 2 ** 50}, "cert"):
        assert "cert" not in validate_session({**base, "tls": {"cert": bad}})["tls"]


def test_connection_health():
    """Each local device's packets sent again, attempts never answered or refused, and typical round
    trip to the internet; losing 5% or more of 200+ packets goes on the fix list. A connection whose
    start wasn't recorded isn't a failed attempt."""
    def tcp(src, dst, packets, resent, handshake=True, rst=False, answered=True, payload=100, rtt=None):
        return {"proto": "tcp", "src_ip": src, "dst_ip": dst, "c2s": {"packets": packets // 2, "payload_bytes": payload},
                "s2c": {"packets": packets - packets // 2 if answered else 0},
                "tcp": {"handshake": handshake, "rst": rst, "retransmissions": resent, "syn_rtt_ms": rtt}}
    sessions = [tcp("192.168.1.5", "93.184.216.34", 300, 30, rtt=r) for r in (20.0, 40.0, 900.0)]  # (Wi-Fi far away)
    sessions += [tcp("192.168.1.6", "93.184.216.34", 1000, 2, rtt=15.0), tcp("192.168.1.6", "192.168.1.7", 100, 0),
                 tcp("192.168.1.6", "93.184.216.35", 2, 0, handshake=False, answered=False, payload=0),  # nobody answered
                 tcp("192.168.1.6", "192.168.1.7", 2, 0, handshake=False, rst=True, payload=0),          # refused
                 tcp("192.168.1.6", "93.184.216.36", 40, 0, handshake=False, answered=False)]  # (began before; one side seen)
    r = checkup.build([], {}, {}, {}, None, [], None, sessions)
    rows = {h["ip"]: h for h in r["health"]}
    assert [h["ip"] for h in r["health"]] == ["192.168.1.5", "192.168.1.6", "192.168.1.7"]
    assert (rows["192.168.1.5"]["resent_pct"], rows["192.168.1.5"]["rtt_ms"]) == (10.0, 40.0)
    assert (rows["192.168.1.6"]["failed"], rows["192.168.1.6"]["connections"], rows["192.168.1.7"]["connections"]) == (2, 5, 2)
    assert [(f["what"], f["devices"], f["priority"]) for f in r["findings"]] == \
        [("Connections keep losing packets", ["192.168.1.5"], 3)]
    assert "Connection health" in checkup.render(r)
    one = checkup.build([], {}, {}, {}, None, [], "192.168.1.6", sessions)
    assert [h["ip"] for h in one["health"]] == ["192.168.1.6"] and not one["findings"]


def test_automatic_checkups_during_a_live_capture(engine, tmp_path, monkeypatch):
    """With the setting on, a live capture gets a checkup saved (owner-only) each period, named for
    the site last typed; they stay out of the checkup history, and only the newest are kept."""
    import time
    monkeypatch.setenv("ANTA_DATA_DIR", str(tmp_path / "data"))
    reports = tmp_path / "reports"
    monkeypatch.setattr(checkup, "reports_dir", lambda: str(reports))
    monkeypatch.setattr(checkup, "REPORTS_KEPT", 2)
    path = tmp_path / "office.pcap"
    samples.write_pcap(str(path), samples.hygiene_lab())

    async def go():
        dash, c = await make_client()
        loop = asyncio.create_task(dash.flusher())
        try:
            dash.packets.reset(str(path))
            await c.put("/api/settings", headers=AUTH, json={"settings": {"auto_checkup_hours": 24}})
            first = await (await c.get("/api/checkup?site=Acme%20Dental", headers=AUTH)).json()
            kept = checkup.history(dash.prefs_dir)
            capturing = [False]
            dash._capturing = lambda: capturing[0]
            await asyncio.sleep(0.6)
            idle = dash._auto_since  # (no live capture: no clock)
            capturing[0] = True
            await asyncio.sleep(0.6)
            started = dash._auto_since
            for _ in range(3):  # (three periods pass)
                dash._auto_since = time.time() - 24 * 3600 - 1
                await asyncio.sleep(0.6)
                await dash._auto_task
            return first, kept, checkup.history(dash.prefs_dir), idle, started
        finally:
            loop.cancel()
            await c.close()
    first, kept, after, idle, started = asyncio.run(go())
    assert first["auto"] == {"hours": 24, "dir": str(reports)}
    assert idle == 0.0 and started > 0 and after == kept
    saved = sorted(reports.iterdir())
    assert len(saved) <= 2 and all(p.name.endswith(" network_checkup_Acme_Dental_network.html") for p in saved)
    assert all(p.stat().st_mode & 0o777 == 0o600 for p in saved) and "Network checkup: Acme Dental" in saved[-1].read_text()
    # Only the newest are kept (a file someone put there stays).
    other = tmp_path / "pruned"
    other.mkdir()
    (other / "notes.txt").write_text("mine")
    for i in range(4):
        checkup.save_report({"generated": 1_700_000_000 + i * 86400, "site": "", "device": None, "kind": "network"},
                            f"<p>{i}</p>", str(other))
    left = sorted(p.name for p in other.iterdir() if p.name.endswith(".html"))
    assert [(other / n).read_text() for n in left] == ["<p>2</p>", "<p>3</p>"] and (other / "notes.txt").exists()
