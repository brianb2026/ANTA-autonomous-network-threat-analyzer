"""The checkup report: a network checkup for an IT client and a device report for a maker, built
from ANTA's own findings, with the recording's fingerprint, escaped HTML and no passwords."""
import asyncio

from anta import checkup
from anta.tools import samples
from test_server import AUTH, make_client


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
