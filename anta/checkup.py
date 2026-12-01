"""The checkup report: what ANTA's tools found, gathered into one document someone else can read.

Two kinds, from the same findings:
  Network checkup (for an IT client): a prioritised fix list, the devices on the network, and
    what each one sent to the internet and where.
  Device report (for a device's maker): one device's findings, what it talks to, the services it
    offers, and evidence toward ETSI EN 303 645, the consumer IoT security baseline.

Every report names the capture's SHA-256, so each finding can be traced to the evidence. It is
built only from results ANTA already has (software, clear-text logins, services, alerts, the
certificate of quiet, the tamper seal); it never holds a password. The HTML is self-contained
and every value from the network is escaped.
"""
from __future__ import annotations

import html
import re
import time

PRIORITY = {1: "Fix now", 2: "Fix soon", 3: "Check"}
SOFTWARE_PRIORITY = {"vulnerable": 1, "unsupported": 1, "ending": 2, "old": 2}
RISKY_SERVICES = {("tcp", 23): ("Telnet", "SSH"), ("tcp", 21): ("FTP", "SFTP or FTPS"),
                  ("tcp", 5900): ("VNC", "VNC through SSH or a VPN"), ("udp", 161): ("SNMP", "SNMPv3")}
LOCAL = ("private", "link-local", "cgnat")
# ETSI EN 303 645 provisions a capture can say something about; the rest need the device itself.
ETSI = [("5.1", "No universal default passwords"), ("5.3", "Keep software updated"), ("5.5", "Communicate securely"),
        ("5.6", "Minimize exposed attack surfaces"), ("5.8", "Ensure that personal data is secure")]
ETSI_UNSEEN = ("5.2 vulnerability reports, 5.4 stored secrets, 5.7 software integrity, 5.9 resilience to outages, "
               "5.10 telemetry, 5.11 deleting user data, 5.12 easy installation, 5.13 input validation, and the "
               "data protection provisions (6)")


def build(assets: list[dict], software: dict, logins: dict, quiet: dict, seal: dict | None, alerts: list[dict],
          device: str | None = None) -> dict:
    """The report's content: findings (worst first), devices, what left, and for one device its
    ETSI EN 303 645 evidence. `device` limits it to one address."""
    local = {a["ip"]: a for a in assets if a.get("scope") in LOCAL}
    findings = []

    def add(kind, priority, devices, what, why, fix, evidence, server=None):
        findings.append({"kind": kind, "priority": priority, "label": PRIORITY[priority], "devices": sorted(set(devices)),
                         "what": what, "why": why, "fix": fix, "evidence": evidence, "server": server})

    for h in software.get("hosts") or []:
        if not h.get("local"):
            continue
        for r in h.get("software") or []:
            p = SOFTWARE_PRIORITY.get(r.get("status"))
            if p:
                add("software", p, [h["ip"]], f"{r['name']} {r.get('version') or ''}".strip(), r.get("why") or "",
                    r.get("advice") or "Update it.", r.get("filter") or "")
    for r in logins.get("logins") or []:
        if r.get("anonymous"):
            continue
        worked = r.get("accepted", 0) > 0
        why = (f"{r['logins']} login{'s' if r['logins'] != 1 else ''} to {r['service']} on {r['server']} sent the account "
               f"“{r['user']}” and its password in clear text" + (", and the login worked" if worked else "")
               + ("; the password is a well-known default" if r.get("default_secret") else ""))
        fix = (f"Use {r['safer']} instead" if r.get("safer") else "Use an encrypted protocol") + \
            (", and change that password" if worked or r.get("default_secret") else "")
        add("login", 1 if worked or r.get("default_secret") else 2, [r["client"], r["server"]],
            f"Clear-text {r['service']} login",
            why, fix + ".", f"ip.addr == {r['server']} && ip.addr == {r['client']}", server=r["server"])
    for ip, a in local.items():
        for proto, port in a.get("ports") or []:
            risky = RISKY_SERVICES.get((proto, port))
            if risky:
                add("service", 2, [ip], f"{risky[0]} offered", f"{ip} accepts {risky[0]} ({proto.upper()} {port}), which sends "
                    "everything, logins included, unencrypted", f"Turn it off, or use {risky[1]}.",
                    f"{proto}.port == {port} && ip.addr == {ip}")
    for a in alerts:
        if (a.get("triage") or {}).get("status") == "false_positive" or a.get("severity") not in ("critical", "high", "medium"):
            continue
        who = [x for x in (a.get("offender"), a.get("src_ip"), a.get("dst_ip")) if x in local] or \
            [x for x in (a.get("src_ip"), a.get("dst_ip")) if x]
        add("alert", 1 if a["severity"] in ("critical", "high") else 2, who[:2], a.get("title") or "Alert",
            a.get("headline") or "",
            "Investigate it in ANTA before closing it.", f"alert {a.get('id')}")

    if device:
        findings = [f for f in findings if device in f["devices"]]
    findings.sort(key=lambda f: (f["priority"], f["devices"], f["what"]))
    out_by_ip = {d["ip"]: d for d in quiet.get("devices") or []}
    left = [{"ip": d["ip"], "sent": d["open"], "encrypted": d["encrypted"], "connections": d["connections"],
             "in_names": d.get("dns_bytes") or 0, "to": d.get("to") or []}
            for d in quiet.get("devices") or [] if not d.get("silent") and (not device or d["ip"] == device)]
    left.sort(key=lambda d: -(d["sent"] + d["in_names"]))
    report = {
        "kind": "device" if device else "network", "device": device,
        "generated": time.time(), "names": quiet.get("names") or [], "first": quiet.get("first"), "last": quiet.get("last"),
        "fingerprint": (seal or {}).get("fingerprint", {}).get("sha256"), "seal": (seal or {}).get("headline"),
        "findings": findings, "counts": {k: sum(1 for f in findings if f["priority"] == k) for k in PRIORITY},
        "devices": [{k: a.get(k) for k in ("ip", "name", "device", "os", "vendor", "macs")} for a in local.values()
                    if not device or a["ip"] == device],
        "left": left[:200],
    }
    if device:
        a = local.get(device) or next((x for x in assets if x["ip"] == device), {})
        q = out_by_ip.get(device) or {}
        report["facts"] = {k: a.get(k) for k in ("name", "device", "os", "vendor", "macs")}
        report["services"] = a.get("services") or []
        report["etsi"] = _etsi(device, findings, a, q, software)
    return report


def _etsi(ip: str, findings: list[dict], asset: dict, q: dict, software: dict) -> list[dict]:
    """Each observable provision: what the capture shows, and whether it raises a concern."""
    logins = [f for f in findings if f["kind"] == "login"]
    served = [f for f in logins if f["server"] == ip]
    sw = next((h["software"] for h in software.get("hosts") or [] if h["ip"] == ip), [])
    old = [f for f in findings if f["kind"] == "software"]
    sent = int(q.get("open") or 0) - int(q.get("icmp") or 0)
    clear = max(0, sent - int(q.get("encrypted") or 0))
    risky = [f for f in findings if f["kind"] == "service"]
    services = asset.get("services") or []
    rows = {}

    if served:
        rows["5.1"] = ("Concern", f"A login to it was sent in clear text ({served[0]['why']}); check its passwords are "
                       "unique per device and not a default.")
    else:
        rows["5.1"] = ("Not seen in traffic", "Passwords are never read, and no login to this device was sent in clear text.")

    if old:
        rows["5.3"] = ("Concern", "; ".join(f"{f['what']}: {f['why']}" for f in old))
    elif sw:
        rows["5.3"] = ("Nothing found",
                       f"It reported {len(sw)} piece{'s' if len(sw) != 1 else ''} of software, none out of date.")
    else:
        rows["5.3"] = ("Not seen in traffic", "It didn't say what software it runs.")

    weak = [f"{len(logins)} clear-text login{'s' if len(logins) != 1 else ''}"] if logins else []
    weak += [f"{clear:,} of {sent:,} bytes it sent to the internet unencrypted"] if clear else []
    weak += [f["what"] for f in risky]
    if weak:
        rows["5.5"] = ("Concern", "; ".join(weak) + ".")
    elif sent:
        rows["5.5"] = ("Nothing found", f"All {sent:,} bytes it sent to the internet were encrypted.")
    else:
        rows["5.5"] = ("Not seen in traffic", "It sent nothing to the internet, and offered nothing unencrypted.")

    if risky:
        rows["5.6"] = ("Concern", "; ".join(f["why"] for f in risky) + ".")
    elif services:
        rows["5.6"] = ("Check", f"It offers {len(services)} service{'s' if len(services) != 1 else ''}: {', '.join(services)}. "
                       "Each should be needed.")
    else:
        rows["5.6"] = ("Nothing found", "It offered no services on the network.")

    if clear:
        rows["5.8"] = ("Concern", f"{clear:,} bytes went to the internet unencrypted; check none of it is personal data.")
    elif sent:
        rows["5.8"] = ("Nothing found", "Everything it sent to the internet was encrypted.")
    else:
        rows["5.8"] = ("Not seen in traffic", "It sent nothing to the internet while this was recorded.")
    return [{"id": pid, "title": title, "status": rows[pid][0], "evidence": rows[pid][1]} for pid, title in ETSI]


# ------------------------------------------------------------------ HTML

CSS = """body{font:14px/1.45 -apple-system,"Segoe UI",system-ui,sans-serif;color:#111;max-width:900px;margin:32px auto;
padding:0 16px}
h1{font-size:22px;margin:0 0 4px}.wrap{overflow-x:auto}.ip{white-space:nowrap}td{min-width:4em}
h2{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}
.muted{color:#555}.small{font-size:12px}table{border-collapse:collapse;width:100%;margin:8px 0}
th,td{border:1px solid #ddd;padding:5px 7px;text-align:left;vertical-align:top}th{background:#f2f2f2}
code{font:12px ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}.p1{color:#b3261e;font-weight:600}
.p2{color:#8a5a00;font-weight:600}.tiles{display:flex;gap:12px;flex-wrap:wrap}
.tile{border:1px solid #ccc;padding:8px 12px;min-width:120px}
.tile b{display:block;font-size:20px}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"""


def _when(t) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else "—"


def _bytes(n) -> str:
    n = float(n or 0)
    if n < 1024:
        return f"{int(n):,} bytes"
    for unit in ("KB", "MB", "GB"):
        n /= 1024
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}"


def _where(t: dict) -> str:
    via = f", {html.escape(t['via'])}" if t.get("via") else ""
    only = ", <b>only this device</b>" if t.get("devices") == 1 else ""
    return f"{html.escape(t['to'])} ({_bytes(t['bytes'])}{via}{only})"


def _table(head: list[str], rows: list[list[str]]) -> str:
    top = "<tr>" + "".join(f"<th>{html.escape(h)}</th>" for h in head) + "</tr>" if any(head) else ""
    return ("<div class=wrap><table>" + top + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
            + "</table></div>")


def render(r: dict) -> str:
    """The report as one self-contained HTML page (print it to PDF from any browser)."""
    e = html.escape
    title = f"Device report: {r['device']}" if r["kind"] == "device" else "Network checkup"
    out = [f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{e(title)}</title><style>{CSS}</style></head><body>",
           f"<h1>{e(title)}</h1><p class=muted>{e(', '.join(r['names']))} · "
           f"recorded {_when(r['first'])} to {_when(r['last'])} · "
           f"report made {_when(r['generated'])}</p>"]
    c = r["counts"]
    out.append(f"<div class=tiles><div class=tile><b>{c[1]}</b>to fix now</div><div class=tile><b>{c[2]}</b>to fix soon</div>"
               f"<div class=tile><b>{len(r['devices'])}</b>device{'s' if len(r['devices']) != 1 else ''}</div></div>")
    if r["kind"] == "device":
        f = r["facts"]
        out.append("<h2>The device</h2>" + _table([], [
            ["Address", f"<code class=ip>{e(r['device'])}</code>"], ["Name", e(f.get("name") or "—")],
            ["Kind", e(f.get("device") or "—")],
            ["System", e(f.get("os") or "—")], ["Maker (from its network card)", e(f.get("vendor") or "—")],
            ["Network card", f"<code>{e(', '.join(f.get('macs') or []) or '—')}</code>"],
            ["Services it offers", e(", ".join(r["services"]) or "none seen")]]))
    out.append("<h2>What to fix</h2>")
    if r["findings"]:
        out.append(_table(["Priority", "Device", "What", "Why", "What to do", "Evidence"], [
            [f"<span class=p{x['priority']}>{e(x['label'])}</span>",
             "<br>".join(f"<code class=ip>{e(d)}</code>" for d in x["devices"]),
             e(x["what"]), e(x["why"]), e(x["fix"]), f"<code>{e(x['evidence'])}</code>"] for x in r["findings"]]))
    else:
        out.append("<p>Nothing needing a fix was found in this capture.</p>")
    if r["kind"] == "device":
        out.append("<h2>Evidence toward ETSI EN 303 645</h2><p class=small>What the device's network traffic shows for each "
                   "provision it can show. This supports a self-assessment; it is not a conformity assessment or a "
                   "certification.</p>")
        out.append(_table(["Provision", "Status", "What the traffic shows"], [
            [f"{e(x['id'])} {e(x['title'])}", e(x["status"]), e(x["evidence"])] for x in r["etsi"]]))
        out.append(f"<p class=small>Not shown by network traffic: {e(ETSI_UNSEEN)}.</p>")
    else:
        out.append("<h2>Devices on the network</h2>" + _table(["Address", "Name", "Kind", "System", "Maker"], [
            [f"<code class=ip>{e(d['ip'])}</code>", e(d.get("name") or "—"), e(d.get("device") or "—"),
             e(d.get("os") or "—"),
             e(d.get("vendor") or "—")] for d in r["devices"]]))
    out.append("<h2>What left the network</h2><p class=small>Everything each device sent to the internet: how much, how much of "
               "it was encrypted, what it put into the names it looked up (the resolver passes them on, so data can leave that "
               "way too), and where it went: places no other device here sends to come first, since a small leak "
               "hides among everyday traffic by size but not by where it goes.</p>")
    if r["left"]:
        out.append(_table(["Device", "Sent", "Encrypted", "In name lookups", "Connections", "Where it went"], [
            [f"<code class=ip>{e(d['ip'])}</code>", _bytes(d["sent"]), _bytes(d["encrypted"]), _bytes(d["in_names"]),
             f"{d['connections']:,}", "<br>".join(_where(t) for t in d["to"][:5]) or "—"] for d in r["left"]]))
    else:
        out.append("<p>Nothing was sent to the internet while this was recorded.</p>")
    out.append("<h2>How this was made</h2><p class=small>ANTA read a recording of the network's traffic and sent nothing to any "
               "device. It sees only what crossed the point where the recording was made, and passwords are never kept. "
               "Each finding's evidence is a filter that shows the packets behind it.</p>")
    fp = r.get("fingerprint")
    out.append(f"<p class=small>Recording's SHA-256: <code>{e(fp)}</code><br>{e(r.get('seal') or '')}</p>" if fp else
               "<p class=small>The recording wasn't fingerprinted (a live capture still running).</p>")
    out.append("</body></html>")
    return "\n".join(out)


def file_name(r: dict) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", r["device"] or "network")
    return f"{'device_report' if r['kind'] == 'device' else 'network_checkup'}_{stem}.html"
