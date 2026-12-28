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

import base64
import contextlib
import html
import json
import os
import re
import tempfile
import time

from . import paths
from .netmap import scope_of as _scope_of

PRIORITY = {1: "Fix now", 2: "Fix soon", 3: "Check"}
SOFTWARE_PRIORITY = {"vulnerable": 1, "unsupported": 1, "ending": 2, "old": 2}
RISKY_SERVICES = {("tcp", 23): ("Telnet", "SSH"), ("tcp", 21): ("FTP", "SFTP or FTPS"),
                  ("tcp", 5900): ("VNC", "VNC through SSH or a VPN"), ("udp", 161): ("SNMP", "SNMPv3")}
LOCAL = ("private", "link-local", "cgnat")
OLD_TLS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1"}
# Services that must not answer the internet (fix now); web servers often should (check); anything else: fix soon.
EXPOSED = {3389: "Remote Desktop", 445: "Windows file sharing (SMB)", 139: "Windows file sharing (SMB)", 5900: "VNC",
           23: "Telnet", 21: "FTP", 5985: "Windows remote management", 5986: "Windows remote management",
           3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server", 27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}
WEB_PORTS = {80: "A web server", 443: "A web server", 8080: "A web server", 8443: "A web server"}
LOGO, LOGO_MAX = "report-logo", 256 * 1024  # the provider's logo on every report (PNG or JPEG)
HISTORY = "checkups.json"  # earlier network checkups' findings (nothing else), to compare later ones with
KEEP = 100
# ETSI EN 303 645 provisions a capture can say something about; the rest need the device itself.
ETSI = [("5.1", "No universal default passwords"), ("5.3", "Keep software updated"), ("5.5", "Communicate securely"),
        ("5.6", "Minimize exposed attack surfaces"), ("5.8", "Ensure that personal data is secure")]
ETSI_UNSEEN = ("5.2 vulnerability reports, 5.4 stored secrets, 5.7 software integrity, 5.9 resilience to outages, "
               "5.10 telemetry, 5.11 deleting user data, 5.12 easy installation, 5.13 input validation, and the "
               "data protection provisions (6)")


def build(assets: list[dict], software: dict, logins: dict, quiet: dict, seal: dict | None, alerts: list[dict],
          device: str | None = None, sessions: list[dict] = ()) -> dict:
    """The report's content: findings (worst first), devices, what left, and for one device its
    ETSI EN 303 645 evidence. `device` limits it to one address; `sessions` (the capture's) add
    the weaknesses a setting fixes."""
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

    _hygiene(sessions, add)
    health = _health(sessions, add)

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
        "health": [h for h in health if not device or h["ip"] == device][:50],
    }
    if device:
        a = local.get(device) or next((x for x in assets if x["ip"] == device), {})
        q = out_by_ip.get(device) or {}
        report["facts"] = {k: a.get(k) for k in ("name", "device", "os", "vendor", "macs")}
        report["services"] = a.get("services") or []
        report["etsi"] = _etsi(device, findings, a, q, software)
    return report


def _health(sessions, add, scope_of=_scope_of) -> list[dict]:
    """Each local device's TCP connections: how many packets had to be sent again, how many
    attempts were never answered or were refused, and its typical round trip to the internet.
    Losing many packets is on the fix list."""
    rows = {}
    for s in sessions:
        if s.get("proto") != "tcp":
            continue
        t, up, down = s.get("tcp") or {}, s.get("c2s") or {}, s.get("s2c") or {}
        packets = int(up.get("packets") or 0) + int(down.get("packets") or 0)
        failed = not t.get("handshake") and not up.get("payload_bytes") and (t.get("rst") or not down.get("packets"))
        for ip in {s.get("src_ip"), s.get("dst_ip")}:
            if ip and scope_of(ip) in LOCAL:
                r = rows.setdefault(ip, {"ip": ip, "connections": 0, "packets": 0, "resent": 0, "failed": 0, "rtts": []})
                r["connections"] += 1
                r["packets"] += packets
                r["resent"] += int(t.get("retransmissions") or 0)
                r["failed"] += bool(failed)
                if ip == s.get("src_ip") and scope_of(s.get("dst_ip") or "") == "public" and t.get("syn_rtt_ms") is not None:
                    r["rtts"].append(float(t["syn_rtt_ms"]))
    for r in rows.values():
        rtts = sorted(r.pop("rtts"))
        r["rtt_ms"] = rtts[len(rtts) // 2] if rtts else None
        r["resent_pct"] = round(100 * r["resent"] / r["packets"], 1) if r["packets"] else 0.0
        if r["packets"] >= 200 and r["resent"] >= 0.05 * r["packets"]:
            add("health", 3, [r["ip"]], "Connections keep losing packets",
                f"{r['resent_pct']}% of the packets in {r['ip']}'s connections had to be sent again (on a healthy network, "
                "under 1%): calls stutter, and pages and file copies crawl",
                "Check its Wi-Fi signal (move it or the access point closer) or its cable and switch port; if most "
                "devices show it, check the router and the internet line.", f"ip.addr == {r['ip']} && tcp.analysis.retransmission")
    return sorted(rows.values(), key=lambda r: (-r["resent_pct"], -r["failed"], r["ip"]))


def _hygiene(sessions, add, scope_of=_scope_of) -> None:
    """Weaknesses the network's own traffic shows that a setting fixes: local devices the internet
    can reach, SMB1 and old TLS on local servers, name broadcasts any device can answer, WPAD
    lookups, and lookups that skip the office's resolver."""
    smb1, old_tls, names, wpad, out_dns, resolvers, exposed, certs = {}, {}, {}, set(), {}, set(), {}, {}
    for s in sessions:
        src, dst, port = s.get("src_ip") or "", s.get("dst_ip") or "", s.get("dst_port")
        mine, theirs = scope_of(src) in LOCAL, scope_of(dst)
        if s.get("proto") == "tcp" and theirs in LOCAL and scope_of(src) == "public" and (s.get("tcp") or {}).get("handshake"):
            exposed.setdefault((dst, port), set()).add(src)  # (it accepted a connection from the internet)
        head = s.get("stream_head") or {}
        if s.get("app") == "smb" and theirs in LOCAL and head.get("s2c_from_start") and head.get("s2c", "")[8:16] == "ff534d42":
            smb1.setdefault(dst, set()).add(src)  # (the server answered in SMB1: a client merely offering it is normal)
        version = (s.get("tls") or {}).get("server_version")
        if version in OLD_TLS and theirs in LOCAL:
            old_tls[dst] = min(version, old_tls.get(dst, version))
        cert = (s.get("tls") or {}).get("cert")
        if cert and theirs in LOCAL and (dst not in certs or s.get("start", 0) > certs[dst][1]):
            certs[dst] = (cert, s.get("start", 0))  # (the newest it showed, judged on the day it was shown)
        if s.get("proto") == "udp" and port in (5355, 137) and mine:
            names.setdefault(src, set()).add("LLMNR" if port == 5355 else "NetBIOS")
        if mine and any(str(q.get("qname") or "").lower().split(".")[0] == "wpad" for q in s.get("dns") or []):
            wpad.add(src)
        if port in (53, 853) and mine:
            if theirs in LOCAL:
                resolvers.add(dst)
            elif theirs == "public":
                out_dns.setdefault(src, set()).add(f"{dst}{' (DNS over TLS)' if port == 853 else ''}")
    for (server, port), outside in sorted(exposed.items()):
        what = EXPOSED.get(port) or WEB_PORTS.get(port) or f"TCP port {port}"
        priority = 1 if port in EXPOSED else 3 if port in WEB_PORTS else 2
        add("exposed", priority, [server], f"{what} reachable from the internet",
            f"{len(outside)} address{'es' if len(outside) != 1 else ''} on the internet connected to {server} on port {port} "
            "and it answered" + (": anyone can try passwords and known attacks on it" if priority == 1 else ""),
            "If it isn't meant to be public, close the port forward on the router; if it is, keep it updated." if priority == 3
            else "Close the port forward on the router (and turn off UPnP if a device opened it itself); reach it through "
            "a VPN instead.", f"ip.dst == {server} && tcp.dstport == {port} && tcp.flags.syn == 1 && tcp.flags.ack == 0")
    for server, clients in smb1.items():
        add("service", 1, [server], "SMB version 1 offered",
            f"{server} answered {len(clients)} device{'s' if len(clients) != 1 else ''} in SMB version 1, the version "
            "WannaCry and NotPetya spread through; Microsoft no longer installs it",
            "Turn SMB1 off on it (on Windows: Turn Windows features on or off, SMB 1.0/CIFS); a device that speaks only "
            "SMB1 needs updating or replacing.", f"ip.addr == {server} && smb")
    for server, (cert, seen) in sorted(certs.items()):
        days = (cert["not_after"] - seen) / 86400
        if days >= 30:
            continue
        name = f"“{cert['subject']}”" if cert["subject"] else "its certificate"
        add("cert", 2 if days < 0 else 3, [server], "Expired certificate" if days < 0 else "Certificate about to expire",
            f"{server} showed {name}, " + (f"which expired {_when(cert['not_after'])}: every visitor gets a warning, and "
                                           "people learn to click through the one that would warn them of an impostor"
                                           if days < 0 else f"which expires {_when(cert['not_after'])}, in {round(days)} days"),
            "Renew it" + (" (it signed itself: renew it on the device, then trust the new one where it's used)"
                          if cert["self_signed"] else f" with {cert['issuer'] or 'whoever issued it'}") + ".",
            f"ip.src == {server} && tls.record.content_type == 22")  # (its handshake, the certificate in it)
    for server, version in old_tls.items():
        add("tls", 2, [server], f"{OLD_TLS[version]} offered",
            f"{server} agreed to {OLD_TLS[version]}, which RFC 8996 retired: its encryption has known attacks",
            "Turn on TLS 1.2 or 1.3 and turn the older versions off (a firmware update, if the setting isn't there).",
            f"ip.src == {server} && tls.handshake.type == 2 && tls.record.version < 0x0303")
    if names:
        kinds = " and ".join(sorted(set().union(*names.values())))
        add("hygiene", 2, list(names), f"{kinds} name broadcasts",
            "When a name isn't in DNS, these devices ask the whole network, and any device can answer: the usual first "
            "step of an inside attack, which then collects the Windows login hashes sent to it",
            "Turn off LLMNR (Group Policy: Network, DNS Client, Turn off multicast name resolution) and NetBIOS over "
            "TCP/IP, and keep every name in DNS.", "llmnr || nbns")
    if wpad:
        add("hygiene", 3, list(wpad), "Looks for a web proxy by name (WPAD)",
            "Automatic proxy detection asks the network for “wpad”; where no such name is set up, whoever answers can "
            "become these devices' web proxy", "Turn off automatic proxy detection, or add a wpad name to DNS that points "
            "to your real proxy.", 'dns.qry.name contains "wpad"')
    out_dns = {ip: to for ip, to in out_dns.items() if ip not in resolvers}  # (the office resolver forwarding is its job)
    if resolvers and out_dns:
        seen = sorted(set().union(*out_dns.values()))
        add("hygiene", 3, list(out_dns), "Lookups that skip the office's resolver",
            f"These devices ask resolvers outside the network directly ({', '.join(seen[:4])}"
            f"{', …' if len(seen) > 4 else ''}), so the office resolver's filtering and logs never see those lookups",
            "Hand out only the office resolver (DHCP), and at the firewall allow DNS out only from it.",
            "(udp.port == 53 || tcp.port == 53 || tcp.port == 853) && !(" + " || ".join(
                f"ip.addr == {r}" for r in sorted(resolvers)[:5]) + ")")


def _etsi(ip: str, findings: list[dict], asset: dict, q: dict, software: dict) -> list[dict]:
    """Each observable provision: what the capture shows, and whether it raises a concern."""
    logins = [f for f in findings if f["kind"] == "login"]
    served = [f for f in logins if f["server"] == ip]
    sw = next((h["software"] for h in software.get("hosts") or [] if h["ip"] == ip), [])
    old = [f for f in findings if f["kind"] == "software"]
    sent = int(q.get("open") or 0) - int(q.get("icmp") or 0)
    clear = max(0, sent - int(q.get("encrypted") or 0))
    risky = [f for f in findings if f["kind"] in ("service", "exposed")]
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
    weak += [f["what"] for f in risky + [f for f in findings if f["kind"] in ("tls", "cert")]]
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


# ------------------------------------------------------------------ earlier checkups

def history(directory: str) -> list[dict]:
    """Earlier network checkups, newest recording first: when, which capture, and their findings."""
    try:
        with open(os.path.join(directory, HISTORY), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    return [h for h in data if isinstance(h, dict) and isinstance(h.get("id"), str) and isinstance(h.get("findings"), list)] \
        if isinstance(data, list) else []


REPORTS_KEPT = 200  # automatic reports kept (the oldest go)


def reports_dir() -> str:
    return os.path.join(paths.captures_dir(), "Checkup reports")


def save_report(r: dict, page: str, directory: str | None = None) -> str:
    """Save an automatic report as an owner-only HTML file named for when it was made; only the
    newest REPORTS_KEPT stay."""
    directory = directory or reports_dir()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H%M", time.localtime(r["generated"]))
    path = os.path.join(directory, f"{stamp} {file_name(r)}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(page)
    made = sorted((n for n in os.listdir(directory) if re.match(r"\d{4}-\d{2}-\d{2} \d{4} .*\.html$", n)), reverse=True)
    for old in made[REPORTS_KEPT:]:
        with contextlib.suppress(OSError):
            os.unlink(os.path.join(directory, old))
    return path


def clean_site(name: str) -> str:
    """A site or client name as typed: no control characters, at most 80 characters."""
    return re.sub(r"[\x00-\x1f\x7f]", "", name).strip()[:80]


def remember(directory: str, r: dict) -> list[dict]:
    """Keep a network checkup's findings to compare later ones with: one entry per recording (the
    same report made again replaces it), the newest recordings kept. Returns them all. A report
    whose site is None takes the site its recording was given before."""
    rows = history(directory)
    mine = (r.get("fingerprint") or "")[:16]
    if r.get("site") is None:
        r["site"] = str(next((h.get("site") for h in rows if h["id"] == mine), "") or "") if mine else ""
    if r["kind"] != "network" or not mine:
        return rows
    entry = {"id": mine, "first": r["first"], "last": r["last"], "generated": r["generated"], "site": r["site"],
             "names": r["names"], "findings": [{k: f[k] for k in ("kind", "priority", "label", "what", "devices")}
                                               for f in r["findings"]]}
    rows = sorted([h for h in rows if h["id"] != entry["id"]] + [entry], key=lambda h: -float(h.get("first") or 0))[:KEEP]
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".checkups-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(rows, fh)
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(directory, HISTORY))
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    return rows


def _logo_type(data: bytes) -> str | None:
    return "image/png" if data.startswith(b"\x89PNG\r\n\x1a\n") else "image/jpeg" if data.startswith(b"\xff\xd8\xff") else None


def save_logo(directory: str, data: bytes | None) -> None:
    """Keep (or with None, remove) the logo shown on reports: a PNG or JPEG of at most 256 KB."""
    path = os.path.join(directory, LOGO)
    if data is None:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(path)
        return
    if len(data) > LOGO_MAX or not _logo_type(data):
        raise ValueError("the logo must be a PNG or JPEG of at most 256 KB")
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".logo-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if os.name != "nt":
            os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def load_logo(directory: str) -> tuple[str, bytes] | None:
    """(its type, its bytes), checked again as it is read."""
    try:
        with open(os.path.join(directory, LOGO), "rb") as fh:
            data = fh.read(LOGO_MAX + 1)
    except OSError:
        return None
    kind = _logo_type(data)
    return (kind, data) if kind and len(data) <= LOGO_MAX else None


def compare(r: dict, earlier: dict) -> dict:
    """What changed since an earlier checkup, finding by finding and device by device: no longer
    seen, new, and still open. (For a device report, only that device's.)"""
    def pairs(findings):
        return {(str(f.get("kind")), str(f.get("what")), str(d)): f for f in findings if isinstance(f, dict)
                for d in f.get("devices") or [] if not r["device"] or d == r["device"]}

    def group(keys, source):
        out = {}
        for k in sorted(keys):
            f = source[k]
            g = out.setdefault(k[:2], {"what": k[1], "label": str(f.get("label") or ""), "priority": f.get("priority"),
                                       "devices": []})
            g["devices"].append(k[2])
        return sorted(out.values(), key=lambda g: (str(g["priority"]), g["what"]))

    old, now = pairs(earlier["findings"]), pairs(r["findings"])
    return {"first": earlier.get("first"), "names": [str(n) for n in earlier.get("names") or []],
            "gone": group(old.keys() - now.keys(), old), "new": group(now.keys() - old.keys(), now),
            "still": group(old.keys() & now.keys(), now)}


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
.tile b{display:block;font-size:20px}.brand img{max-height:56px;max-width:240px}@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}"""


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


def render(r: dict, by: str = "", logo: tuple[str, bytes] | None = None) -> str:
    """The report as one self-contained HTML page (print it to PDF from any browser), with who made
    it and their logo, if set."""
    e = html.escape
    title = (f"Device report: {r['device']}" if r["kind"] == "device" else "Network checkup") + \
        (f": {r['site']}" if r.get("site") else "")
    out = [f"<!doctype html><html lang=en><head><meta charset=utf-8><title>{e(title)}</title><style>{CSS}</style></head><body>",
           (f"<p class=brand><img alt=\"{e(by)}\" src=\"data:{logo[0]};base64,{base64.b64encode(logo[1]).decode()}\"></p>"
            if logo else ""),
           f"<h1>{e(title)}</h1><p class=muted>{e(', '.join(r['names']))} · "
           f"recorded {_when(r['first'])} to {_when(r['last'])} · "
           f"report made {_when(r['generated'])}{f' by {e(by)}' if by else ''}</p>"]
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
    if r.get("since"):
        c = r["since"]
        out.append(f"<h2>Since the checkup of {_when(c['first'])}</h2><p class=small>Compared with the recording "
                   f"{e(', '.join(c['names']))}. A finding no longer seen is fixed, or its device was off or quiet this "
                   "time.</p>")
        rows = [[change, f"<span class=p{e(str(g['priority']))}>{e(g['label'])}</span>", e(g["what"]),
                 "<br>".join(f"<code class=ip>{e(d)}</code>" for d in g["devices"][:10])
                 + (f"<br>and {len(g['devices']) - 10} more" if len(g["devices"]) > 10 else "")]
                for change, key in (("No longer seen", "gone"), ("New", "new"), ("Still open", "still")) for g in c[key]]
        out.append(_table(["Change", "Priority", "What", "Device"], rows) if rows else
                   "<p>Nothing was found either time.</p>")
    out.append("<h2>What to fix</h2>")
    if r["findings"]:
        out.append(_table(["Priority", "Device", "What", "Why", "What to do", "Evidence"], [
            [f"<span class=p{x['priority']}>{e(x['label'])}</span>",
             "<br>".join(f"<code class=ip>{e(d)}</code>" for d in x["devices"][:10])
             + (f"<br>and {len(x['devices']) - 10} more" if len(x["devices"]) > 10 else ""),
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
    if r.get("health"):
        out.append("<h2>Connection health</h2><p class=small>Each device's connections: how many packets had to be sent again "
                   "(on a healthy network, under 1%), attempts nobody answered or that were refused, and the typical time to "
                   "reach a server on the internet.</p>" + _table(
                       ["Device", "Connections", "Packets sent again", "Not answered or refused", "Round trip to the internet"], [
                           [f"<code class=ip>{e(h['ip'])}</code>", f"{h['connections']:,}", f"{h['resent_pct']}%",
                            f"{h['failed']:,}", f"{h['rtt_ms']:.0f} ms" if h["rtt_ms"] is not None else "—"]
                           for h in r["health"][:20]]))
    out.append("<h2>How this was made</h2><p class=small>ANTA read a recording of the network's traffic and sent nothing to any "
               "device. It sees only what crossed the point where the recording was made, and passwords are never kept. "
               "Each finding's evidence is a filter that shows the packets behind it.</p>")
    fp = r.get("fingerprint")
    out.append(f"<p class=small>Recording's SHA-256: <code>{e(fp)}</code><br>{e(r.get('seal') or '')}</p>" if fp else
               "<p class=small>The recording wasn't fingerprinted (a live capture still running).</p>")
    out.append("</body></html>")
    return "\n".join(out)


def file_name(r: dict) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", "_".join(x for x in (r.get("site"), r["device"] or "network") if x))
    return f"{'device_report' if r['kind'] == 'device' else 'network_checkup'}_{stem}.html"
