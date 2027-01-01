"""Local detectors. Each finding: id, kind, severity, title, why, counts, evidence.

Titles and `why` are built only from numbers and fixed words; the entities
(hosts, macs, names) are kept in their own fields so views can pseudonymise them.
"""
from __future__ import annotations

import ipaddress
import statistics
from collections import Counter, defaultdict

SEVERITY = ("info", "low", "medium", "high")

DEFAULTS = {
    "scan_ports": 15,          # distinct unanswered dst ports from one source to one host
    "scan_ports_high": 100,
    "sweep_hosts": 15,         # distinct hosts probed on one port (or pinged)
    "dns_min_queries": 20,
    "dns_sub_len": 30,         # mean length of the part left of the base domain
    "dns_entropy": 4.0,
    "dns_txt": 20,
    "beacon_min": 8,
    "beacon_min_interval": 2.0,
    "beacon_cv": 0.1,
    "arp_gratuitous": 30,
    "large_outbound_bytes": 100 * 1024 * 1024,
}
QUIET_PORTS = {53, 67, 68, 123, 137, 138, 1900, 5353, 5355}   # periodic by nature
EVIDENCE_FLOWS = 50


def _sev(n, lo, hi):
    return "high" if n >= hi else "medium"


def _public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_link_local
    except ValueError:
        return False


def base_domain(name: str) -> tuple[str, str]:
    labels = name.rstrip(".").split(".")
    if len(labels) <= 2:
        return name, ""
    return ".".join(labels[-2:]), ".".join(labels[:-2])


class _Out:
    def __init__(self):
        self.items = []

    def add(self, kind, severity, title, why, counts, flows=(), hosts=(), macs=(), names=(),
            first=None, last=None):
        self.items.append({
            "id": f"F-{len(self.items) + 1}", "kind": kind, "severity": severity,
            "title": title, "why": why, "counts": counts,
            "flows": list(flows)[:EVIDENCE_FLOWS], "flows_total": len(list(flows)),
            "hosts": sorted(set(hosts)), "macs": sorted(set(macs)), "names": sorted(set(names)),
            "first": first, "last": last})


def _span(fl):
    return (min(f["first"] for f in fl), max(f["last"] for f in fl)) if fl else (None, None)


def run(dec, flows, options) -> list:
    o = dict(DEFAULTS)
    o.update({k: v for k, v in options.items() if k in DEFAULTS})
    out = _Out()
    _scans(flows, dec, o, out)
    _arp(dec.arp, o, out)
    _dns_tunnel(dec.dns_q, o, out)
    _beacons(dec.starts, flows, o, out)
    _creds(flows, out)
    _plaintext(flows, out)
    _old_tls(flows, out)
    _large_outbound(flows, o, out)
    order = {s: i for i, s in enumerate(reversed(SEVERITY))}
    out.items.sort(key=lambda x: (order[x["severity"]], x["id"]))
    for i, it in enumerate(out.items, 1):
        it["id"] = f"F-{i}"
    return out.items


def _unanswered_syn(f):
    return f["proto"] == "tcp" and f["syn"] and not (f["pk_ba"] and f["synack"])


def _scans(flows, dec, o, out):
    by_pair = defaultdict(list)
    by_port = defaultdict(list)
    for f in flows:
        if f["proto"] == "tcp" and f["syn"]:
            by_pair[(f["a"], f["b"])].append(f)
            by_port[(f["a"], f["bp"])].append(f)
    for (src, dst), fl in by_pair.items():
        probes = [f for f in fl if _unanswered_syn(f) or f["rst_b"]]
        ports = {f["bp"] for f in probes}
        if len(ports) >= o["scan_ports"]:
            first, last = _span(probes)
            open_ports = len({f["bp"] for f in fl if f["synack"]})
            out.add("port_scan", _sev(len(ports), o["scan_ports"], o["scan_ports_high"]),
                    "TCP port scan",
                    f"one source sent SYNs to {len(ports)} distinct ports on one host that "
                    f"did not complete a handshake (threshold {o['scan_ports']}); "
                    f"{open_ports} ports answered SYN-ACK",
                    {"ports_probed": len(ports), "ports_open": open_ports},
                    [f["id"] for f in probes], [src, dst], first=first, last=last)
    for (src, port), fl in by_port.items():
        dsts = {f["b"] for f in fl}
        if len(dsts) >= o["sweep_hosts"]:
            first, last = _span(fl)
            out.add("host_sweep", "medium", "Host sweep on one port",
                    f"one source opened TCP connections to port {int(port)} on {len(dsts)} "
                    f"distinct hosts (threshold {o['sweep_hosts']})",
                    {"hosts_probed": len(dsts), "port": int(port)},
                    [f["id"] for f in fl], [src], first=first, last=last)
    for src, dsts in dec.icmp_echo.items():
        if len(dsts) >= o["sweep_hosts"]:
            fl = [f for f in flows if f["proto"] == "icmp" and f["a"] == src]
            first, last = _span(fl)
            out.add("ping_sweep", "medium", "ICMP ping sweep",
                    f"one source sent echo requests to {len(dsts)} distinct hosts "
                    f"(threshold {o['sweep_hosts']})", {"hosts_probed": len(dsts)},
                    [f["id"] for f in fl], [src], first=first, last=last)


def _arp(arp, o, out):
    claims = defaultdict(set)
    times = defaultdict(list)
    grat = Counter()
    for ts, op, psrc, hwsrc, pdst in arp:
        if op == 2 or psrc == pdst:
            claims[psrc].add(hwsrc.lower())
            times[psrc].append(ts)
        if psrc == pdst:
            grat[hwsrc.lower()] += 1
    for ip, macs in claims.items():
        if len(macs) > 1 and ip != "0.0.0.0":  # noqa: S104
            out.add("arp_spoof", "high", "One IP address claimed by several MACs",
                    f"ARP replies or announcements gave {len(macs)} different MAC addresses for "
                    "one IP address; this is how ARP spoofing (man-in-the-middle) looks",
                    {"macs": len(macs), "arp_packets": len(times[ip])}, [], [ip], macs,
                    first=min(times[ip]), last=max(times[ip]))
    for mac, n in grat.items():
        if n >= o["arp_gratuitous"]:
            out.add("arp_gratuitous_storm", "medium", "Gratuitous ARP storm",
                    f"one MAC sent {n} gratuitous ARP announcements "
                    f"(threshold {o['arp_gratuitous']})", {"announcements": n}, [], [], [mac])


def _dns_tunnel(qs, o, out):
    groups = defaultdict(list)
    for ts, client, name, qt in qs:
        base, sub = base_domain(name)
        groups[(client, base)].append((ts, sub, qt))
    for (client, base), items in groups.items():
        n = len(items)
        if n < o["dns_min_queries"]:
            continue
        subs = [s for _, s, _ in items if s]
        mean_len = statistics.fmean(len(s) for s in subs) if subs else 0.0
        from pktveil.decode import entropy

        ent = entropy("".join(s.replace(".", "") for s in subs))
        txt = sum(1 for _, _, qt in items if qt in ("TXT", "NULL"))
        unique = len(set(subs))
        reasons = []
        if mean_len >= o["dns_sub_len"]:
            reasons.append(f"mean subdomain length {mean_len:.0f} (threshold {o['dns_sub_len']})")
        if ent >= o["dns_entropy"] and unique >= o["dns_min_queries"] // 2:
            reasons.append(f"subdomain entropy {ent:.2f} bits/char (threshold {o['dns_entropy']})")
        if txt >= o["dns_txt"]:
            reasons.append(f"{txt} TXT/NULL queries (threshold {o['dns_txt']})")
        if reasons:
            ts = [t for t, _, _ in items]
            out.add("dns_tunnel", "high" if len(reasons) > 1 else "medium",
                    "Possible DNS tunnelling",
                    f"{n} queries from one client under one domain, {unique} unique subdomains; "
                    + "; ".join(reasons),
                    {"queries": n, "unique_subdomains": unique, "mean_sub_len": round(mean_len, 1),
                     "entropy": round(ent, 2), "txt_queries": txt},
                    [], [client], names=[base], first=min(ts), last=max(ts))


def _beacons(starts, flows, o, out):
    fid = defaultdict(list)
    for f in flows:
        fid[(f["a"], f["b"], f["proto"], f["bp"])].append(f["id"])
    for (a, b, proto, port), ts in starts.items():
        if port in QUIET_PORTS or len(ts) < o["beacon_min"]:
            continue
        ts = sorted(ts)
        gaps = [y - x for x, y in zip(ts, ts[1:], strict=False)]
        mean = statistics.fmean(gaps)
        if mean < o["beacon_min_interval"]:
            continue
        cv = statistics.pstdev(gaps) / mean if mean else 1.0
        if cv <= o["beacon_cv"]:
            out.add("beacon", "medium", "Regular beaconing to one peer",
                    f"{len(ts)} connections from one host to one peer on {proto}/{int(port)} "
                    f"every {mean:.1f} s on average with jitter {cv * 100:.1f}% "
                    f"(threshold {o['beacon_cv'] * 100:.0f}%)",
                    {"connections": len(ts), "interval_s": round(mean, 2),
                     "jitter_pct": round(cv * 100, 2), "port": int(port)},
                    fid[(a, b, proto, port)], [a, b], first=ts[0], last=ts[-1])


CRED_TITLES = {
    "http-basic": "HTTP Basic credentials", "http-bearer": "HTTP bearer token",
    "http-digest": "HTTP Digest authentication", "http-ntlm": "HTTP NTLM authentication",
    "http-negotiate": "HTTP Negotiate authentication", "http-auth": "HTTP Authorization header",
    "http-cookie": "Cookies over plain HTTP", "ftp-login": "FTP login",
    "pop3-login": "POP3 login", "imap-login": "IMAP login", "smtp-auth": "SMTP AUTH",
    "ldap-simple-bind": "LDAP simple bind", "telnet-session": "Telnet session (keystrokes)",
    "snmp-community": "SNMP v1/v2c community string",
}


def _creds(flows, out):
    by = defaultdict(list)
    for f in flows:
        for c in f["creds"]:
            by[c].append(f)
    for kind, fl in sorted(by.items()):
        first, last = _span(fl)
        hosts = {f["a"] for f in fl} | {f["b"] for f in fl}
        out.add("cleartext_credentials", "high",
                f"Cleartext credentials: {CRED_TITLES.get(kind, kind)}",
                f"{len(fl)} flow(s) carried {CRED_TITLES.get(kind, kind)} without encryption; "
                "the value is never shown, only that it was there",
                {"flows": len(fl), "type": kind}, [f["id"] for f in fl], hosts,
                first=first, last=last)


def _plaintext(flows, out):
    by = defaultdict(list)
    for f in flows:
        app = f["app"]
        if app in ("ftp", "telnet", "http", "pop3", "imap", "smtp", "ldap", "rlogin", "rsh"):
            by[app].append(f)
        elif app == "snmp" and f["snmp"] in ("v1", "v2c"):
            by["snmp " + f["snmp"]].append(f)
    for app, fl in sorted(by.items()):
        first, last = _span(fl)
        sev = "low" if app in ("http", "smtp") else "medium"
        out.add("plaintext_protocol", sev, f"Unencrypted protocol in use: {app}",
                f"{len(fl)} flow(s) used {app}, which sends its content in the clear",
                {"flows": len(fl), "protocol": app}, [f["id"] for f in fl],
                first=first, last=last)


def _old_tls(flows, out):
    by = defaultdict(list)
    for f in flows:
        v = f["tls"]
        if v in ("SSL3.0", "TLS1.0", "TLS1.1"):
            by[v].append(f)
    for v, fl in sorted(by.items()):
        first, last = _span(fl)
        out.add("old_tls", "medium", f"Deprecated {v} negotiated",
                f"{len(fl)} TLS session(s) negotiated {v} (deprecated by RFC 8996)",
                {"flows": len(fl), "version": v}, [f["id"] for f in fl], first=first, last=last)


def _large_outbound(flows, o, out):
    by = defaultdict(list)
    for f in flows:
        if _private(f["a"]) and _public(f["b"]):
            by[(f["a"], f["b"])].append(f)
    for (a, b), fl in by.items():
        sent = sum(f["by_ab"] for f in fl)
        if sent >= o["large_outbound_bytes"]:
            first, last = _span(fl)
            out.add("large_outbound", "medium", "Large outbound transfer",
                    f"one internal host sent {sent} bytes to one public host "
                    f"(threshold {o['large_outbound_bytes']})",
                    {"bytes_out": sent, "flows": len(fl)}, [f["id"] for f in fl], [a, b],
                    first=first, last=last)
