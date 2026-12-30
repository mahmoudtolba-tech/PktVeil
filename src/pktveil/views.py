"""The redacted views: the only shapes an AI client ever gets (S2 wraps them as MCP tools).

Every function takes an Analysis and a namer. The namer is the session's
Pseudonymizer for anything that leaves the process; only the human's local
`analyze --real` report passes `Identity`. Nothing here can return a payload,
a URL path or query, a User-Agent, a username, an e-mail address or a
credential value: the parse worker never extracts them in the first place.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from pktveil.analysis import Analysis
from pktveil.detect import SEVERITY
from pktveil.pseudo import ip_scope, mac_vendor

MAX_FINDINGS = 200
MAX_FLOWS = 200
MAX_TALKERS = 50
PROTOCOLS = ("tcp", "udp", "icmp", "arp", "dns", "tls", "http")


class ViewError(ValueError):
    """Bad input from the client. The message is safe to return."""


def _ts(t):
    if t is None:
        return None
    return datetime.fromtimestamp(t, tz=timezone.utc).isoformat(timespec="milliseconds")


def host(namer, ip):
    fam, scope = ip_scope(ip)
    return {"id": namer.host(ip), "family": fam, "scope": scope}


def mac(namer, m):
    return {"id": namer.mac(m), "vendor": mac_vendor(m)}


def _names(namer, names):
    return sorted({namer.name(n) for n in names if n})


def capture_summary(a: Analysis, namer) -> dict:
    m = a.data["meta"]
    sev = Counter(f["severity"] for f in a.data["findings"])
    wifi = a.data.get("wifi", {})
    dur = (m["last"] - m["first"]) if m["first"] is not None else 0
    return {
        "source": "local capture file",
        "start": _ts(m["first"]), "end": _ts(m["last"]), "duration_s": round(dur, 3),
        "packets": m["packets"], "bytes": m["bytes"], "flows": m["flows"],
        "hosts": len(a.data["hosts"]),
        "protocols": {k: v for k, v in sorted(a.data["protocols"].items(),
                                              key=lambda kv: -kv[1]["packets"])},
        "findings": {s: sev.get(s, 0) for s in reversed(SEVERITY)},
        "wifi": {"ssids": _names(namer, wifi.get("ssids", [])),
                 "bssids": [mac(namer, b)["id"] for b in wifi.get("bssids", [])]},
        "limits": {"truncated": m["truncated"], "flows_dropped": m["flows_dropped"],
                   "decode_errors": m["decode_errors"]},
    }


def _finding(namer, f, a: Analysis | None = None) -> dict:
    return {
        "id": f["id"], "kind": f["kind"], "severity": f["severity"], "title": f["title"],
        "why": f["why"], "counts": f["counts"], "first": _ts(f["first"]), "last": _ts(f["last"]),
        "hosts": [host(namer, h) for h in f["hosts"]],
        "macs": [mac(namer, m) for m in f["macs"]],
        "names": _names(namer, f["names"]),
        "flows": f["flows"], "flows_total": f["flows_total"],
    }


def list_findings(a: Analysis, namer, min_severity: str = "info",
                  limit: int = MAX_FINDINGS) -> dict:
    if min_severity not in SEVERITY:
        raise ViewError(f"min_severity must be one of {', '.join(SEVERITY)}")
    floor = SEVERITY.index(min_severity)
    limit = _cap(limit, MAX_FINDINGS)
    items = [f for f in a.data["findings"] if SEVERITY.index(f["severity"]) >= floor]
    return {"findings": [_finding(namer, f) for f in items[:limit]], "total": len(items),
            "truncated": len(items) > limit}


def explain_finding(a: Analysis, namer, finding_id: str) -> dict:
    f = a.findings.get(finding_id)
    if f is None:
        raise ViewError("unknown finding id")
    ev = [flow_summary(namer, a.flows[i]) for i in f["flows"][:20] if i in a.flows]
    return dict(_finding(namer, f), evidence_flows=ev,
                note="Evidence is flow metadata only. Payloads are never included.")


def top_talkers(a: Analysis, namer, n: int = 10, by: str = "bytes") -> dict:
    if by not in ("bytes", "packets"):
        raise ViewError("by must be 'bytes' or 'packets'")
    n = _cap(n, MAX_TALKERS)
    names = a.data.get("names", {})
    rows = []
    for ip, h in a.data["hosts"].items():
        rows.append(dict(host(namer, ip), tx_bytes=h["tx_bytes"], rx_bytes=h["rx_bytes"],
                         tx_packets=h["tx_packets"], rx_packets=h["rx_packets"],
                         macs=[mac(namer, m) for m in h["macs"][:4]],
                         names=_names(namer, names.get(ip, []))))
    key = (lambda r: r["tx_bytes"] + r["rx_bytes"]) if by == "bytes" else \
        (lambda r: r["tx_packets"] + r["rx_packets"])
    rows.sort(key=key, reverse=True)
    return {"by": by, "talkers": rows[:n], "hosts_total": len(rows)}


def flow_summary(namer, f) -> dict:
    return {
        "id": f["id"], "proto": f["proto"], "app": f["app"],
        "client": host(namer, f["a"]), "client_port": f["ap"],
        "server": host(namer, f["b"]), "server_port": f["bp"],
        "start": _ts(f["first"]), "duration_s": round(f["last"] - f["first"], 3),
        "packets": f["pk_ab"] + f["pk_ba"], "bytes_out": f["by_ab"], "bytes_in": f["by_ba"],
    }


def list_flows(a: Analysis, namer, proto: str | None = None, port: int | None = None,
               host_id: str | None = None, limit: int = 50) -> dict:
    """Structured filters only: no BPF or display-filter strings from the model."""
    if proto is not None and proto not in ("tcp", "udp", "icmp"):
        raise ViewError("proto must be tcp, udp or icmp")
    if port is not None and (not isinstance(port, int) or not 0 <= port <= 65535):
        raise ViewError("port must be an integer 0-65535")
    if host_id is not None and not isinstance(host_id, str):
        raise ViewError("host must be a host pseudonym such as host-1a2b3c4d")
    limit = _cap(limit, MAX_FLOWS)
    out = []
    total = 0
    for f in a.data["flows"]:
        if proto and f["proto"] != proto:
            continue
        if port is not None and port not in (f["ap"], f["bp"]):
            continue
        if host_id and host_id not in (namer.host(f["a"]), namer.host(f["b"])):
            continue
        total += 1
        if len(out) < limit:
            out.append(flow_summary(namer, f))
    return {"flows": out, "total": total, "truncated": total > limit}


def flow_detail(a: Analysis, namer, flow_id: str) -> dict:
    f = a.flows.get(flow_id)
    if f is None:
        raise ViewError("unknown flow id")
    d = f["dns"]
    return dict(
        flow_summary(namer, f),
        client_mac=mac(namer, f["a_mac"]) if f["a_mac"] else None,
        server_mac=mac(namer, f["b_mac"]) if f["b_mac"] else None,
        packets_out=f["pk_ab"], packets_in=f["pk_ba"],
        tcp={"syn": f["syn"], "syn_ack": f["synack"], "reset_by_server": f["rst_b"],
             "fin": f["fin"]} if f["proto"] == "tcp" else None,
        tls={"offered": f["tls_offer"], "negotiated": f["tls"],
             "sni": namer.name(f["sni"]) if f["sni"] else None} if f["app"] == "tls" else None,
        http=[{"method": h["method"], "host": namer.name(h["host"]) if h["host"] else None,
               "path_length": h["path_len"]} for h in f["http"]] or None,
        dns={"queries": d["queries"], "qtypes": d["qtypes"], "names": _names(namer, d["names"]),
             "answer_hosts": [host(namer, ip)["id"] for ip in d["answer_ips"]],
             "answer_names": _names(namer, d["answer_names"])} if f["app"] in (
            "dns", "mdns", "llmnr") else None,
        snmp_version=f["snmp"],
        credential_types_seen=f["creds"],
        payload="withheld (a human can unlock one flow with `pktveil unlock`)",
    )


def protocol_summary(a: Analysis, namer, protocol: str) -> dict:
    if protocol not in PROTOCOLS:
        raise ViewError(f"protocol must be one of {', '.join(PROTOCOLS)}")
    flows = a.data["flows"]
    if protocol in ("tcp", "udp", "icmp"):
        fl = [f for f in flows if f["proto"] == protocol]
        ports = Counter(f["bp"] for f in fl)
        return {"protocol": protocol, "flows": len(fl),
                "packets": sum(f["pk_ab"] + f["pk_ba"] for f in fl),
                "bytes": sum(f["by_ab"] + f["by_ba"] for f in fl),
                "top_server_ports": ports.most_common(15) if protocol != "icmp" else []}
    if protocol == "arp":
        arp = a.data["arp"]
        ops = Counter("request" if x[1] == 1 else "reply" for x in arp)
        return {"protocol": "arp", "packets": len(arp), "ops": dict(ops),
                "senders": len({x[3] for x in arp})}
    if protocol == "dns":
        fl = [f for f in flows if f["app"] in ("dns", "mdns", "llmnr")]
        qt = Counter()
        names = Counter()
        for f in fl:
            qt.update(f["dns"]["qtypes"])
            names.update(f["dns"]["names"])
        return {"protocol": "dns", "flows": len(fl),
                "queries": sum(f["dns"]["queries"] for f in fl), "qtypes": dict(qt),
                "unique_names": len(names),
                "top_names": [[namer.name(n), c] for n, c in names.most_common(15)]}
    if protocol == "tls":
        fl = [f for f in flows if f["app"] == "tls"]
        return {"protocol": "tls", "flows": len(fl),
                "negotiated": dict(Counter(f["tls"] or "unknown" for f in fl)),
                "offered_max": dict(Counter(f["tls_offer"] or "unknown" for f in fl)),
                "with_sni": sum(1 for f in fl if f["sni"])}
    fl = [f for f in flows if f["http"]]
    reqs = [h for f in fl for h in f["http"]]
    lens = sorted(h["path_len"] for h in reqs)
    return {"protocol": "http", "flows": len(fl), "requests": len(reqs),
            "methods": dict(Counter(h["method"] for h in reqs)),
            "hosts": _names(namer, [h["host"] for h in reqs if h["host"]])[:50],
            "path_length_median": lens[len(lens) // 2] if lens else None,
            "note": "URL paths, queries and User-Agents are never extracted."}


def redaction_policy() -> dict:
    return {
        "pseudonymised": [
            "IPv4 and IPv6 addresses (headers, ARP payloads, DNS answers) -> host-xxxxxxxx",
            "MAC addresses and Wi-Fi BSSIDs -> mac-xxxxxxxx (OUI vendor kept)",
            "host and domain names (DNS, mDNS, LLMNR, NBNS, DHCP, TLS SNI, HTTP Host), "
            "Wi-Fi SSIDs -> name-xxxxxxxx"],
        "never_returned": [
            "payload bytes (unless a human unlocks one flow in the terminal)",
            "credential values, cookies, tokens, Authorization headers",
            "URL paths and query strings (only the path length)",
            "User-Agent strings", "usernames and e-mail addresses"],
        "kept": ["ports", "protocol names", "packet and byte counts", "timings", "TCP flags",
                 "TLS versions", "credential *types* seen (never values)"],
        "pseudonyms": "HMAC-SHA256 under a random per-session key: stable within this "
                      "session, unlinkable across sessions. Only the human can reveal one.",
    }


def _cap(n, hi):
    try:
        n = int(n)
    except (TypeError, ValueError):
        raise ViewError("limit must be an integer") from None
    return max(1, min(n, hi))
