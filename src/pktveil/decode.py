"""The parse worker: hostile pcap in, metadata-only JSON out.

It runs in its own process (see analysis.py) with a memory limit, a CPU limit
and no network. What it extracts is deliberately narrow: endpoints, counters,
flags, protocol labels, names and credential *types*. It never extracts URL
paths or queries, User-Agents, usernames, e-mail addresses, credential values,
cookies or payload bytes, so they cannot reach any view by mistake.
"""
from __future__ import annotations

import base64
import json
import math
import os
import sys
from collections import Counter, defaultdict

from pktveil import detect

PAYLOAD_SCAN = 8192        # bytes of payload per flow direction we look at for labels
NAMES_PER_FLOW = 100
HTTP_PER_FLOW = 20
STARTS_PER_KEY = 5000

TLS_VERSIONS = {0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2",
                0x0304: "TLS1.3"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ",
                b"CONNECT ", b"TRACE ")
PLAINTEXT_PORTS = {21: "ftp", 23: "telnet", 80: "http", 110: "pop3", 143: "imap",
                   25: "smtp", 587: "smtp", 389: "ldap", 513: "rlogin", 514: "rsh"}


def no_network() -> None:
    """Best effort: a new user+net namespace (no interfaces but lo), and a socket
    guard that refuses every socket either way (security (2): no network in the worker)."""
    try:
        if hasattr(os, "unshare"):
            os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
    except OSError:
        pass
    import socket

    class _NoSocket(socket.socket):
        def __init__(self, *a, **k):
            raise PermissionError("pktveil parse worker: network is disabled")

    socket.socket = _NoSocket  # type: ignore[misc]
    socket.create_connection = None  # type: ignore[assignment]


def limit_resources(mem_bytes: int, cpu_seconds: int) -> None:
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 5))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))      # the worker writes no files
        resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    except (ImportError, ValueError, OSError):
        pass


# ----------------------------------------------------------------- small parsers


def tls_hello(data: bytes):
    """(kind, version, sni) from a TLS ClientHello/ServerHello at the start of data, else None."""
    if len(data) < 9 or data[0] != 0x16 or data[1] != 0x03:
        return None
    htype = data[5]
    if htype not in (1, 2):
        return None
    p = 9
    try:
        ver = int.from_bytes(data[p:p + 2], "big")
        p += 2 + 32  # version + random
        sid = data[p]
        p += 1 + sid
        if htype == 1:
            cs = int.from_bytes(data[p:p + 2], "big")
            p += 2 + cs
            cm = data[p]
            p += 1 + cm
        else:
            p += 2 + 1  # cipher + compression
        if p + 2 > len(data):
            return ("client" if htype == 1 else "server", TLS_VERSIONS.get(ver, hex(ver)), None)
        end = min(len(data), p + 2 + int.from_bytes(data[p:p + 2], "big"))
        p += 2
        sni = None
        while p + 4 <= end:
            et = int.from_bytes(data[p:p + 2], "big")
            el = int.from_bytes(data[p + 2:p + 4], "big")
            body = data[p + 4:p + 4 + el]
            if et == 0 and htype == 1 and len(body) > 5 and body[2] == 0:
                n = int.from_bytes(body[3:5], "big")
                sni = body[5:5 + n].decode("ascii", "replace")
            elif et == 0x2B:
                if htype == 2 and len(body) >= 2:
                    ver = int.from_bytes(body[:2], "big")
                elif htype == 1 and len(body) >= 3:
                    vs = [int.from_bytes(body[1 + i:3 + i], "big") for i in range(0, body[0], 2)]
                    vs = [v for v in vs if v in TLS_VERSIONS]
                    if vs:
                        ver = max(vs)
            p += 4 + el
        return ("client" if htype == 1 else "server", TLS_VERSIONS.get(ver, hex(ver)), sni)
    except IndexError:
        return None


def http_request(data: bytes):
    """(method, host, path_length, auth_kind, has_cookie) or None. The path itself is dropped."""
    if not data.startswith(HTTP_METHODS):
        return None
    head = data.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) < 2:
        return None
    method = parts[0].decode("ascii", "replace")
    host = None
    auth = None
    cookie = False
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        k = k.strip().lower()
        v = v.strip()
        if k == b"host":
            host = v.decode("ascii", "replace").rsplit(":", 1)[0] if v else None
        elif k in (b"authorization", b"proxy-authorization"):
            scheme = v.split(b" ", 1)[0].lower()
            auth = {b"basic": "http-basic", b"bearer": "http-bearer", b"digest": "http-digest",
                    b"ntlm": "http-ntlm", b"negotiate": "http-negotiate"}.get(scheme, "http-auth")
        elif k == b"cookie":
            cookie = True
    return method, host, len(parts[1]), auth, cookie


def cleartext_login(port: int, data: bytes):
    """A credential *type* seen in a cleartext protocol, or None. Never the value."""
    up = data[:64].upper()
    if port == 21 and up.startswith(b"PASS "):
        return "ftp-login"
    if port == 110 and (up.startswith(b"PASS ") or up.startswith(b"APOP ")):
        return "pop3-login"
    if port == 143 and (b" LOGIN " in up or b" AUTHENTICATE " in up):
        return "imap-login"
    if port in (25, 587) and up.startswith(b"AUTH "):
        return "smtp-auth"
    if port == 389 and len(data) > 8 and data[0] == 0x30 and b"\x60" in data[:16]:
        return "ldap-simple-bind"
    return None


def nb_decode(raw) -> str | None:
    """First-level NetBIOS name decode (32 letters A-P -> 16 bytes)."""
    try:
        s = raw.decode() if isinstance(raw, bytes) else str(raw)
        s = s.strip(".").split(".")[0]
        if len(s) != 32:
            return s or None
        b = bytes(((ord(s[i]) - 65) << 4) | (ord(s[i + 1]) - 65) for i in range(0, 32, 2))
        return b[:15].decode("ascii", "replace").strip() or None
    except (ValueError, UnicodeError):
        return None


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def _s(v) -> str:
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace")
    return str(v)


# ----------------------------------------------------------------- the decoder


class Decoder:
    def __init__(self, max_packets: int = 5_000_000, max_flows: int = 200_000):
        self.max_packets = max_packets
        self.max_flows = max_flows
        self.packets = 0
        self.bytes = 0
        self.first = None
        self.last = None
        self.truncated = False
        self.flows_dropped = 0
        self.decode_errors = 0
        self.protocols = defaultdict(lambda: [0, 0])
        self.flows: dict = {}
        self.order: list = []
        self.hosts = defaultdict(lambda: {"tx_packets": 0, "tx_bytes": 0, "rx_packets": 0,
                                          "rx_bytes": 0, "macs": set()})
        self.arp = []            # (ts, op, psrc, hwsrc, pdst)
        self.icmp_echo = defaultdict(set)   # src -> {dst}
        self.starts = defaultdict(list)     # (a, b, proto, bport) -> [ts]
        self.dns_q = []          # (ts, client, qname, qtype)
        self.names = defaultdict(set)       # ip -> {hostnames learnt from DHCP/NBNS/mDNS}
        self.wifi = {"ssids": set(), "bssids": set()}

    # -- flows
    def _flow(self, proto, src, sport, dst, dport, ts, syn_only):
        k1 = (proto, src, sport, dst, dport)
        k2 = (proto, dst, dport, src, sport)
        if k1 in self.flows:
            return self.flows[k1], True
        if k2 in self.flows:
            return self.flows[k2], False
        if len(self.flows) >= self.max_flows:
            self.flows_dropped += 1
            return None, True
        f = {"id": f"f-{len(self.order) + 1}", "proto": proto, "a": src, "ap": sport,
             "b": dst, "bp": dport, "a_mac": None, "b_mac": None, "first": ts, "last": ts,
             "pk_ab": 0, "pk_ba": 0, "by_ab": 0, "by_ba": 0, "seen_ab": 0, "seen_ba": 0,
             "syn": False, "synack": False, "rst_b": False, "fin": False, "app": None,
             "tls_offer": None, "tls": None, "sni": None, "http": [], "dns": {
                 "queries": 0, "names": set(), "qtypes": Counter(), "answer_ips": set(),
                 "answer_names": set()}, "creds": set(), "snmp": None,
             "echo_req": 0}
        self.flows[k1] = f
        self.order.append(k1)
        return f, True

    def add(self, pkt) -> None:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
        from scapy.layers.l2 import ARP, Ether
        from scapy.packet import Raw

        if self.packets >= self.max_packets:
            self.truncated = True
            return
        self.packets += 1
        ts = float(pkt.time)
        ln = int(getattr(pkt, "wirelen", None) or len(pkt))
        self.bytes += ln
        self.first = ts if self.first is None else min(self.first, ts)
        self.last = ts if self.last is None else max(self.last, ts)

        smac = dmac = None
        if pkt.haslayer(Ether):
            smac, dmac = pkt[Ether].src, pkt[Ether].dst
        self._wifi(pkt)

        if pkt.haslayer(ARP):
            a = pkt[ARP]
            self.arp.append((ts, int(a.op), a.psrc, a.hwsrc, a.pdst))
            self._proto("ARP", ln)
            return

        ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
        if ip is None:
            self._proto("other-l2", ln)
            return
        src, dst = ip.src, ip.dst
        h = self.hosts[src]
        h["tx_packets"] += 1
        h["tx_bytes"] += ln
        if smac:
            h["macs"].add(smac)
        r = self.hosts[dst]
        r["rx_packets"] += 1
        r["rx_bytes"] += ln

        payload = b""
        if pkt.haslayer(TCP):
            t = pkt[TCP]
            proto, sport, dport = "tcp", int(t.sport), int(t.dport)
            flags = int(t.flags)
            syn_only = bool(flags & 0x02) and not flags & 0x10
            if pkt.haslayer(Raw):
                payload = bytes(pkt[Raw].load)
        elif pkt.haslayer(UDP):
            u = pkt[UDP]
            proto, sport, dport, flags, syn_only = "udp", int(u.sport), int(u.dport), 0, False
            payload = bytes(u.payload) if u.payload else b""
        elif pkt.haslayer(ICMP) or ip.__class__.__name__ == "IPv6" and int(ip.nh) == 58:
            proto, sport, dport, flags, syn_only = "icmp", 0, 0, 0, False
            if pkt.haslayer(ICMP) and int(pkt[ICMP].type) == 8:
                self.icmp_echo[src].add(dst)
        else:
            num = int(getattr(ip, "proto", 0) or getattr(ip, "nh", 0))
            proto, sport, dport, flags, syn_only = f"ip-{num}", 0, 0, 0, False
        self._proto(proto.upper() if not proto.startswith("ip-") else proto, ln)

        f, fwd = self._flow(proto, src, sport, dst, dport, ts, syn_only)
        if f is None:
            return
        f["last"] = max(f["last"], ts)
        f["first"] = min(f["first"], ts)
        if fwd:
            f["pk_ab"] += 1
            f["by_ab"] += ln
            f["a_mac"] = f["a_mac"] or smac
            f["b_mac"] = f["b_mac"] or dmac
        else:
            f["pk_ba"] += 1
            f["by_ba"] += ln
        if proto == "tcp":
            if syn_only and fwd:
                f["syn"] = True
                self._start((f["a"], f["b"], "tcp", f["bp"]), ts)
            if flags & 0x12 == 0x12 and not fwd:
                f["synack"] = True
            if flags & 0x04 and not fwd:
                f["rst_b"] = True
            if flags & 0x01:
                f["fin"] = True
        elif fwd and (f["pk_ab"] == 1 or ts - f.get("_lastfwd", ts) >= 1.0):
            self._start((f["a"], f["b"], proto, f["bp"]), ts)
        if fwd:
            f["_lastfwd"] = ts

        self._dns(pkt, f, src, ts)
        self._dhcp_nbns(pkt, src)
        self._snmp(pkt, f)
        if payload:
            self._payload(f, fwd, payload)

    def _start(self, key, ts):
        lst = self.starts[key]
        if len(lst) < STARTS_PER_KEY:
            lst.append(ts)

    def _proto(self, name, ln):
        p = self.protocols[name]
        p[0] += 1
        p[1] += ln

    def _payload(self, f, fwd, payload):
        side = "seen_ab" if fwd else "seen_ba"
        if f[side] >= PAYLOAD_SCAN:
            return
        f[side] += len(payload)
        port = f["bp"]
        hello = tls_hello(payload)
        if hello:
            kind, ver, sni = hello
            f["app"] = "tls"
            if kind == "client":
                f["tls_offer"] = ver
                if sni:
                    f["sni"] = sni
            else:
                f["tls"] = ver
            return
        if fwd:
            req = http_request(payload)
            if req:
                method, host, plen, auth, cookie = req
                f["app"] = f["app"] or "http"
                if len(f["http"]) < HTTP_PER_FLOW:
                    f["http"].append({"method": method, "host": host, "path_len": plen})
                if auth:
                    f["creds"].add(auth)
                if cookie:
                    f["creds"].add("http-cookie")
                return
            kind = cleartext_login(port, payload)
            if kind:
                f["creds"].add(kind)
        if f["proto"] == "tcp" and port in PLAINTEXT_PORTS and f["app"] is None:
            f["app"] = PLAINTEXT_PORTS[port]
        if f["proto"] == "tcp" and port == 23 and fwd:
            f["creds"].add("telnet-session")

    def _dns(self, pkt, f, src, ts):
        from scapy.layers.dns import DNS

        if not pkt.haslayer(DNS):
            return
        d = pkt[DNS]
        f["app"] = f["app"] or {5353: "mdns", 5355: "llmnr"}.get(f["bp"], "dns")
        dn = f["dns"]
        qd = d.qd if isinstance(d.qd, list) else ([d.qd] if d.qd else [])
        if int(d.qr) == 0:
            for q in qd:
                name = _s(q.qname).rstrip(".")
                dn["queries"] += 1
                qt = q.get_field("qtype").i2repr(q, q.qtype)
                dn["qtypes"][qt] += 1
                if len(dn["names"]) < NAMES_PER_FLOW:
                    dn["names"].add(name)
                self.dns_q.append((ts, src, name, qt))
            return
        an = d.an if isinstance(d.an, list) else ([d.an] if d.an else [])
        for rr in an:
            rtype = getattr(rr, "type", None)
            rdata = getattr(rr, "rdata", None)
            if rtype in (1, 28) and rdata is not None and len(dn["answer_ips"]) < NAMES_PER_FLOW:
                dn["answer_ips"].add(_s(rdata))
            elif rtype in (5, 12, 2) and rdata and len(dn["answer_names"]) < NAMES_PER_FLOW:
                dn["answer_names"].add(_s(rdata).rstrip("."))
            rn = getattr(rr, "rrname", None)
            if rn and len(dn["answer_names"]) < NAMES_PER_FLOW:
                dn["answer_names"].add(_s(rn).rstrip("."))

    def _dhcp_nbns(self, pkt, src):
        try:
            from scapy.layers.dhcp import BOOTP, DHCP
        except ImportError:  # pragma: no cover
            return
        if pkt.haslayer(DHCP):
            for opt in pkt[DHCP].options:
                if isinstance(opt, tuple) and opt[0] in ("hostname", "client_FQDN") and opt[1]:
                    raw = opt[1]
                    name = _s(raw[3:] if opt[0] == "client_FQDN" and isinstance(raw, bytes)
                              else raw).strip(". \x00")
                    if name:
                        ci = pkt[BOOTP].ciaddr
                        key = ci if ci and ci != "0.0.0.0" else src  # noqa: S104
                        self.names[key].add(name)
        try:
            from scapy.layers.netbios import NBNSHeader
        except ImportError:  # pragma: no cover
            return
        if pkt.haslayer(NBNSHeader):
            layer = pkt[NBNSHeader].payload
            raw = getattr(layer, "QUESTION_NAME", None) or getattr(layer, "RR_NAME", None)
            name = nb_decode(raw) if raw else None
            if name:
                self.names[src].add(name)

    def _snmp(self, pkt, f):
        try:
            from scapy.layers.snmp import SNMP
        except ImportError:  # pragma: no cover
            return
        if pkt.haslayer(SNMP):
            v = int(pkt[SNMP].version.val)
            f["app"] = "snmp"
            f["snmp"] = {0: "v1", 1: "v2c", 3: "v3"}.get(v, str(v))
            if v in (0, 1):
                f["creds"].add("snmp-community")

    def _wifi(self, pkt):
        try:
            from scapy.layers.dot11 import Dot11, Dot11Elt
        except ImportError:  # pragma: no cover
            return
        if pkt.haslayer(Dot11):
            d = pkt[Dot11]
            if d.addr3:
                self.wifi["bssids"].add(d.addr3)
            el = pkt.getlayer(Dot11Elt)
            while el is not None:
                if el.ID == 0 and el.info:
                    self.wifi["ssids"].add(_s(el.info))
                el = el.payload.getlayer(Dot11Elt)

    # -- result
    def result(self, options: dict) -> dict:
        flows = []
        for k in self.order:
            f = self.flows[k]
            f.pop("_lastfwd", None)
            f.pop("seen_ab", None)
            f.pop("seen_ba", None)
            dn = f["dns"]
            dn["names"] = sorted(dn["names"])
            dn["qtypes"] = dict(dn["qtypes"])
            dn["answer_ips"] = sorted(dn["answer_ips"])
            dn["answer_names"] = sorted(dn["answer_names"])
            f["creds"] = sorted(f["creds"])
            flows.append(f)
        hosts = {ip: dict(v, macs=sorted(v["macs"])) for ip, v in self.hosts.items()}
        data = {
            "meta": {"packets": self.packets, "bytes": self.bytes, "first": self.first,
                     "last": self.last, "truncated": self.truncated,
                     "flows": len(flows), "flows_dropped": self.flows_dropped,
                     "decode_errors": self.decode_errors},
            "protocols": {k: {"packets": v[0], "bytes": v[1]} for k, v in self.protocols.items()},
            "hosts": hosts,
            "flows": flows,
            "arp": self.arp,
            "names": {ip: sorted(n) for ip, n in self.names.items()},
            "wifi": {k: sorted(v) for k, v in self.wifi.items()},
        }
        data["findings"] = detect.run(self, flows, options)
        return data


def decode_file(fileobj, options: dict) -> dict:
    from scapy.utils import PcapReader

    dec = Decoder(options.get("max_packets", 5_000_000), options.get("max_flows", 200_000))
    with PcapReader(fileobj) as rd:
        while True:
            try:
                pkt = rd.read_packet()
            except EOFError:
                break
            except Exception:  # noqa: BLE001 - a malformed record ends the read, counted
                dec.decode_errors += 1
                break
            if pkt is None:
                break
            try:
                dec.add(pkt)
            except Exception:  # noqa: BLE001 - one bad packet never stops the analysis
                dec.decode_errors += 1
            if dec.truncated:
                break
    return dec.result(options)


def payload_file(fileobj, options: dict) -> dict:
    """Payload of ONE flow (both directions, packet order), at most `max` bytes in total.
    Only ever called after a human unlocked that flow."""
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.packet import Raw
    from scapy.utils import PcapReader

    proto, a, ap, b, bp = options["flow"]
    cap = int(options.get("max", 4096))
    segs, total = [], 0
    with PcapReader(fileobj) as rd:
        for pkt in rd:
            ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
            if ip is None:
                continue
            l4 = pkt.getlayer(TCP) if proto == "tcp" else pkt.getlayer(UDP) if proto == "udp" \
                else None
            if l4 is None:
                continue
            t = (ip.src, int(l4.sport), ip.dst, int(l4.dport))
            if t == (a, ap, b, bp):
                d = "client_to_server"
            elif t == (b, bp, a, ap):
                d = "server_to_client"
            else:
                continue
            data = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else (
                bytes(l4.payload) if proto == "udp" else b"")
            if not data:
                continue
            data = data[: cap - total]
            segs.append({"dir": d, "b64": base64.b64encode(data).decode()})
            total += len(data)
            if total >= cap:
                break
    return {"segments": segs, "bytes": total, "truncated": total >= cap}


def worker_main() -> int:
    """argv: <fd> <options-json>. Writes one JSON document to stdout."""
    fd = int(sys.argv[1])
    options = json.loads(sys.argv[2])
    limit_resources(options.get("mem_bytes", 2 << 30), options.get("cpu_seconds", 600))
    import logging

    # Load every scapy layer we use BEFORE the network goes away (imports read
    # local interface tables; they never send anything), then cut the network.
    import scapy.layers.dhcp  # noqa: F401
    import scapy.layers.dns  # noqa: F401
    import scapy.layers.dot11  # noqa: F401
    import scapy.layers.inet  # noqa: F401
    import scapy.layers.inet6  # noqa: F401
    import scapy.layers.l2  # noqa: F401
    import scapy.layers.netbios  # noqa: F401
    import scapy.layers.snmp  # noqa: F401
    import scapy.utils  # noqa: F401

    no_network()

    logging.getLogger("scapy").setLevel(logging.ERROR)
    with os.fdopen(fd, "rb") as fh:
        try:
            if options.get("mode") == "payload":
                out = payload_file(fh, options)
            else:
                out = decode_file(fh, options)
        except Exception as e:  # noqa: BLE001
            json.dump({"error": f"{type(e).__name__}: not a readable pcap/pcapng"}, sys.stdout)
            return 3
    json.dump(out, sys.stdout, default=_json_default)
    return 0


def _json_default(o):
    if isinstance(o, set):
        return sorted(o)
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    return str(o)
