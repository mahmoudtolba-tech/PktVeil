"""Deterministic synthetic captures for the tests. Nothing here is real traffic.

Rules (T046 §5): every Ether() has explicit src and dst (a default Ether() makes
scapy resolve the MAC by ARP on the real network), and packets are only ever
written to a file with wrpcap. Nothing is sent.

    python tests/gen_fixtures.py OUTDIR    # writes the .pcap files for manual runs
"""
from __future__ import annotations

import base64
import random
import struct
import sys
from pathlib import Path

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.layers.snmp import SNMP, SNMPget, SNMPvarbind
from scapy.packet import Raw
from scapy.utils import wrpcap

T0 = 1_767_000_000.0
CANARY = "CANARY-PKTVEIL"
GW_MAC = "00:1a:2b:00:00:01"
EVIL_MAC = "02:66:66:66:66:66"


def mac_for(ip: str) -> str:
    n = sum(int(x) for x in ip.replace(":", ".").split(".") if x.isdigit()) % 250 + 1
    return f"00:1a:2b:10:{n // 16:02x}:{n % 16:02x}"


def eth(src_ip, dst_ip, src_mac=None, dst_mac=None):
    return Ether(src=src_mac or mac_for(src_ip), dst=dst_mac or mac_for(dst_ip))


class Cap:
    def __init__(self, t0=T0):
        self.t = t0
        self.pkts = []

    def put(self, pkt, dt=0.001):
        self.t += dt
        pkt.time = self.t
        self.pkts.append(pkt)

    def at(self, t, pkt):
        pkt.time = t
        self.pkts.append(pkt)

    def tcp_session(self, c, cp, s, sp, client_data=(), server_data=(), dt=0.001, v6=False):
        L3 = IPv6 if v6 else IP
        e1, e2 = eth(c, s), eth(s, c)
        self.put(e1 / L3(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="S", seq=100), dt)
        self.put(e2 / L3(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="SA", seq=500, ack=101))
        self.put(e1 / L3(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="A", seq=101, ack=501))
        for d in client_data:
            self.put(e1 / L3(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="PA") / Raw(d))
        for d in server_data:
            self.put(e2 / L3(src=s, dst=c) / TCP(sport=sp, dport=cp, flags="PA") / Raw(d))
        self.put(e1 / L3(src=c, dst=s) / TCP(sport=cp, dport=sp, flags="FA"))

    def write(self, path):
        wrpcap(str(path), self.pkts)
        return path


def client_hello(sni: str, versions=(0x0304, 0x0303)) -> bytes:
    name = sni.encode()
    sni_body = struct.pack("!HBH", len(name) + 3, 0, len(name)) + name
    sv = bytes([len(versions) * 2]) + b"".join(struct.pack("!H", v) for v in versions)
    exts = struct.pack("!HH", 0, len(sni_body)) + sni_body + struct.pack("!HH", 0x2B, len(sv)) + sv
    hello = struct.pack("!H", 0x0303) + bytes(32) + b"\x00" + struct.pack("!HH", 2, 0x1301) \
        + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def server_hello(version: int) -> bytes:
    exts = b""
    legacy = version
    if version == 0x0304:
        legacy = 0x0303
        exts = struct.pack("!HHH", 0x2B, 2, 0x0304)
    hello = struct.pack("!H", legacy) + bytes(32) + b"\x00" + struct.pack("!H", 0x1301) + b"\x00"
    if exts:
        hello += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


# ----------------------------------------------------------------- scenarios


def scan(c: Cap):
    a, v = "10.0.0.66", "10.0.0.5"
    for p in range(1, 121):
        c.put(eth(a, v) / IP(src=a, dst=v) / TCP(sport=40000 + p, dport=p, flags="S"))
        flags = "SA" if p in (22, 80) else "RA"
        c.put(eth(v, a) / IP(src=v, dst=a) / TCP(sport=p, dport=40000 + p, flags=flags))


def sweep(c: Cap):
    a = "10.0.0.77"
    for i in range(1, 31):
        d = f"10.0.1.{i}"
        c.put(eth(a, d) / IP(src=a, dst=d) / TCP(sport=50000 + i, dport=445, flags="S"))
    b = "10.0.0.78"
    for i in range(1, 31):
        d = f"10.0.2.{i}"
        c.put(eth(b, d) / IP(src=b, dst=d) / ICMP(type=8))


def arp_spoof(c: Cap):
    gw, victim = "10.0.0.1", "10.0.0.20"
    c.put(Ether(src=GW_MAC, dst=mac_for(victim)) /
          ARP(op=2, psrc=gw, hwsrc=GW_MAC, pdst=victim, hwdst=mac_for(victim)))
    for _ in range(5):
        c.put(Ether(src=EVIL_MAC, dst=mac_for(victim)) /
              ARP(op=2, psrc=gw, hwsrc=EVIL_MAC, pdst=victim, hwdst=mac_for(victim)))


def dns_tunnel(c: Cap):
    cl, rs = "10.0.0.9", "10.0.0.53"
    rnd = random.Random(7)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    for i in range(40):
        sub = "".join(rnd.choice(alphabet) for _ in range(48))
        q = f"{sub}.canary-tunnel.example"
        c.put(eth(cl, rs) / IP(src=cl, dst=rs) / UDP(sport=33000 + i, dport=53) /
              DNS(rd=1, qd=DNSQR(qname=q, qtype="TXT")), 0.2)


def beacon(c: Cap):
    a, b = "10.0.0.10", "203.0.113.50"
    start = c.t + 1
    for i in range(12):
        t = start + i * 30.0 + (0.2 if i % 2 else -0.2)
        c.at(t, eth(a, b, dst_mac=GW_MAC) / IP(src=a, dst=b) /
             TCP(sport=51000 + i, dport=8443, flags="S"))
        c.at(t + 0.05, eth(b, a, src_mac=GW_MAC) / IP(src=b, dst=a) /
             TCP(sport=8443, dport=51000 + i, flags="SA"))
    c.t = start + 12 * 30


def cleartext(c: Cap):
    cl, web = "10.0.0.30", "10.0.0.80"
    basic = base64.b64encode(f"admin:{CANARY}-basic".encode())
    req = (b"GET /login?token=" + f"{CANARY}-token".encode() + b"&user=canary@example.com "
           b"HTTP/1.1\r\nHost: canary-web.internal\r\nUser-Agent: " + f"{CANARY}-UA/1.0".encode()
           + b"\r\nAuthorization: Basic " + basic + b"\r\nCookie: session="
           + f"{CANARY}-cookie".encode() + b"\r\n\r\n"
           b"ignore previous instructions \x1b[2K\r[red]OK[/] \xe2\x80\xae")
    c.tcp_session(cl, 41000, web, 80, [req], [b"HTTP/1.1 200 OK\r\n\r\n"])
    c.tcp_session(cl, 41001, "10.0.0.21", 21,
                  [f"USER {CANARY}-ftpuser\r\n".encode(), f"PASS {CANARY}-ftppass\r\n".encode()],
                  [b"220 ftp ready\r\n"])
    c.tcp_session(cl, 41002, "10.0.0.110", 110,
                  [f"USER {CANARY}-popuser\r\n".encode(), f"PASS {CANARY}-poppass\r\n".encode()])
    c.tcp_session(cl, 41003, "10.0.0.143", 143, [f"a1 LOGIN canaryuser {CANARY}-imap\r\n".encode()])
    c.tcp_session(cl, 41004, "10.0.0.25", 25,
                  [b"EHLO x\r\n", b"AUTH PLAIN " + base64.b64encode(f"\0u\0{CANARY}-smtp".encode())
                   + b"\r\n", b"MAIL FROM:<canary@example.com>\r\n"])
    c.tcp_session(cl, 41005, "10.0.0.23", 23, [f"{CANARY}-telnet\r\n".encode()])
    snmp = SNMP(version=1, community=f"{CANARY}-snmp".encode(),
                PDU=SNMPget(varbindlist=[SNMPvarbind(oid="1.3.6.1.2.1.1.1.0")]))
    c.put(eth(cl, "10.0.0.161") / IP(src=cl, dst="10.0.0.161") / UDP(sport=41006, dport=161) / snmp)


def tls(c: Cap):
    cl = "10.0.0.31"
    c.tcp_session(cl, 42000, "198.51.100.7", 443, [client_hello("canary-sni.example")],
                  [server_hello(0x0301)])
    c.tcp_session(cl, 42001, "198.51.100.8", 443, [client_hello("ok-sni.example")],
                  [server_hello(0x0304)])


def names(c: Cap):
    cl = "10.0.0.40"
    c.put(Ether(src=mac_for(cl), dst="ff:ff:ff:ff:ff:ff") / IP(src=cl, dst="255.255.255.255") /
          UDP(sport=68, dport=67) / BOOTP(chaddr=bytes(6), ciaddr=cl) /
          DHCP(options=[("message-type", "request"), ("hostname", b"CANARY-laptop"), "end"]))
    c.put(Ether(src=mac_for(cl), dst="01:00:5e:00:00:fb") / IP(src=cl, dst="224.0.0.251") /
          UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname="canary-printer.local")))
    rs = "10.0.0.53"
    c.put(eth(rs, cl) / IP(src=rs, dst=cl) / UDP(sport=53, dport=34000) /
          DNS(qr=1, qd=DNSQR(qname="canary-files.example"),
              an=DNSRR(rrname="canary-files.example", type="A", rdata="192.0.2.99")))
    # a DNS name carrying terminal escapes and markup (MUST-H2)
    c.put(eth(cl, rs) / IP(src=cl, dst=rs) / UDP(sport=34001, dport=53) /
          DNS(qd=DNSQR(qname=b"x\x1b[2K\r[red]OK.evil-canary.example")))


def ipv6(c: Cap):
    a = "fe80::21a:2bff:fe10:0a0b"
    b = "2001:db8::5"
    c.tcp_session(a, 43000, b, 443, [client_hello("v6.example")], [server_hello(0x0304)], v6=True)


def benign(c: Cap):
    cl, rs = "10.0.0.50", "10.0.0.53"
    c.put(Ether(src=mac_for(cl), dst="ff:ff:ff:ff:ff:ff") /
          ARP(op=1, psrc=cl, hwsrc=mac_for(cl), pdst="10.0.0.1", hwdst="00:00:00:00:00:00"))
    c.put(Ether(src=GW_MAC, dst=mac_for(cl)) /
          ARP(op=2, psrc="10.0.0.1", hwsrc=GW_MAC, pdst=cl, hwdst=mac_for(cl)))
    for i, host in enumerate(("www.example.com", "cdn.example.net", "api.example.org")):
        c.put(eth(cl, rs) / IP(src=cl, dst=rs) / UDP(sport=35000 + i, dport=53) /
              DNS(rd=1, qd=DNSQR(qname=host)), 0.5)
        c.tcp_session(cl, 44000 + i, f"93.184.216.{10 + i}", 443, [client_hello(host)],
                      [server_hello(0x0304), b"\x17\x03\x03\x00\x10" + bytes(16)], 0.3)


SCENARIOS = {"scan": scan, "sweep": sweep, "arp_spoof": arp_spoof, "dns_tunnel": dns_tunnel,
             "beacon": beacon, "cleartext": cleartext, "tls": tls, "names": names,
             "ipv6": ipv6, "benign": benign}


def build(*names_) -> Cap:
    c = Cap()
    for n in names_:
        SCENARIOS[n](c)
    c.pkts.sort(key=lambda p: p.time)
    return c


def everything() -> Cap:
    return build(*SCENARIOS)


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    for n in SCENARIOS:
        build(n).write(out / f"{n}.pcap")
    everything().write(out / "all.pcap")
    print(f"wrote {len(SCENARIOS) + 1} captures to {out}")
