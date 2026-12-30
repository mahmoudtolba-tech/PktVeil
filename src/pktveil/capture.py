"""`pktveil capture`: the separate, privileged step. It only ever writes a pcap(ng).

- dumpcap when present (Wireshark's capability model: run as a user in the
  `wireshark` group, no root), else scapy, which needs CAP_NET_RAW.
- No sudo, no shell, and no promiscuous toggling of the interface: promiscuous
  mode is off unless you pass --promisc (then it is the capture library's own
  per-socket setting, never `ip link set`).
- The MCP server has no capture tool, by design.
"""
from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys

IFACE_RE = re.compile(r"^[A-Za-z0-9_.:@-]{1,32}$")


class CaptureArgError(ValueError):
    pass


def check_args(iface: str, count: int | None, duration: int | None, out: str) -> None:
    if not IFACE_RE.match(iface or ""):
        raise CaptureArgError("interface names are letters, digits and _ . : @ - only")
    if not count and not duration:
        raise CaptureArgError("give -c PACKETS or -d SECONDS (a capture always ends)")
    if count is not None and not 0 < count <= 10_000_000:
        raise CaptureArgError("-c must be 1..10000000")
    if duration is not None and not 0 < duration <= 86_400:
        raise CaptureArgError("-d must be 1..86400 seconds")
    if not out.endswith((".pcap", ".pcapng")):
        raise CaptureArgError("-w must end in .pcap or .pcapng")
    if os.path.lexists(out):
        raise CaptureArgError("the output file exists; refusing to overwrite it")


def dumpcap_argv(dumpcap: str, iface: str, count, duration, out: str, promisc: bool) -> list:
    argv = [dumpcap, "-q", "-i", iface, "-w", out]
    if not promisc:
        argv.append("-p")
    if count:
        argv += ["-c", str(int(count))]
    if duration:
        argv += ["-a", f"duration:{int(duration)}"]
    return argv


def _scapy(iface, count, duration, out, promisc) -> int:
    import logging

    logging.getLogger("scapy").setLevel(logging.ERROR)   # qa T046 finding 7: noise on lo
    from scapy.config import conf
    from scapy.sendrecv import sniff
    from scapy.utils import PcapNgWriter, PcapWriter

    conf.sniff_promisc = bool(promisc)
    writer_cls = PcapNgWriter if out.endswith(".pcapng") else PcapWriter
    # Claim the name (O_EXCL, 0600, never through a symlink) and KEEP the fd. scapy's pcapng
    # writer only takes a path, so give it /proc/self/fd/N: it reopens the very file we own,
    # whatever happens to the name meanwhile (security S3 low nit). Without /proc, refuse a
    # directory that others can write to unless it is sticky.
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    proc = f"/proc/self/fd/{fd}"
    if not os.path.exists(proc):
        st = os.stat(os.path.dirname(os.path.abspath(out)))
        if st.st_mode & 0o002 and not st.st_mode & 0o1000:
            os.close(fd)
            os.unlink(out)
            print("pktveil: the output directory is writable by others; choose another",
                  file=sys.stderr)
            return 2
        proc = out
    failed = False
    w = None
    try:
        w = writer_cls(proc)
        sniff(iface=iface, count=count or 0, timeout=duration, store=False, prn=w.write)
    except PermissionError:
        failed = True
        print("pktveil: capturing needs CAP_NET_RAW (or install Wireshark's dumpcap and "
              "join the wireshark group); pktveil never calls sudo", file=sys.stderr)
    finally:
        if w is not None:
            w.close()
        os.close(fd)
    if failed:
        # reviewer S3 nit: the file we just created (O_EXCL, so it is ours) would block a rerun
        with contextlib.suppress(OSError):
            os.unlink(out)
        return 3
    return 0


def main(iface: str, count, duration, out: str, promisc: bool, engine: str = "auto") -> int:
    try:
        check_args(iface, count, duration, out)
    except CaptureArgError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    dumpcap = shutil.which("dumpcap") if engine in ("auto", "dumpcap") else None
    if engine == "dumpcap" and not dumpcap:
        print("pktveil: dumpcap not found", file=sys.stderr)
        return 2
    print(f"capturing on {iface} -> {out} (promiscuous: {'on' if promisc else 'off'}, "
          f"engine: {'dumpcap' if dumpcap else 'scapy'})", file=sys.stderr)
    if dumpcap:
        return subprocess.call(dumpcap_argv(dumpcap, iface, count, duration, out, promisc))  # noqa: S603
    return _scapy(iface, count, duration, out, promisc)
