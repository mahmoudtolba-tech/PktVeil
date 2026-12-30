"""pktveil command line. S1: analyze. (S2 adds mcp, unlock, reveal, audit; S3 ask, capture.)"""
from __future__ import annotations

import argparse
import json
import sys

from pktveil import __version__, views
from pktveil.analysis import MAX_BYTES, MAX_PACKETS, CaptureError, analyze
from pktveil.detect import SEVERITY
from pktveil.pseudo import Identity


def _analyze(args) -> int:
    from rich.console import Console

    try:
        a = analyze(args.capture, max_bytes=args.max_bytes, max_packets=args.max_packets)
    except CaptureError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    namer = Identity() if args.real else a.pseudo
    if args.json:
        out = {"summary": views.capture_summary(a, namer),
               "findings": views.list_findings(a, namer, args.min_severity),
               "top_talkers": views.top_talkers(a, namer, 10),
               "redaction": "real values" if args.real else views.redaction_policy()}
        json.dump(out, sys.stdout, indent=2, ensure_ascii=True)
        print()
        return 0
    from pktveil.report import render

    render(a, namer, Console(highlight=False), args.min_severity, real=args.real)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pktveil", description="The packet analyzer that is "
                                 "safe to connect to an AI.")
    ap.add_argument("--version", action="version", version=f"pktveil {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    an = sub.add_parser("analyze", help="analyze a pcap/pcapng file offline (no root needed)")
    an.add_argument("capture")
    an.add_argument("--json", action="store_true", help="print the redacted views as JSON")
    an.add_argument("--real", action="store_true",
                    help="show real addresses and names (local only; never paste into an AI)")
    an.add_argument("--min-severity", choices=SEVERITY, default="info")
    an.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    an.add_argument("--max-packets", type=int, default=MAX_PACKETS)
    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        return _analyze(args)
    return 2  # pragma: no cover
