"""pktveil command line: analyze, mcp, ask, capture, unlock, reveal, audit, sessions."""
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


def _human(args):
    """MUST-H4 steps run here and nowhere else: there is no MCP tool for them."""
    from pktveil import state
    from pktveil.safe_text import escape

    try:
        state.require_tty()          # before any work: a non-terminal caller learns nothing
    except state.NotHuman as e:
        state.audit(f"{args.cmd}_refused", reason=str(e))
        print(f"pktveil: refused: {e}", file=sys.stderr)
        return None, 3, None
    try:
        s = state.Session.load(args.session)
    except LookupError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return None, 2, None
    return s, state, escape


def _unlock(args) -> int:
    s, state, escape = _human(args)
    if s is None:
        return state
    try:
        ttl = state.parse_ttl(args.ttl)
    except ValueError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    caps = s.captures()
    cid = args.capture or (next(iter(caps)) if len(caps) == 1 else None)
    if cid not in caps:
        where = f"session {s.sid} has " + (", ".join(sorted(caps)) or "no captures")
        print(f"pktveil: capture {escape(str(args.capture or '(none given)'))} not found: "
              f"{where}. Pass --session and --capture exactly as in the command the AI "
              "shows you.", file=sys.stderr)
        return 2
    rec = caps[cid]
    try:
        a = analyze(rec["path"])
    except CaptureError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    if a.data["meta"]["sha256"] != rec["sha256"]:
        print("pktveil: the capture file changed since the AI opened it; refusing",
              file=sys.stderr)
        return 2
    f = a.flows.get(args.flow)
    if f is None:
        print("pktveil: unknown flow id", file=sys.stderr)
        return 2
    what = (f"Unlock the payload of ONE flow for the AI client (session {escape(s.sid)}):\n"
            f"  {escape(args.flow)} {f['proto']} {escape(f['a'])}:{f['ap']} -> "
            f"{escape(f['b'])}:{f['bp']} ({f['pk_ab'] + f['pk_ba']} packets) "
            f"in {escape(rec['path'])}\n"
            f"  for {ttl // 60} min {ttl % 60} s. Up to 4 KiB of the payload AS CAPTURED goes to "
            "the AI: real names and addresses inside it are NOT pseudonymised; only "
            "secret-looking values (and HTTP Host) are masked, best effort.")
    try:
        state.human_confirm(what)
    except state.NotHuman as e:
        state.audit("unlock_refused", session=s.sid, capture=cid, flow=args.flow,
                    reason=str(e))
        print(f"pktveil: refused: {e}", file=sys.stderr)
        return 3
    s.add_grant(cid, rec["sha256"], args.flow, ttl)
    state.audit("unlock", session=s.sid, capture=cid, flow=args.flow, ttl=ttl)
    print(f"unlocked {args.flow} for {ttl} s")
    return 0


def all_values(a) -> list:
    d = a.data
    hosts = set(d["hosts"])
    macs = {m for h in d["hosts"].values() for m in h["macs"]}
    names = set()
    for f in d["flows"]:
        hosts |= set(f["dns"]["answer_ips"])
        names |= set(f["dns"]["names"]) | set(f["dns"]["answer_names"])
        names |= {h["host"] for h in f["http"] if h["host"]}
        if f["sni"]:
            names.add(f["sni"])
        macs |= {m for m in (f["a_mac"], f["b_mac"]) if m}
    for x in d["arp"]:
        hosts |= {x[2], x[4]}
        macs.add(x[3])
    for v in d.get("names", {}).values():
        names |= set(v)
    names |= set(d.get("wifi", {}).get("ssids", []))
    macs |= set(d.get("wifi", {}).get("bssids", []))
    return [("host", h) for h in hosts] + [("mac", m.lower()) for m in macs] + \
        [("name", n.lower().rstrip(".")) for n in names]


def _reveal(args) -> int:
    import hashlib
    import hmac

    s, state, escape = _human(args)
    if s is None:
        return state
    kind, _, hexpart = args.id.partition("-")
    if kind not in ("host", "mac", "name") or not hexpart:
        print("pktveil: not a pseudonym (host-..., mac-..., name-...)", file=sys.stderr)
        return 2
    key = s.key
    found = None
    for rec in s.captures().values():
        try:
            a = analyze(rec["path"])
        except CaptureError:
            continue
        for k, v in all_values(a):
            if k != kind:
                continue
            dig = hmac.new(key, f"{k}\0{v}".encode(), hashlib.sha256).hexdigest()
            if dig.startswith(hexpart) and len(hexpart) >= 8:
                found = v
                break
        if found is not None:
            break
    if found is None:
        # qa T046 finding 1(c): say so BEFORE asking for a code
        print(f"pktveil: {escape(args.id)} is not in session {s.sid}; pass --session as in "
              "the command the AI shows you", file=sys.stderr)
        return 1
    try:
        state.human_confirm(f"Show the real value of {escape(args.id)} on this screen?")
    except state.NotHuman as e:
        state.audit("reveal_refused", session=s.sid, id=args.id, reason=str(e))
        print(f"pktveil: refused: {e}", file=sys.stderr)
        return 3
    state.audit("reveal", session=s.sid, id=args.id)
    print(f"{escape(args.id)} = {escape(found)}")
    return 0


def _audit(args) -> int:
    from pktveil import state
    from pktveil.safe_text import escape

    if args.action == "verify":
        ok, n, msg = state.audit_verify()
        print(msg)
        return 0 if ok else 1
    if args.action == "head":
        ok, n, msg = state.audit_verify()
        print(msg.rsplit("head ", 1)[-1] if ok and n else msg)
        return 0 if ok else 1
    for e in state.audit_entries(args.n):
        print(escape(json.dumps(e, sort_keys=True), limit=2000))
    return 0


def _sessions(args) -> int:
    from pktveil import state

    if args.action == "prune":
        print(f"removed {state.prune_sessions(args.days)} session(s)")
        return 0
    for x in state.list_sessions():
        print(f"{x['id']}  {x['age_days']} days")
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
    mc = sub.add_parser("mcp", help="run the MCP server on stdio (for Claude Code, Codex, ...)")
    mc.add_argument("--root", action="append", required=True,
                    help="directory the AI may open captures from (repeatable)")
    mc.add_argument("--policy", help="policy JSON (only reveal_public_domain_names)")
    mc.add_argument("--max-bytes", type=int, default=MAX_BYTES)
    mc.add_argument("--max-packets", type=int, default=MAX_PACKETS)
    ak = sub.add_parser("ask", help="ask a local model (Ollama) about a capture, redacted")
    ak.add_argument("capture")
    ak.add_argument("question")
    ak.add_argument("--model", default="qwen2.5:7b")
    ak.add_argument("--url", default="http://127.0.0.1:11434/v1",
                    help="OpenAI-compatible endpoint (default: local Ollama)")
    ak.add_argument("--allow-remote-model", action="store_true",
                    help="allow a non-loopback https endpoint (redacted views leave the machine)")
    ak.add_argument("--max-steps", type=int, default=12)
    cp = sub.add_parser("capture", help="PRIVILEGED: write a live capture to a file (no sudo)")
    cp.add_argument("-i", "--interface", required=True)
    cp.add_argument("-c", "--count", type=int)
    cp.add_argument("-d", "--duration", type=int, help="seconds")
    cp.add_argument("-w", "--write", required=True, help="output .pcap or .pcapng")
    cp.add_argument("--promisc", action="store_true", help="promiscuous mode (off by default)")
    cp.add_argument("--engine", choices=("auto", "dumpcap", "scapy"), default="auto")
    ul = sub.add_parser("unlock", help="HUMAN ONLY: release one flow's payload to the AI")
    ul.add_argument("flow")
    ul.add_argument("--capture")
    ul.add_argument("--session")
    ul.add_argument("--ttl", default="10m", help="e.g. 90s, 10m (max 60m)")
    rv = sub.add_parser("reveal", help="HUMAN ONLY: show the real value of a pseudonym")
    rv.add_argument("id")
    rv.add_argument("--session")
    au = sub.add_parser("audit", help="verify, head or tail the tamper-evident audit log")
    au.add_argument("action", choices=("verify", "head", "tail"))
    au.add_argument("-n", type=int, default=20)
    se = sub.add_parser("sessions", help="list or prune sessions (their key files re-identify)")
    se.add_argument("action", choices=("list", "prune"))
    se.add_argument("--days", type=float, default=7.0)
    args = ap.parse_args(argv)
    if args.cmd == "analyze":
        return _analyze(args)
    if args.cmd == "mcp":
        from pktveil import mcp_server

        try:
            return mcp_server.run(args.root, args.policy, args.max_bytes, args.max_packets)
        except ValueError as e:
            print(f"pktveil: {e}", file=sys.stderr)
            return 2
    if args.cmd == "ask":
        from pktveil import ask

        return ask.main(args.capture, args.question, args.url, args.model,
                        args.allow_remote_model, max(1, min(args.max_steps, 30)))
    if args.cmd == "capture":
        from pktveil import capture

        return capture.main(args.interface, args.count, args.duration, args.write,
                            args.promisc, args.engine)
    return {"unlock": _unlock, "reveal": _reveal, "audit": _audit,
            "sessions": _sessions}[args.cmd](args)
