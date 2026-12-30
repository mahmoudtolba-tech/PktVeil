# PktVeil

**The packet analyzer that is safe to connect to an AI.**

PktVeil reads a pcap/pcapng file on your machine, builds a flow table, runs local detectors and gives you, or an AI assistant, a summary. By default, the summary has real addresses and names replaced by stable pseudonyms. Credentials, URLs and payloads are left out entirely.

> **Status: v3.0 in development (slice 2 of 3).** What works today:
> - offline `analyze`, the detectors and redaction;
> - the MCP server (stdio);
> - human-only `unlock` and `reveal`;
> - the tamper-evident audit.
>
> Coming in slice 3: the local-model path (Ollama), live capture, CI, and per-client setup guides. This README describes only what is built.

## What is different
- **Redaction is on by default.**
  - IPv4 and IPv6 addresses, MAC addresses, host names (DNS, mDNS, NBNS, DHCP, TLS SNI, HTTP Host) and Wi-Fi SSIDs become stable pseudonyms such as `host-7f3a91c2`.
  - The pseudonyms are HMAC-SHA256 under a random key that is new for each analysis. They are consistent within one analysis and can't be linked across analyses.
- **Some things are never extracted at all.** Credentials, cookies, Authorization headers, URL paths and query strings, User-Agents, usernames, e-mail addresses and payload bytes are not even pulled out of the packets. A detector reports *that* a cleartext login happened ("FTP login", "HTTP Basic"), never what was typed.
- **The parser is isolated.**
  - Hostile captures are parsed in a separate worker process with memory, CPU, file-size and open-file limits.
  - The worker has no network: it gets its own user+network namespace where the OS allows that, and otherwise a Python-level socket guard. The guard is weaker, because it stops Python sockets, not native code.
  - It refuses symlinks, FIFOs and devices, and enforces size and packet caps.
- **Terminal output is escaped.** Every string that came from the network is escaped before it reaches your terminal, so a DNS name can't hide text with ANSI escapes or fake a line with Rich markup.
- **Payloads stay with you.** The AI gets a payload only for a flow **you** unlock in your own terminal, and only for up to 60 minutes.
  - The payload is capped at 4 KiB, wrapped in an "untrusted data" envelope, escaped, and has secrets masked on a best-effort basis.
  - There is no MCP tool to unlock, reveal, capture or change the policy.
- **Tamper-evident audit.** Every tool call is logged with the sha256 and size of what was sent to the model, never the content, in a hash chain that `pktveil audit verify` re-walks.
- **No root needed** for offline analysis, and **no telemetry, ever**.

## Quickstart
```bash
pip install .                       # from a clone; Python 3.10+
pktveil analyze capture.pcapng      # redacted report (the same ids an AI would see)
pktveil analyze capture.pcapng --json             # the redacted views as JSON
pktveil analyze capture.pcapng --real             # real values, for your eyes only
pktveil analyze capture.pcapng --min-severity medium
```

## Connect it to an AI (MCP, stdio)
```bash
pktveil mcp --root ~/captures          # the AI may open files under ~/captures only
```
Register that command as a stdio MCP server in your client. For example, Claude Code:
```bash
claude mcp add pktveil -- pktveil mcp --root ~/captures
```
Step-by-step setup for Codex, Gemini CLI, Cursor and a local Ollama model comes in slice 3.

**What the AI can call:**
- `open_capture`, `capture_summary`, `list_findings`, `explain_finding`, `top_talkers`;
- `list_flows` (structured filters only, no BPF strings), `flow_detail`, `protocol_summary`;
- `get_flow_payload` (refused unless you unlocked that flow), `redaction_policy`.

**What only you can do, in your own terminal:**
```bash
pktveil unlock f-12 --capture c-1 --ttl 10m   # shows you the real 5-tuple, asks for a one-time code
pktveil reveal host-7f3a91c2                  # shows you the real value of one pseudonym
pktveil audit verify                          # re-walks the hash chain
pktveil sessions prune --days 7               # deletes old session keys
```
- Both human steps refuse unless stdin and stdout are a terminal.
- The code is random and single-use. It is valid for 2 minutes, and three wrong tries end the attempt.
- Each session's key file (`~/.local/state/pktveil/sessions/<id>/key`, 0600) **is the re-identification key**: prune old sessions.
- Optionally, `--policy policy.json` with `{"reveal_public_domain_names": true}` shows public domain names in clear text, which is useful for C2 hunting.
  - It is printed when the server starts, and the model cannot change it.
  - Private names (`.local`, `.lan`, `.internal`, `.home.arpa`, single-label, reverse-DNS) stay pseudonymised regardless.

## Detectors
| Finding | Fires when |
|---|---|
| TCP port scan | one source sends SYNs to ≥ 15 ports on one host that don't complete a handshake |
| Host sweep / ping sweep | one source probes one port, or pings, on ≥ 15 hosts |
| ARP spoofing | one IP is claimed by more than one MAC; or a gratuitous ARP storm |
| DNS tunnelling | ≥ 20 queries under one domain with long or high-entropy subdomains, or many TXT/NULL queries |
| Beaconing | ≥ 8 connections to one peer at a regular interval (jitter ≤ 10 %) |
| Cleartext credentials | HTTP Basic/Bearer/Digest/NTLM, cookies over HTTP, FTP, POP3, IMAP, SMTP AUTH, LDAP simple bind, Telnet, SNMP v1/v2c community: **the type only** |
| Unencrypted protocols | FTP, Telnet, HTTP, POP3, IMAP, SMTP, LDAP, SNMP v1/v2c |
| Deprecated TLS | SSL 3.0, TLS 1.0 or 1.1 negotiated |
| Large outbound transfer | one internal host sends ≥ 100 MiB to one public host |

Every finding gives the numbers that made it fire and the flow ids as evidence.

## Honest limitations
- **If the AI also has a shell as your user** (for example, Claude Code's Bash tool or Codex exec), no program running as that user can fully stop it from imitating you. It could open a pseudo-terminal, run `pktveil unlock` and read the code.
  - The terminal-and-code step stops an MCP-only client and accidental calls. It is not a security boundary against a determined same-user shell.
  - Client deny rules (Claude Code: `"permissions": {"deny": ["Bash(pktveil unlock:*)", "Bash(pktveil reveal:*)"]}`) only reduce accidental use. They are prefix rules and easy to route around.
  - **The strong setup:** run the MCP server in a client profile that has no shell tool.
- Secret masking in unlocked payloads is a set of regular expressions. It will miss some secrets: unlock only flows you are willing to show the model.
- The audit is tamper-*evident*, not tamper-proof: anyone with your account can rewrite the whole chain. `pktveil audit head` prints the current head hash so you can note it somewhere else.
- These are heuristics, not an IDS:
  - they can miss things and can fire on unusual but harmless traffic;
  - the thresholds are listed above and in `src/pktveil/detect.py`.
- **Pseudonyms hide values, not patterns.**
  - Ports, sizes, timings and an OUI vendor name (for example, a rare device maker) can still tell a reader something.
  - Don't share redacted output where even that is too much.
- TLS certificates are not parsed yet. In TLS 1.3 they are encrypted anyway.
- Decoding uses scapy in pure Python. It is fine for captures up to a few million packets, not for line-rate traffic.
- `--real` prints real values. **Don't paste that output into an AI chat.**

## Development
```bash
pip install -e '.[dev]'
pytest            # every test uses synthetic captures generated by tests/gen_fixtures.py
ruff check src tests
```
- The fixtures never send packets: every `Ether()` has an explicit source and destination, and packets are only written with `wrpcap`.
- `tests/test_canary.py` plants canary credentials, real-looking addresses and names, plus prompt-injection text, in the fixtures. It then checks that none of them appears in any view.

## Related work
Other pcap tools for AI clients already exist, and some share single ideas with PktVeil:
- [tshark-mcp-server](https://github.com/Kx96xx/tshark-mcp-server) has opt-in IP tokens and marks untrusted text fields;
- blood-pcap strips HTTP and FTP credentials.

PktVeil's aim is the combination: redaction on by default, covering addresses, MACs and names, and payloads released only by a human, one flow at a time. Of the 9 pcap MCP servers we reviewed on 2026-12-30, none combined those two.

## Legal
Only analyze traffic you own or are authorised to inspect.

## License
MIT, see [LICENSE](LICENSE).
