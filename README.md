# PktVeil

**The packet analyzer that is safe to connect to an AI.**

PktVeil reads a pcap/pcapng file on your machine, builds a flow table, runs local detectors and gives you, or an AI assistant, a summary. By default, the summary has real addresses and names replaced by stable pseudonyms. Credentials, URLs and payloads are left out entirely.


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

## 60-second quickstart
```bash
pipx install pktveil                              # tested on Python 3.11-3.13 (or: pipx install . from a clone)
pktveil analyze capture.pcapng                    # local report, redacted, no AI involved
```

**A local model, nothing leaves your machine:**
```bash
ollama pull qwen2.5:7b
pktveil ask capture.pcapng "Is anything suspicious in this capture?"
```
- `ask` runs the same redacted tools as the MCP server against Ollama at `http://127.0.0.1:11434/v1`.
- Any other endpoint must be `https` and needs `--allow-remote-model`. It is printed before anything is sent, because the redacted views then leave your machine.
- An API key, if your endpoint needs one, is read from `PKTVEIL_API_KEY` only.
- Small local models can invent details that are not in the data. Check what they say against `pktveil analyze`.

**Claude Code** (tested: connects):
```bash
claude mcp add pktveil -- pktveil mcp --root ~/captures
```

**Codex CLI** (`~/.codex/config.toml`; tested: the config is read and listed, the live connection was not run):
```toml
[mcp_servers.pktveil]
command = "pktveil"
args = ["mcp", "--root", "/home/you/captures"]
```

**Gemini CLI** (`~/.gemini/settings.json`; tested: connects) uses this shape. So do **Antigravity** (`~/.gemini/config/mcp_config.json`; config per its docs, not run) and **Cursor** (`~/.cursor/mcp.json`; not verified):
```json
{ "mcpServers": { "pktveil": { "command": "pktveil",
    "args": ["mcp", "--root", "/home/you/captures"] } } }
```

- Use a full path in JSON and TOML configs. `~` works too, because PktVeil expands it.
- Gemini CLI starts the server only in a folder you have trusted. In an untrusted folder it shows the server as "Disabled".

Then ask your assistant: *"Open capture.pcapng with pktveil and tell me what stands out."*

## More commands
```bash
pktveil analyze capture.pcapng      # redacted report (the same ids an AI would see)
pktveil analyze capture.pcapng --json             # the redacted views as JSON
pktveil analyze capture.pcapng --real             # real values, for your eyes only
pktveil analyze capture.pcapng --min-severity medium
```

## Connect it to an AI (MCP, stdio)
```bash
pktveil mcp --root ~/captures          # the AI may open files under ~/captures only
```
Nothing listens on a port: the client starts this command and talks to it over stdin and stdout.

**What the AI can call:**
- `open_capture`, `capture_summary`, `list_findings`, `explain_finding`, `top_talkers`;
- `list_flows` (structured filters only, no BPF strings), `flow_detail`, `protocol_summary`;
- `get_flow_payload` (refused unless you unlocked that flow), `redaction_policy`.

**What only you can do, in your own terminal:**
```bash
pktveil unlock f-12 --capture c-1 --session 20261230-201413-9dd587 --ttl 10m
pktveil reveal host-7f3a91c2 --session 20261230-201413-9dd587
pktveil audit verify                          # re-walks the hash chain
pktveil sessions prune --days 7               # deletes old session keys
```
- **Use the exact command the AI shows you.** When it asks for a payload, it gets back the full `pktveil unlock … --session …` line. Without `--session`, PktVeil only proceeds when exactly one session has captures; otherwise it lists them and asks you to choose.
- `unlock` shows you the real 5-tuple and asks for a one-time code. `reveal` shows you the real value of one pseudonym.
- Both human steps refuse unless stdin and stdout are a terminal.
- The code is random and single-use. It is valid for 2 minutes, and three wrong tries end the attempt.
- Each session's key file (`~/.local/state/pktveil/sessions/<id>/key`, 0600) **is the re-identification key**: prune old sessions.
- Optionally, `--policy policy.json` with `{"reveal_public_domain_names": true}` shows public domain names in clear text, which is useful for C2 hunting.
  - It is printed when the server starts, and the model cannot change it.
  - Private names (`.local`, `.lan`, `.internal`, `.home.arpa`, single-label, reverse-DNS) stay pseudonymised regardless.

## Live capture (separate, privileged step)
```bash
pktveil capture -i eth0 -d 60 -w /tmp/now.pcapng     # or -c 5000 for a packet count
```
- It uses Wireshark's `dumpcap` when installed (join the `wireshark` group, no root). Otherwise it uses scapy, which needs CAP_NET_RAW.
- PktVeil never calls `sudo`. Promiscuous mode is off unless you pass `--promisc`.
- It only writes a file, and refuses to overwrite one.
- The AI has no capture tool.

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
- An unlocked payload is shown **as captured**: host names, addresses and other content inside it are real. Only secret-looking values (and the HTTP `Host` header) are masked.
- That masking is a set of regular expressions, and it will miss some secrets. A secret split across two TCP segments can escape it. Unlock only flows you are willing to show the model.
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
- The CI matrix (`.github/workflows/ci.yml`) is Python 3.10–3.13. So far 3.11–3.13 have been run; 3.10 is unverified until the first GitHub CI run is green. Its actions are pinned by commit SHA, it has read-only permissions, and it installs with `--require-hashes` from `requirements-ci.txt`. Regenerate that file with `uv pip compile pyproject.toml --extra dev --universal --python-version 3.10 --generate-hashes -o requirements-ci.txt`.
- `tests/test_canary.py` plants canary credentials, real-looking addresses and names, plus prompt-injection text, in the fixtures. It then checks that none of them appears in any view.

## Related work
Other pcap tools for AI clients already exist, and some share single ideas with PktVeil:
- [tshark-mcp-server](https://github.com/Kx96xx/tshark-mcp-server) has opt-in IP tokens and marks untrusted text fields;
- blood-pcap strips HTTP and FTP credentials.

PktVeil's aim is the combination: redaction on by default, covering addresses, MACs and names, and payloads released only by a human, one flow at a time. Of the 9 pcap MCP servers we reviewed on 2026-12-30, none combined those two.

## Legal
Only analyze traffic you own or are authorised to inspect.

## License
MIT, see [LICENSE](https://github.com/mahmoudtolba-tech/pktveil/blob/main/LICENSE).
