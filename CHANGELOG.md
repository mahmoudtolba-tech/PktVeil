# Changelog

All notable changes to this project are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [3.0.0] - unreleased

A rewrite. The project was called **Packet-analyzerT** and is now **PktVeil**: the packet analyzer that is safe to connect to an AI.
Nothing from the 2.x code is kept, so there is no upgrade path from 2.x: install 3.0.0 fresh.

### Added
- `pktveil analyze`: offline pcap/pcapng analysis with a flow table, local detectors and a redacted report. No root needed.
- Redaction on by default:
  - IPv4/IPv6 addresses, MAC addresses, host names (DNS, mDNS, NBNS, DHCP, TLS SNI, HTTP Host) and Wi-Fi SSIDs become stable pseudonyms (HMAC-SHA256 under a random key per analysis);
  - credentials, cookies, Authorization headers, URL paths and queries, User-Agents, usernames, e-mail addresses and payload bytes are never extracted.
- Detectors: TCP port scan, host/ping sweep, ARP spoofing, DNS tunnelling, beaconing, cleartext credentials (type only, never the value), unencrypted protocols, deprecated TLS, large outbound transfer. Each finding lists the numbers that fired it and the flow ids.
- `pktveil mcp`: a stdio MCP server with 10 read-only tools over redacted views. There is no MCP tool to unlock, reveal, capture or change the policy.
  - Tested to connect from Claude Code and Gemini CLI (in a trusted folder). The README also shows setup lines for Codex CLI (config read, live connection not run), Antigravity (per its docs, not run) and Cursor (not verified).
  - Each analysis session keeps its pseudonym key in `~/.local/state/pktveil/sessions/<id>/key` (0600). That file is the re-identification key: `pktveil sessions prune --days N` deletes old ones.
- Human-only steps in your own terminal: `pktveil unlock` (one flow, at most 60 minutes, 4 KiB, masked and wrapped as untrusted data) and `pktveil reveal` (one pseudonym). Both need a terminal and a one-time code.
- Tamper-evident audit: every tool call is logged with the sha256 and size of what the model received, never the content, in a hash chain. `pktveil audit verify` and `pktveil audit head`.
- `pktveil ask`: a question loop against a local Ollama model, using the same redacted tools and audit. A remote model needs `--allow-remote-model` and `https`; HTTP redirects are refused, so an API key cannot follow a redirect.
- `pktveil capture`: live capture as a separate privileged step, with `dumpcap` (no root, `wireshark` group) or scapy (CAP_NET_RAW). It never calls `sudo`, keeps promiscuous mode off unless `--promisc`, and never overwrites a file.
- Hostile captures are parsed in a separate worker process with memory, CPU, file-size and open-file limits.
  - The worker gets its own user and network namespace where the OS allows it. Otherwise it falls back to a Python-level socket guard, which stops Python sockets but not native code.
- All terminal output of network-sourced text is escaped (no ANSI or Rich markup injection).
- A CI workflow (matrix Python 3.11-3.13) with SHA-pinned actions, read-only permissions and hash-locked dependencies. Tests use synthetic captures only, including a canary test over a real MCP stdio session.
- MIT `LICENSE` file.

### Removed
- The 2.x terminal UI, the C++ packet processor, `S1.py`, `main.py`, `setup.sh`, `run.sh` and the `Makefile`.
- The 2.x live mode that set promiscuous mode through a shell command built from the interface name, run as root.

[3.0.0]: https://github.com/mahmoudtolba-tech/PktVeil/releases/tag/v3.0.0
