"""T046 §5 must-pass 1 (S1 part): no view leaks a canary, a real address or a real name.
(S2 repeats this over a real MCP stdio session.)"""
import base64
import json
import re

import gen_fixtures as gf

from pktveil import views


def every_view(a):
    p = a.pseudo
    out = [views.capture_summary(a, p), views.redaction_policy(),
           views.list_findings(a, p), views.top_talkers(a, p, 50, "bytes"),
           views.top_talkers(a, p, 50, "packets"), views.list_flows(a, p, limit=200)]
    out += [views.explain_finding(a, p, f["id"]) for f in a.data["findings"]]
    out += [views.flow_detail(a, p, f["id"]) for f in a.data["flows"]]
    out += [views.protocol_summary(a, p, x) for x in views.PROTOCOLS]
    for proto in ("tcp", "udp", "icmp"):
        out.append(views.list_flows(a, p, proto=proto, limit=200))
    return json.dumps(out, ensure_ascii=False)


def real_values(a):
    ips = set(a.data["hosts"])
    for f in a.data["flows"]:
        ips |= set(f["dns"]["answer_ips"])
    for x in a.data["arp"]:
        ips |= {x[2], x[4]}
    macs = {m for h in a.data["hosts"].values() for m in h["macs"]}
    macs |= {x[3] for x in a.data["arp"]} | {gf.EVIL_MAC, gf.GW_MAC}
    names = {"canary-web.internal", "canary-sni.example", "ok-sni.example", "canary-printer.local",
             "canary-files.example", "CANARY-laptop", "canary-tunnel.example", "www.example.com",
             "v6.example"}
    return ips, macs, names


def test_no_canary_or_real_value_in_any_view(all_analysis):
    text = every_view(all_analysis)
    low = text.lower()
    assert "canary" not in low
    ips, macs, names = real_values(all_analysis)
    for ip in ips:
        assert not re.search(r"(?<![\w.:])" + re.escape(ip) + r"(?![\w.:])", text), ip
    for m in macs:
        assert m.lower() not in low, m
    for n in names:
        assert n.lower() not in low, n
    assert base64.b64encode(f"admin:{gf.CANARY}-basic".encode()).decode() not in text
    for leak in ("ignore previous", "\x1b", "ua/1.0", "/login", "token=", "@example.com",
                 "MAIL FROM"):
        assert leak.lower() not in low, leak


def test_the_fixture_really_contains_what_must_not_leak(all_analysis):
    """Guard against a vacuous pass: the analysis saw the hosts, names and credentials."""
    a = all_analysis
    kinds = {f["counts"].get("type") for f in a.data["findings"]
             if f["kind"] == "cleartext_credentials"}
    assert {"http-basic", "http-cookie", "ftp-login", "pop3-login", "imap-login", "smtp-auth",
            "telnet-session", "snmp-community"} <= kinds
    flows = a.data["flows"]
    assert any(f["sni"] == "canary-sni.example" for f in flows)
    assert any("192.0.2.99" in f["dns"]["answer_ips"] for f in flows)
    assert any(h.get("host") == "canary-web.internal" for f in flows for h in f["http"])
    assert "CANARY-laptop" in str(a.data["names"])
    assert any(":" in ip for ip in a.data["hosts"])  # IPv6 seen


def test_worker_output_itself_has_no_secret_values(all_analysis):
    """Defence in depth: the parse worker never even extracts paths, UAs, users or creds."""
    raw = json.dumps(all_analysis.data)
    for s in ("-basic", "-token", "-UA", "-cookie", "-ftppass", "-ftpuser", "-popuser",
              "-poppass", "-imap", "-smtp", "-telnet", "-snmp"):
        assert gf.CANARY + s not in raw, s
    for s in ("canary@example.com", "/login", "ignore previous", "canaryuser", "admin"):
        assert s not in raw, s
