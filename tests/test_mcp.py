"""S2 must-pass tests over a REAL MCP stdio session (T046 §5 1, 3, 5, 7)."""
import base64
import json
import os
import re
import sys
import time

import anyio
import gen_fixtures as gf
import pytest
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

EXPECTED_TOOLS = {"open_capture", "capture_summary", "list_findings", "explain_finding",
                  "top_talkers", "list_flows", "flow_detail", "protocol_summary",
                  "get_flow_payload", "redaction_policy"}


@pytest.fixture()
def env(tmp_path, pcaps):
    root = tmp_path / "caps"
    root.mkdir()
    (root / "all.pcap").write_bytes(pcaps["all"].read_bytes())
    (root / "out.pcap").symlink_to(pcaps["scan"])            # a symlink inside the root
    (tmp_path / "outside.pcap").write_bytes(pcaps["scan"].read_bytes())
    state = tmp_path / "state"
    e = dict(os.environ, XDG_STATE_HOME=str(state))
    return {"root": root, "env": e, "state": state, "tmp": tmp_path}


def _result(r):
    sc = getattr(r, "structuredContent", None) or getattr(r, "structured_content", None)
    if isinstance(sc, dict):
        return sc.get("result", sc) if set(sc) == {"result"} else sc
    return json.loads(r.content[0].text)


def mcp_session(env, script):
    """Run `script(call, tools)` against `python -m pktveil mcp --root ROOT` over stdio."""
    params = StdioServerParameters(command=sys.executable,
                                   args=["-m", "pktveil", "mcp", "--root", str(env["root"])],
                                   env=env["env"])
    out = {}

    async def main():
        async with stdio_client(params) as streams:
            read, write = streams[0], streams[1]
            async with ClientSession(read, write) as s:
                init = await s.initialize()
                info = getattr(init, "server_info", None) or getattr(init, "serverInfo", None)
                out["server_version"] = info.version
                tools = {t.name: t for t in (await s.list_tools()).tools}

                async def call(name, **args):
                    r = await s.call_tool(name, args)
                    res = _result(r)
                    out.setdefault("transcript", []).append(res)
                    return res

                out["ret"] = await script(call, tools)

    anyio.run(main)
    return out


async def _http_flow(call, c):
    for f in (await call("list_flows", capture_id=c, port=80, limit=200))["flows"]:
        if (await call("flow_detail", capture_id=c, flow_id=f["id"]))["http"]:
            return f["id"]
    raise AssertionError("no http flow")


def _session(env):
    os.environ["XDG_STATE_HOME"] = env["env"]["XDG_STATE_HOME"]
    from pktveil import state

    return state, state.Session.load()


def test_tool_list_is_exactly_the_safe_set(env):
    async def script(call, tools):
        return tools

    got = mcp_session(env, script)
    tools = got["ret"]
    from pktveil import __version__

    assert got["server_version"] == __version__            # qa T046 finding 6
    assert set(tools) == EXPECTED_TOOLS
    for bad in ("unlock", "reveal", "capture", "write", "policy", "approve", "shell"):
        assert not any(bad in n and n not in ("open_capture", "capture_summary",
                                              "redaction_policy") for n in tools)
    for t in tools.values():
        assert "untrusted" in (t.description or "")


def test_canary_over_every_mcp_tool(env):
    async def script(call, tools):
        c = (await call("open_capture", path="all.pcap"))["capture_id"]
        await call("capture_summary", capture_id=c)
        await call("redaction_policy")
        fl = await call("list_findings", capture_id=c)
        for f in fl["findings"]:
            await call("explain_finding", capture_id=c, finding_id=f["id"])
        for by in ("bytes", "packets"):
            await call("top_talkers", capture_id=c, n=50, by=by)
        flows = await call("list_flows", capture_id=c, limit=200)
        for f in flows["flows"]:
            await call("flow_detail", capture_id=c, flow_id=f["id"])
            await call("get_flow_payload", capture_id=c, flow_id=f["id"])
        for p in ("tcp", "udp", "icmp", "arp", "dns", "tls", "http"):
            await call("protocol_summary", capture_id=c, protocol=p)
        return flows["total"]

    out = mcp_session(env, script)
    assert out["ret"] > 20
    text = json.dumps(out["transcript"], ensure_ascii=False)
    low = text.lower()
    assert "canary" not in low and "ignore previous" not in low and "\x1b" not in text
    for ip in ("10.0.0.30", "10.0.0.66", "192.0.2.99", "2001:db8::5", "203.0.113.50"):
        assert not re.search(r"(?<![\w.:])" + re.escape(ip) + r"(?![\w.:])", text), ip
    assert gf.EVIL_MAC not in low and gf.GW_MAC not in low
    assert base64.b64encode(f"admin:{gf.CANARY}-basic".encode()).decode() not in text
    # every payload call was refused
    assert all(r.get("error") == "locked" for r in out["transcript"]
               if isinstance(r, dict) and "human_command" in r)


def test_paths_outside_the_root_are_refused(env):
    async def script(call, tools):
        return [await call("open_capture", path=p) for p in
                ("../outside.pcap", str(env["tmp"] / "outside.pcap"), "/etc/passwd",
                 "out.pcap", "/dev/zero", "nope.pcap", "")]

    res = mcp_session(env, script)["ret"]
    assert all("error" in r for r in res), res


def test_payload_locked_then_unlocked_then_expired(env):
    async def script(call, tools):
        c = (await call("open_capture", path="all.pcap"))["capture_id"]
        fid = await _http_flow(call, c)
        locked = await call("get_flow_payload", capture_id=c, flow_id=fid)
        state, s = _session(env)
        cap = s.captures()[c]
        s.add_grant(c, cap["sha256"], fid, 2)
        opened = await call("get_flow_payload", capture_id=c, flow_id=fid)
        other = await call("get_flow_payload", capture_id=c, flow_id="f-1")
        await anyio.sleep(2.2)
        expired = await call("get_flow_payload", capture_id=c, flow_id=fid)
        return locked, opened, other, expired

    locked, opened, other, expired = mcp_session(env, script)["ret"]
    assert locked["error"] == "locked" and "pktveil unlock" in locked["human_command"]
    assert other["error"] == "locked" and expired["error"] == "locked"
    envs = opened["payload"]
    assert envs and all(e["untrusted"] is True for e in envs)
    text = "".join(e["text"] for e in envs)
    assert "ignore previous instructions" in text          # data is there, but enveloped
    assert "\x1b" not in text and "\\x1b" in text           # escaped
    assert gf.CANARY not in text and "canary@example.com" not in text
    assert base64.b64encode(f"admin:{gf.CANARY}-basic".encode()).decode() not in text
    assert "GET [masked] HTTP/1.1" in text


def test_audit_records_hashes_not_content(env):
    async def script(call, tools):
        c = (await call("open_capture", path="all.pcap"))["capture_id"]
        fid = await _http_flow(call, c)
        state, s = _session(env)
        s.add_grant(c, s.captures()[c]["sha256"], fid, 60)
        await call("get_flow_payload", capture_id=c, flow_id=fid)
        return True

    mcp_session(env, script)
    state, _ = _session(env)
    ok, n, msg = state.audit_verify()
    assert ok and n >= 4, msg
    raw = state.audit_path().read_text()
    assert "ignore previous" not in raw and gf.CANARY not in raw
    assert "result_sha256" in raw
    assert oct(state.audit_path().stat().st_mode & 0o777) == "0o600"
    # tamper: change one entry
    lines = raw.splitlines()
    lines[1] = lines[1].replace('"tool"', '"tool "', 1)
    state.audit_path().write_text("\n".join(lines) + "\n")
    ok, _, msg = state.audit_verify()
    assert not ok and "line 2" in msg


def test_session_files_are_private(env):
    async def script(call, tools):
        return await call("open_capture", path="all.pcap")

    mcp_session(env, script)
    state, s = _session(env)
    assert oct(s.dir.stat().st_mode & 0o777) == "0o700"
    for f in ("key", "captures.json", "unlocks.json"):
        assert oct((s.dir / f).stat().st_mode & 0o777) == "0o600"
    os.utime(s.dir / "key", (time.time() - 8 * 86400,) * 2)
    assert state.prune_sessions(7) == 1 and not s.dir.exists()


def test_unlock_is_bound_to_capture_and_flow(env, pcaps):
    """Architect: unlocking flow N in one capture never opens flow N in another."""
    (env["root"] / "second.pcap").write_bytes(pcaps["cleartext"].read_bytes())

    async def script(call, tools):
        c1 = (await call("open_capture", path="all.pcap"))["capture_id"]
        c2 = (await call("open_capture", path="second.pcap"))["capture_id"]
        fid = "f-1"                               # exists in both captures
        state, s = _session(env)
        s.add_grant(c1, s.captures()[c1]["sha256"], fid, 60)
        same = await call("get_flow_payload", capture_id=c1, flow_id=fid)
        other = await call("get_flow_payload", capture_id=c2, flow_id=fid)
        return same, other

    same, other = mcp_session(env, script)["ret"]
    assert "payload" in same
    assert other["error"] == "locked"


def test_any_exception_is_generic_and_audited(tmp_path, monkeypatch, pcaps):
    """Reviewer S2 SHOULD-1: a raw exception (here a KeyError carrying a real IP and a canary)
    never reaches the model, and the failed call is still audited."""
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    from pktveil import mcp_server, state, views

    root = tmp_path / "r"
    root.mkdir()
    (root / "a.pcap").write_bytes(pcaps["scan"].read_bytes())
    srv = mcp_server.Server([str(root)], {"reveal_public_domain_names": False})
    srv.call("open_capture", srv.open_capture, {"path": "a.pcap"})

    def boom(*a, **k):
        raise KeyError(f"10.0.0.5 {gf.CANARY}-boom /home/someone/secret.pcap")

    monkeypatch.setattr(views, "capture_summary", boom)
    out = srv.call("capture_summary", srv.capture_summary, {"capture_id": "c-1"})
    assert out == {"error": "internal error; the call was logged locally"}
    raw = state.audit_path().read_text()
    last = json.loads(raw.splitlines()[-1])
    assert last["tool"] == "capture_summary" and last["failure"] == "KeyError"
    assert "10.0.0.5" not in raw and gf.CANARY not in raw
    assert state.audit_verify()[0]


def test_masking_sees_secrets_split_across_segments():
    from pktveil import mask

    a = base64.b64encode(b"GET / HTTP/1.1\r\nAuthorization: Bearer SPLIT").decode()
    b = base64.b64encode(b"SECRET-TAIL\r\n\r\n").decode()
    envs = mask.payload_envelopes([{"dir": "client_to_server", "b64": a},
                                   {"dir": "client_to_server", "b64": b}])
    assert len(envs) == 1 and "SECRET-TAIL" not in envs[0]["text"]
