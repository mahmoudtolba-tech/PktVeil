"""`pktveil ask`: a small tool-calling loop against a local model (Ollama's OpenAI-compatible API).

It calls the SAME tool functions as the MCP server, with the same redaction and
the same audit, so no MCP client is needed for the local-model case. The
default endpoint is http://127.0.0.1:11434/v1. A non-loopback endpoint needs
--allow-remote-model AND https, and is printed before anything is sent: the
redacted views then leave this machine.
"""
from __future__ import annotations

import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

from pktveil import mcp_server
from pktveil.safe_text import escape

DEFAULT_URL = "http://127.0.0.1:11434/v1"
DEFAULT_MODEL = "qwen2.5:7b"
MAX_RESPONSE = 4 << 20
MAX_STEPS = 12

_S = {"type": "string"}
_I = {"type": "integer"}
SCHEMAS = {
    "capture_summary": {},
    "list_findings": {"min_severity": {"type": "string",
                                       "enum": ["info", "low", "medium", "high"]}},
    "explain_finding": {"finding_id": _S},
    "top_talkers": {"n": _I, "by": {"type": "string", "enum": ["bytes", "packets"]}},
    "list_flows": {"proto": {"type": "string", "enum": ["tcp", "udp", "icmp"]}, "port": _I,
                   "host": _S, "limit": _I},
    "flow_detail": {"flow_id": _S},
    "protocol_summary": {"protocol": {"type": "string", "enum": list(
        ("tcp", "udp", "icmp", "arp", "dns", "tls", "http"))}},
    "get_flow_payload": {"flow_id": _S},
    "redaction_policy": {},
}
REQUIRED = {"explain_finding": ["finding_id"], "flow_detail": ["flow_id"],
            "protocol_summary": ["protocol"], "get_flow_payload": ["flow_id"]}


class AskError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Security S3 SHOULD-1: never follow a redirect. urllib would re-send the request,
    Authorization header included, to wherever a 3xx points (http, another host)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise AskError("the model endpoint redirected; refused")


def check_url(url: str, allow_remote: bool) -> str:
    """Loopback may be http. Anything else needs the flag and https (security: remote URL)."""
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise AskError("the model URL must be http(s)://host[:port]/...")
    host = u.hostname
    try:
        loop = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loop = False
    if loop:
        return "local"
    if not allow_remote:
        raise AskError(f"{host} is not this machine; pass --allow-remote-model to send the "
                       "redacted views there")
    if u.scheme != "https":
        raise AskError("a remote model URL must use https")
    return "remote"


def tool_specs() -> list:
    desc = dict(mcp_server.TOOLS)
    out = []
    for name, props in SCHEMAS.items():
        out.append({"type": "function", "function": {
            "name": name, "description": desc[name] + " " + mcp_server.UNTRUSTED_NOTE,
            "parameters": {"type": "object", "properties": props,
                           "required": REQUIRED.get(name, [])}}})
    return out


def _post(url: str, body: dict, timeout: int) -> dict:
    data = json.dumps(body).encode()
    req = urllib.request.Request(url.rstrip("/") + "/chat/completions", data=data,  # noqa: S310
                                 headers={"Content-Type": "application/json"}, method="POST")
    key = os.environ.get("PKTVEIL_API_KEY")
    if key:
        req.add_header("Authorization", f"Bearer {key}")
    try:
        # no proxies from the environment: "local" must stay local
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(req, timeout=timeout) as r:
            raw = r.read(MAX_RESPONSE + 1)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise AskError(f"the endpoint answered 404: model {body.get('model')!r} not found "
                           f"(for Ollama: `ollama pull {body.get('model')}`)") from None
        raise AskError(f"the model endpoint answered HTTP {e.code}") from None
    except OSError as e:
        raise AskError(f"cannot reach the model endpoint ({type(e).__name__})") from None
    if len(raw) > MAX_RESPONSE:
        raise AskError("the model response was too large")
    try:
        return json.loads(raw)
    except ValueError:
        raise AskError("the model endpoint did not return JSON") from None


def run(server: mcp_server.Server, capture_id: str, question: str, *, url: str = DEFAULT_URL,
        model: str = DEFAULT_MODEL, max_steps: int = MAX_STEPS, timeout: int = 300,
        log=print) -> str:
    messages = [
        {"role": "system", "content": mcp_server.INSTRUCTIONS +
         f" The capture is already open as capture_id {capture_id}; it is passed for you."},
        {"role": "user", "content": question},
    ]
    tools = tool_specs()
    for _ in range(max_steps):
        resp = _post(url, {"model": model, "messages": messages, "tools": tools,
                           "temperature": 0}, timeout)
        try:
            msg = resp["choices"][0]["message"]
        except (KeyError, IndexError, TypeError):
            raise AskError("unexpected response from the model endpoint") from None
        calls = msg.get("tool_calls") or []
        messages.append({"role": "assistant", "content": msg.get("content") or "",
                         "tool_calls": calls} if calls else
                        {"role": "assistant", "content": msg.get("content") or ""})
        if not calls:
            return msg.get("content") or ""
        for c in calls:
            fn = (c.get("function") or {})
            name = fn.get("name")
            try:
                args = json.loads(fn.get("arguments") or "{}")
                if not isinstance(args, dict):
                    raise ValueError
            except ValueError:
                args = None
            if name not in SCHEMAS or args is None:
                result = {"error": "unknown tool or bad arguments"}
                from pktveil import state

                state.audit("tool", session=server.session.sid,
                            tool=str(name)[:64] if name else None, refused="unknown tool or "
                            "bad arguments")
            else:
                if name != "redaction_policy":
                    args = dict(args, capture_id=capture_id)
                result = server.call(name, getattr(server, name), args)
            log(f"  tool {escape(name, 40)} -> {len(json.dumps(result))} bytes")
            messages.append({"role": "tool", "tool_call_id": c.get("id", ""),
                             "name": name or "", "content": json.dumps(result)})
    return "(stopped: the model used the maximum number of tool steps)"


def main(capture: str, question: str, url: str, model: str, allow_remote: bool,
         max_steps: int) -> int:
    from pktveil.analysis import CaptureError

    try:
        where = check_url(url, allow_remote)
    except AskError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    real = os.path.realpath(os.path.expanduser(capture))
    try:
        server = mcp_server.Server([os.path.dirname(real)],
                                   {"reveal_public_domain_names": False})
        cid = server.call("open_capture", server.open_capture, {"path": real})
    except (ValueError, CaptureError) as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    if "error" in cid:
        print(f"pktveil: {cid['error']}", file=sys.stderr)
        return 2
    print(f"model: {escape(model, 80)} at {escape(url, 200)}"
          + ("  (REMOTE: redacted views leave this machine)" if where == "remote" else ""),
          file=sys.stderr)
    try:
        answer = run(server, cid["capture_id"], question, url=url, model=model,
                     max_steps=max_steps, log=lambda s: print(s, file=sys.stderr))
    except AskError as e:
        print(f"pktveil: {e}", file=sys.stderr)
        return 2
    # the model's text is untrusted on a terminal too (MUST-H2), but keep its newlines
    print("\n".join(escape(line, 4000) for line in answer.splitlines()))
    return 0
