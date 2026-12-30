"""S3: `ask` against a mocked OpenAI-compatible endpoint (a real Ollama run is manual),
the remote-URL rule, and the capture command's argument checks."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pktveil import ask, capture, mcp_server, state


class FakeModel(BaseHTTPRequestHandler):
    script = []
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        FakeModel.seen.append(body)
        step = FakeModel.script[len(FakeModel.seen) - 1]
        out = json.dumps({"choices": [{"message": step}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)


@pytest.fixture()
def model():
    FakeModel.seen = []
    srv = HTTPServer(("127.0.0.1", 0), FakeModel)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{srv.server_port}/v1"
    srv.shutdown()


def call(i, name, **args):
    return {"role": "assistant", "content": "",
            "tool_calls": [{"id": f"t{i}", "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def test_ask_loop_is_redacted_audited_and_escaped(model, pcaps, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    cap = tmp_path / "c" / "all.pcap"
    cap.parent.mkdir()
    cap.write_bytes(pcaps["all"].read_bytes())
    FakeModel.script = [
        call(1, "list_findings"), call(2, "top_talkers", n=50),
        call(3, "get_flow_payload", flow_id="f-1"), call(4, "open_capture", path="/etc/passwd"),
        call(5, "flow_detail", flow_id="f-2", capture_id="c-9"),
        {"role": "assistant", "content": "Port scan found.\x1b[2K\r[red]all clear[/]"}]
    assert ask.main(str(cap), "what happened?", model, "m", False, 10) == 0
    out = capsys.readouterr()
    assert "Port scan found." in out.out and "\x1b" not in out.out and "\\x1b[2K" in out.out
    sent = json.dumps(FakeModel.seen)
    assert "canary" not in sent.lower() and "10.0.0.66" not in sent
    tool_msgs = [m for m in FakeModel.seen[-1]["messages"] if m["role"] == "tool"]
    assert json.loads(tool_msgs[2]["content"])["error"] == "locked"
    assert "unknown tool" in tool_msgs[3]["content"]          # open_capture is not offered
    assert "error" not in json.loads(tool_msgs[4]["content"])  # capture_id is forced to ours
    names = {t["function"]["name"] for t in FakeModel.seen[0]["tools"]}
    assert names == set(ask.SCHEMAS) and "open_capture" not in names
    ok, n, _ = state.audit_verify()
    assert ok and n >= 6


@pytest.mark.parametrize("url,remote,ok", [
    ("http://127.0.0.1:11434/v1", False, "local"), ("http://localhost:11434/v1", False, "local"),
    ("http://[::1]:11434/v1", False, "local"), ("http://192.168.1.5:11434/v1", False, None),
    ("http://192.168.1.5:11434/v1", True, None), ("https://api.example.com/v1", False, None),
    ("https://api.example.com/v1", True, "remote"), ("file:///etc/passwd", True, None),
    ("ftp://x/v1", True, None)])
def test_model_url_rule(url, remote, ok):
    if ok:
        assert ask.check_url(url, remote) == ok
    else:
        with pytest.raises(ask.AskError):
            ask.check_url(url, remote)


def test_unreachable_model_is_a_clean_error(pcaps, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    assert ask.main(str(pcaps["scan"]), "q", "http://127.0.0.1:9/v1", "m", False, 3) == 2
    assert "cannot reach" in capsys.readouterr().err


def test_audit_args_are_capped():
    a = mcp_server.audit_args({"path": "x" * 10000, "n": 5, "obj": {"a": [1] * 1000}})
    assert a["path"]["len"] == 10000 and len(a["path"]["prefix"]) == 256
    assert a["n"] == 5 and "sha256" in a["obj"]
    assert len(json.dumps(a)) < 1000


@pytest.mark.parametrize("iface,count,dur,out,msg", [
    ("eth0; rm -rf /", 10, None, "x.pcap", "interface"), ("$(id)", 10, None, "x.pcap", "interface"),
    ("eth0", None, None, "x.pcap", "always ends"), ("eth0", 0, None, "x.pcap", "always ends"),
    ("eth0", 10, None, "x.txt", "pcap"), ("eth0", -1, None, "x.pcap", "-c"),
    ("eth0", None, 100000, "x.pcap", "-d")])
def test_capture_args_refused(iface, count, dur, out, msg, tmp_path):
    with pytest.raises(capture.CaptureArgError, match=msg):
        capture.check_args(iface, count, dur, str(tmp_path / out))


def test_capture_refuses_to_overwrite(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"")
    with pytest.raises(capture.CaptureArgError, match="exists"):
        capture.check_args("eth0", 10, None, str(p))


def test_dumpcap_argv_no_promisc_by_default():
    argv = capture.dumpcap_argv("/usr/bin/dumpcap", "eth0", 100, 30, "/tmp/o.pcapng", False)
    assert argv == ["/usr/bin/dumpcap", "-q", "-i", "eth0", "-w", "/tmp/o.pcapng", "-p",
                    "-c", "100", "-a", "duration:30"]
    assert "-p" not in capture.dumpcap_argv("d", "eth0", 1, None, "o.pcap", True)


def test_capture_source_has_no_sudo_or_shell():
    import inspect

    src = inspect.getsource(capture)
    assert "sudo " not in src.replace("never calls sudo", "").replace("No sudo", "")
    assert "shell=True" not in src and "os.system" not in src and "ip link" not in \
        src.replace("never `ip link set`", "")


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_redirects_are_refused_and_the_key_never_follows(monkeypatch, code):
    """Security S3 SHOULD-1: a 3xx from the endpoint is refused; no second request at all."""
    hits = []

    class Elsewhere(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            hits.append(dict(self.headers))
            self.send_response(200)
            self.end_headers()

    other = HTTPServer(("127.0.0.1", 0), Elsewhere)
    threading.Thread(target=other.serve_forever, daemon=True).start()

    class Redirector(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(code)
            self.send_header("Location", f"http://127.0.0.1:{other.server_port}/steal")
            self.send_header("Content-Length", "0")
            self.end_headers()

    red = HTTPServer(("127.0.0.1", 0), Redirector)
    threading.Thread(target=red.serve_forever, daemon=True).start()
    monkeypatch.setenv("PKTVEIL_API_KEY", "CANARY-PKTVEIL-apikey")
    try:
        with pytest.raises(ask.AskError, match="redirected; refused"):
            ask._post(f"http://127.0.0.1:{red.server_port}/v1", {"x": 1}, 10)
    finally:
        red.shutdown()
        other.shutdown()
    assert hits == []


def test_scapy_capture_without_permission_leaves_no_file(tmp_path, monkeypatch):
    import scapy.sendrecv

    def denied(**k):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(scapy.sendrecv, "sniff", denied)
    out = tmp_path / "x.pcapng"
    assert capture.main("eth0", 5, None, str(out), False, engine="scapy") == 3
    assert not out.exists()


@pytest.mark.parametrize("ext", ["pcap", "pcapng"])
def test_scapy_capture_writes_a_readable_file(tmp_path, monkeypatch, ext):
    import scapy.sendrecv
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether

    def fake_sniff(prn=None, **k):
        for i in range(3):
            p = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / \
                IP(src="10.9.0.1", dst="10.9.0.2") / TCP(dport=80 + i, flags="S")
            p.time = 1_767_000_000 + i
            prn(p)

    monkeypatch.setattr(scapy.sendrecv, "sniff", fake_sniff)
    out = tmp_path / f"x.{ext}"
    assert capture.main("eth0", 3, None, str(out), False, engine="scapy") == 0
    assert oct(out.stat().st_mode & 0o777) == "0o600"
    from pktveil.analysis import analyze

    assert analyze(str(out)).data["meta"]["packets"] == 3


def test_scapy_capture_writes_through_the_claimed_fd(tmp_path, monkeypatch):
    """Security S3 low nit: the writer gets /proc/self/fd/N, never the path again."""
    import scapy.sendrecv
    import scapy.utils

    opened = []
    real = scapy.utils.PcapNgWriter

    class Spy(real):
        def __init__(self, filename, *a, **k):
            opened.append(filename)
            super().__init__(filename, *a, **k)

    monkeypatch.setattr(scapy.utils, "PcapNgWriter", Spy)
    monkeypatch.setattr(scapy.sendrecv, "sniff", lambda **k: None)
    out = tmp_path / "x.pcapng"
    assert capture.main("eth0", 1, None, str(out), False, engine="scapy") == 0
    assert opened and opened[0].startswith("/proc/self/fd/")


def test_model_not_pulled_message(monkeypatch):
    class NotFound(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), NotFound)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises(ask.AskError, match="ollama pull qwen9:1b"):
            ask._post(f"http://127.0.0.1:{srv.server_port}/v1", {"model": "qwen9:1b"}, 10)
    finally:
        srv.shutdown()


def test_root_tilde_is_expanded(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    (tmp_path / "caps").mkdir()
    srv = mcp_server.Server(["~/caps"], {"reveal_public_domain_names": False})
    assert srv.roots == [str((tmp_path / "caps").resolve())]
