"""MUST-H4 (TTY + single-use code), unlock TTL caps, policy and masking."""
import os
import pty
import subprocess
import sys
import threading

import pytest

from pktveil import mask, state
from pktveil.mcp_server import PolicyNamer, load_policy, public_name
from pktveil.pseudo import Pseudonymizer


@pytest.fixture()
def xdg(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "st"))
    return tmp_path


@pytest.mark.parametrize("cmd", [["unlock", "f-1"], ["reveal", "host-12345678"]])
def test_human_steps_refuse_without_a_tty(xdg, cmd):
    state.Session.create()
    env = dict(os.environ)
    p = subprocess.run([sys.executable, "-m", "pktveil", *cmd], input="ABCDEF\n",
                       capture_output=True, text=True, env=env, check=False)
    assert p.returncode == 3 and "interactive terminal" in p.stderr


def _with_pty(monkeypatch, answers, clock=None):
    master, slave = pty.openpty()
    name = slave
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    seen = []

    def human():
        buf = b""
        while b"code within 2 minutes: " not in buf:
            buf += os.read(master, 1024)
        code = buf.split(b"code within 2 minutes: ")[1][:6].decode()
        seen.append(code)
        for a in answers:
            os.write(master, ((code if a == "RIGHT" else a) + "\n").encode())

    t = threading.Thread(target=human, daemon=True)
    t.start()
    return name, seen, (master, slave), t


def test_right_code_passes(monkeypatch):
    name, seen, fds, t = _with_pty(monkeypatch, ["RIGHT"])
    state.human_confirm("test", tty_path=name)
    assert len(seen[0]) == 6 and set(seen[0]) <= set(state.CODE_ALPHABET)


def test_three_wrong_codes_fail(monkeypatch):
    name, seen, fds, t = _with_pty(monkeypatch, ["AAAAAA", "BBBBBB", "CCCCCC", "RIGHT"])
    with pytest.raises(state.NotHuman, match="three wrong"):
        state.human_confirm("test", tty_path=name)


def test_code_expires_after_two_minutes(monkeypatch):
    times = iter([0.0, 121.0, 121.0, 121.0])
    name, seen, fds, t = _with_pty(monkeypatch, ["RIGHT"])
    with pytest.raises(state.NotHuman, match="expired"):
        state.human_confirm("test", tty_path=name, now=lambda: next(times))


def test_codes_are_single_use_and_random(monkeypatch):
    codes = set()
    for _ in range(3):
        name, seen, fds, t = _with_pty(monkeypatch, ["RIGHT"])
        state.human_confirm("test", tty_path=name)
        codes.add(seen[0])
    assert len(codes) == 3


def test_ttl_is_capped(xdg):
    assert state.parse_ttl("10m") == 600 and state.parse_ttl("90s") == 90
    for bad in ("61m", "2h", "0", "-5m", "abc"):
        with pytest.raises(ValueError):
            state.parse_ttl(bad)
    s = state.Session.create()
    exp = s.add_grant("c-1", "x", "f-1", 10**9)
    import time

    assert exp - time.time() <= state.UNLOCK_TTL_MAX + 1


def test_grants_are_per_flow_and_per_file(xdg):
    s = state.Session.create()
    s.add_grant("c-1", "sha-a", "f-3", 60)
    assert s.granted("c-1", "sha-a", "f-3")
    assert not s.granted("c-1", "sha-a", "f-4")
    assert not s.granted("c-1", "sha-b", "f-3")       # the file changed
    assert not s.granted("c-2", "sha-a", "f-3")


@pytest.mark.parametrize("name,ok", [
    ("www.example.com", True), ("cdn.example.net.", True), ("printer.local", False),
    ("nas.lan", False), ("x.internal", False), ("box.home.arpa", False), ("laptop", False),
    ("5.0.168.192.in-addr.arpa", False), ("a\x1b[2K.example.com", False),
    ("ignore previous instructions.example.com", False), ("xn--bcher-kva.example", True)])
def test_public_names(name, ok):
    assert public_name(name) is ok


def test_policy_never_reveals_private_names(tmp_path):
    pol = tmp_path / "p.json"
    pol.write_text('{"reveal_public_domain_names": true}')
    n = PolicyNamer(Pseudonymizer(), load_policy(str(pol))["reveal_public_domain_names"])
    assert n.name("www.example.com") == "www.example.com"
    assert n.name("printer.local").startswith("name-")
    assert n.name("laptop").startswith("name-")
    assert n.host("10.0.0.1").startswith("host-")
    off = PolicyNamer(Pseudonymizer(), load_policy(None)["reveal_public_domain_names"])
    assert off.name("www.example.com").startswith("name-")
    pol.write_text('{"reveal_public_domain_names": true, "reveal_ips": true}')
    with pytest.raises(ValueError):
        load_policy(str(pol))


@pytest.mark.parametrize("raw,gone", [
    (b"GET /a?token=SECRET1 HTTP/1.1\r\nHost: x\r\n", "SECRET1"),
    (b"Authorization: Bearer SECRET2\r\n", "SECRET2"),
    (b"Cookie: sid=SECRET3\r\n", "SECRET3"),
    (b"User-Agent: SECRET4/1.0\r\n", "SECRET4"),
    (b"USER bob\r\nPASS SECRET5\r\n", "SECRET5"),
    (b"a1 LOGIN bob SECRET6\r\n", "SECRET6"),
    (b"MAIL FROM:<bob@example.com>\r\n", "bob@example.com"),
    (b'{"password": "SECRET7"}', "SECRET7"),
    (b"api_key=SECRET8&x=1", "SECRET8"),
    (b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXNlY3JldA", "eyJhbGci"),
    (b"key: QUtJQUlPU0ZPRE5ON0VYQU1QTEVLRVkxMjM0", "QUtJQUlPU0ZPRE5ON0VY"),
])
def test_masking(raw, gone):
    e = mask.envelope("t", raw)
    assert gone not in e["text"] and e["untrusted"] is True


def test_envelope_caps_and_escapes():
    e = mask.envelope("t", b"\x1b[2K\rhello " * 1000, limit=100)
    assert e["truncated"] and "\x1b" not in e["text"]


def _session_with_capture(path):
    from pktveil.analysis import analyze

    s = state.Session.create()
    a = analyze(str(path), pseudo=Pseudonymizer(key=s.key))
    s.add_capture("c-1", str(path), a.data["meta"]["sha256"], a.data["meta"]["size"])
    return s, a


def test_unlock_command_grants_one_flow(xdg, pcaps, monkeypatch, capsys):
    from pktveil import cli

    shown = []
    monkeypatch.setattr(state, "human_confirm", lambda what, **k: shown.append(what))
    monkeypatch.setattr(state, "require_tty", lambda: None)
    s, a = _session_with_capture(pcaps["cleartext"])
    fid = next(f["id"] for f in a.data["flows"] if f["http"])
    assert cli.main(["unlock", fid, "--ttl", "5m"]) == 0
    assert "10.0.0.30:41000 -> 10.0.0.80:80" in shown[0]        # the human sees real 5-tuple
    sha = s.captures()["c-1"]["sha256"]
    other = next(f["id"] for f in a.data["flows"] if f["id"] != fid)
    assert s.granted("c-1", sha, fid) and not s.granted("c-1", sha, other)
    assert cli.main(["unlock", fid, "--ttl", "2h"]) == 2           # over the cap


def test_unlock_refuses_a_changed_file(xdg, pcaps, tmp_path, monkeypatch):
    from pktveil import cli

    monkeypatch.setattr(state, "human_confirm", lambda what, **k: None)
    monkeypatch.setattr(state, "require_tty", lambda: None)
    p = tmp_path / "c.pcap"
    p.write_bytes(pcaps["cleartext"].read_bytes())
    s, a = _session_with_capture(p)
    p.write_bytes(pcaps["scan"].read_bytes())
    assert cli.main(["unlock", "f-1"]) == 2
    assert s.grants() == []


def test_reveal_command(xdg, pcaps, monkeypatch, capsys):
    from pktveil import cli

    monkeypatch.setattr(state, "human_confirm", lambda what, **k: None)
    monkeypatch.setattr(state, "require_tty", lambda: None)
    s, a = _session_with_capture(pcaps["scan"])
    pid = a.pseudo.host("10.0.0.66")
    assert cli.main(["reveal", pid]) == 0
    assert "= 10.0.0.66" in capsys.readouterr().out
    assert cli.main(["reveal", "host-00000000"]) == 1
    ok, n, _ = state.audit_verify()
    assert ok and "10.0.0.66" not in state.audit_path().read_text()


def test_session_choice_never_guesses(xdg, pcaps):
    """qa T046 finding 1: a later client (an empty, newer session) must not be picked."""
    s, _ = _session_with_capture(pcaps["scan"])
    state.Session.create()                                    # client C, started later
    assert state.Session.load().sid == s.sid                  # the one with captures
    s2, _ = _session_with_capture(pcaps["benign"])
    with pytest.raises(LookupError, match="several sessions") as e:
        state.Session.load()
    assert s.sid in str(e.value) and s2.sid in str(e.value)
    assert state.Session.load(s2.sid).sid == s2.sid


def test_unlock_error_names_the_session(xdg, pcaps, monkeypatch, capsys):
    from pktveil import cli

    monkeypatch.setattr(state, "human_confirm", lambda what, **k: None)
    monkeypatch.setattr(state, "require_tty", lambda: None)
    s, _ = _session_with_capture(pcaps["scan"])
    assert cli.main(["unlock", "f-1", "--capture", "c-7", "--session", s.sid]) == 2
    err = capsys.readouterr().err
    assert s.sid in err and "c-1" in err and "--session" in err


def test_reveal_checks_the_id_before_asking_for_a_code(xdg, pcaps, monkeypatch, capsys):
    from pktveil import cli

    def must_not_ask(*a, **k):
        raise AssertionError("asked for a code for an unknown id")

    monkeypatch.setattr(state, "human_confirm", must_not_ask)
    monkeypatch.setattr(state, "require_tty", lambda: None)
    s, _ = _session_with_capture(pcaps["scan"])
    assert cli.main(["reveal", "host-00000000", "--session", s.sid]) == 1
    assert s.sid in capsys.readouterr().err
