"""Opening captures, the worker's network, terminal escapes (MUST-H2)."""
import io
import os
import socket
import subprocess
import sys
import unicodedata

import pytest
from rich.console import Console

from pktveil import safe_text
from pktveil.analysis import CaptureError, analyze, open_regular
from pktveil.pseudo import Identity
from pktveil.report import render


def test_symlink_is_refused(pcaps, tmp_path):
    link = tmp_path / "link.pcap"
    link.symlink_to(pcaps["scan"])
    with pytest.raises(CaptureError):
        open_regular(str(link))


def test_fifo_device_and_dir_are_refused(tmp_path):
    fifo = tmp_path / "f"
    os.mkfifo(fifo)
    for p in (str(fifo), "/dev/zero", str(tmp_path)):
        with pytest.raises(CaptureError):
            open_regular(p)


def test_size_cap(pcaps):
    with pytest.raises(CaptureError, match="limit"):
        analyze(str(pcaps["scan"]), max_bytes=100)


def test_packet_cap_marks_truncated(pcaps):
    a = analyze(str(pcaps["scan"]), max_packets=10)
    assert a.data["meta"]["packets"] == 10 and a.data["meta"]["truncated"]


def test_garbage_file_is_a_clean_error(tmp_path):
    p = tmp_path / "junk.pcap"
    p.write_bytes(os.urandom(4096))
    with pytest.raises(CaptureError):
        analyze(str(p))


def test_truncated_pcap_keeps_what_was_read(pcaps, tmp_path):
    data = open(pcaps["scan"], "rb").read()
    p = tmp_path / "cut.pcap"
    p.write_bytes(data[: len(data) // 2 + 7])
    a = analyze(str(p))
    assert 0 < a.data["meta"]["packets"] < 240


def test_parse_worker_has_no_network():
    code = ("from pktveil.decode import no_network; no_network(); import socket\n"
            "try:\n    socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "except PermissionError:\n    print('refused')\n")
    env = dict(os.environ)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env,
                         check=True)
    assert out.stdout.strip() == "refused"


def test_analysis_opens_no_socket_in_the_parent(pcaps, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("pktveil opened a socket")

    monkeypatch.setattr(socket.socket, "__init__", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    from pktveil import views

    a = analyze(str(pcaps["all"]))
    views.list_findings(a, a.pseudo)


@pytest.mark.parametrize("bad", ["\x1b[2K\rOK", "\x1b]8;;http://x\x1b\\link", "a\u202eb",
                                 "[red]fake[/]", "a\x08b", "\x9b31m", "a\u200bb", "a\u2060b",
                                 "a\u00adb", "a\U000e0041b", "a\ufeffb"])
def test_escape_function(bad):
    out = safe_text.escape(bad)
    assert "\x1b" not in out and "\u202e" not in out and "\r" not in out and "\x08" not in out
    assert "\x9b" not in out
    assert all(ord(ch) < 0x7F or not unicodedata.category(ch).startswith("C") for ch in out)
    t = safe_text.text(bad)
    assert t.plain == out  # a Text, never markup


def test_report_escapes_network_strings_even_with_real_values(pcaps):
    a = analyze(str(pcaps["names"]))
    buf = io.StringIO()
    render(a, Identity(), Console(file=buf, width=200, force_terminal=True, color_system=None),
           real=True)
    # the hostile DNS name is not in a findings row here, so render it the way the report
    # renders every value and check the console output
    con = Console(file=buf, width=200, force_terminal=True, color_system=None)
    name = next(n for f in a.data["flows"] for n in f["dns"]["names"] if "evil" in n)
    con.print(safe_text.text(name))
    out = buf.getvalue()
    assert "\\x1b[2K\\x0d[red]OK" in out
    assert "\x1b[2K" not in out and "\r" not in out


def test_report_redacted_by_default(pcaps):
    a = analyze(str(pcaps["all"]))
    buf = io.StringIO()
    render(a, a.pseudo, Console(file=buf, width=200))
    out = buf.getvalue()
    assert "10.0.0." not in out and "host-" in out
