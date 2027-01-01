import json

from pktveil.cli import main


def test_json_output_is_redacted(pcaps, capsys):
    assert main(["analyze", str(pcaps["all"]), "--json"]) == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["summary"]["packets"] > 0 and data["findings"]["total"] > 0
    assert "10.0.0." not in out and "canary" not in out.lower()


def test_missing_file(capsys, tmp_path):
    assert main(["analyze", str(tmp_path / "nope.pcap")]) == 2
    assert "cannot open" in capsys.readouterr().err


def test_human_report_runs(pcaps, capsys):
    assert main(["analyze", str(pcaps["benign"])]) == 0
    assert "no findings" in capsys.readouterr().out
