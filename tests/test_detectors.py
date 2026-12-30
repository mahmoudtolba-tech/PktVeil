"""T046 §5 must-pass 6: each detector fires on its fixture and stays quiet on benign traffic."""
import gen_fixtures as gf
import pytest

from pktveil.analysis import analyze

EXPECT = {
    "scan": {"port_scan"}, "sweep": {"host_sweep", "ping_sweep"}, "arp_spoof": {"arp_spoof"},
    "dns_tunnel": {"dns_tunnel"}, "beacon": {"beacon"}, "tls": {"old_tls"},
    "cleartext": {"cleartext_credentials", "plaintext_protocol"},
}


@pytest.mark.parametrize("scenario", sorted(EXPECT))
def test_detector_fires(pcaps, scenario):
    kinds = {f["kind"] for f in analyze(str(pcaps[scenario])).data["findings"]}
    assert EXPECT[scenario] <= kinds, kinds


def test_benign_is_quiet(pcaps):
    assert analyze(str(pcaps["benign"])).data["findings"] == []


def test_old_v2_false_positive_is_gone(tmp_path):
    """v2.0 flagged a host that sent many packets to ONE port while others hit many ports."""
    c = gf.Cap()
    for i in range(60):
        s = f"10.1.0.{i + 1}"
        c.put(gf.eth(s, "10.0.0.5") / gf.IP(src=s, dst="10.0.0.5") /
              gf.TCP(sport=2000 + i, dport=1000 + i, flags="S"))
    for _ in range(101):
        c.put(gf.eth("10.2.0.1", "10.0.0.5") / gf.IP(src="10.2.0.1", dst="10.0.0.5") /
              gf.TCP(sport=3000, dport=443, flags="S"))
    kinds = {f["kind"] for f in analyze(str(c.write(tmp_path / "fp.pcap"))).data["findings"]}
    assert "port_scan" not in kinds


def test_jittery_connections_are_not_beacons(tmp_path):
    import random

    rnd = random.Random(3)
    c = gf.Cap()
    t = gf.T0
    for i in range(12):
        t += rnd.uniform(5, 120)
        c.at(t, gf.eth("10.0.0.10", "203.0.113.5") / gf.IP(src="10.0.0.10", dst="203.0.113.5") /
             gf.TCP(sport=51000 + i, dport=443, flags="S"))
    kinds = {f["kind"] for f in analyze(str(c.write(tmp_path / "j.pcap"))).data["findings"]}
    assert "beacon" not in kinds


def test_timestamps_are_packet_times(pcaps):
    m = analyze(str(pcaps["scan"])).data["meta"]
    assert gf.T0 < m["first"] < gf.T0 + 10
