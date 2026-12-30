import json
import re

import pytest

from pktveil import views
from pktveil.analysis import analyze
from pktveil.pseudo import Pseudonymizer, ip_scope


def test_pseudonyms_have_8_hex_and_are_stable_within_a_session():
    p = Pseudonymizer()
    a = p.host("10.0.0.1")
    assert re.fullmatch(r"host-[0-9a-f]{8}", a)
    assert p.host("10.0.0.1") == a and p.reveal(a) == "10.0.0.1"
    assert re.fullmatch(r"mac-[0-9a-f]{8}", p.mac("AA:bb:cc:00:00:01"))
    assert p.mac("aa:bb:cc:00:00:01") == p.mac("AA:BB:CC:00:00:01")
    assert p.name("Example.COM.") == p.name("example.com")


def test_pseudonyms_are_unlinkable_across_sessions():
    assert Pseudonymizer().host("10.0.0.1") != Pseudonymizer().host("10.0.0.1")


def test_collision_gets_a_longer_id():
    p = Pseudonymizer(key=b"k" * 32)
    ids = {p.host(f"10.{i // 65536}.{i // 256 % 256}.{i % 256}") for i in range(70000)}
    assert len(ids) == 70000


def test_scopes():
    assert ip_scope("10.1.2.3") == ("v4", "private")
    assert ip_scope("8.8.8.8") == ("v4", "public")
    assert ip_scope("224.0.0.251") == ("v4", "multicast")
    assert ip_scope("fe80::1") == ("v6", "private")


def test_same_ids_across_views(pcaps):
    a = analyze(str(pcaps["scan"]))
    p = a.pseudo
    f = views.list_findings(a, p)["findings"][0]
    ids = {h["id"] for h in f["hosts"]}
    talkers = {t["id"] for t in views.top_talkers(a, p)["talkers"]}
    assert ids <= talkers
    one = next(iter(ids))
    flows = views.list_flows(a, p, host_id=one, limit=200)
    assert flows["total"] == 120


def test_structured_filters_only(all_analysis):
    a = all_analysis
    p = a.pseudo
    for bad in ({"proto": "tcp port 80"}, {"port": "80 or 1=1"}, {"port": 70000}):
        with pytest.raises(views.ViewError):
            views.list_flows(a, p, **bad)
    with pytest.raises(views.ViewError):
        views.protocol_summary(a, p, "tcp and host 1.2.3.4")
    with pytest.raises(views.ViewError):
        views.list_findings(a, p, "critical")
    with pytest.raises(views.ViewError):
        views.flow_detail(a, p, "../etc/passwd")


def test_caps(all_analysis):
    a = all_analysis
    p = a.pseudo
    assert len(views.list_flows(a, p, limit=10**9)["flows"]) <= views.MAX_FLOWS
    assert len(views.top_talkers(a, p, n=10**6)["talkers"]) <= views.MAX_TALKERS
    assert len(views.list_flows(a, p, limit=3)["flows"]) == 3


def test_flow_detail_never_has_a_payload(all_analysis):
    a = all_analysis
    for f in a.data["flows"]:
        d = views.flow_detail(a, a.pseudo, f["id"])
        assert d["payload"].startswith("withheld")
        assert "path" not in json.dumps(d).replace("path_length", "")
