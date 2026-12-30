import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))

import gen_fixtures as gf  # noqa: E402


@pytest.fixture(scope="session")
def pcaps(tmp_path_factory):
    d = tmp_path_factory.mktemp("pcaps")
    out = {n: gf.build(n).write(d / f"{n}.pcap") for n in gf.SCENARIOS}
    out["all"] = gf.everything().write(d / "all.pcap")
    return out


@pytest.fixture(scope="session")
def all_analysis(pcaps):
    from pktveil.analysis import analyze

    return analyze(str(pcaps["all"]))
