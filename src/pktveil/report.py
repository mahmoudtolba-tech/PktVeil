"""The human's terminal report. Every value goes through safe_text (MUST-H2)."""
from __future__ import annotations

from rich import box
from rich.console import Console
from rich.table import Table

from pktveil import views
from pktveil.safe_text import text as T

SEV_STYLE = {"high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}


def _h(h):
    return f"{h['id']} ({h['scope']})"


def render(a, namer, console: Console, min_severity: str = "info", real: bool = False) -> None:
    s = views.capture_summary(a, namer)
    head = Table(box=box.SIMPLE, show_header=False)
    head.add_row(T("capture"), T(a.source))
    head.add_row(T("time"), T(f"{s['start']} .. {s['end']} ({s['duration_s']} s)"))
    head.add_row(T("traffic"), T(f"{s['packets']} packets, {s['bytes']} bytes, "
                                 f"{s['flows']} flows, {s['hosts']} hosts"))
    head.add_row(T("names"), T("REAL values (local only, do not paste into an AI)" if real
                               else "pseudonymised (same ids an AI client would see)"))
    lim = s["limits"]
    if lim["truncated"] or lim["flows_dropped"] or lim["decode_errors"]:
        head.add_row(T("limits", "yellow"), T(str(lim), "yellow"))
    console.print(head)

    pt = Table(title="Protocols", box=box.SIMPLE_HEAD)
    pt.add_column("protocol")
    pt.add_column("packets", justify="right")
    pt.add_column("bytes", justify="right")
    for k, v in list(s["protocols"].items())[:12]:
        pt.add_row(T(k), T(v["packets"]), T(v["bytes"]))
    console.print(pt)

    tt = Table(title="Top talkers (by bytes)", box=box.SIMPLE_HEAD)
    for c in ("host", "sent", "received", "vendor", "names"):
        tt.add_column(c)
    for r in views.top_talkers(a, namer, 10)["talkers"]:
        vend = ", ".join(m["vendor"] for m in r["macs"]) or "-"
        tt.add_row(T(_h(r)), T(r["tx_bytes"]), T(r["rx_bytes"]), T(vend),
                   T(", ".join(r["names"]) or "-"))
    console.print(tt)

    fl = views.list_findings(a, namer, min_severity)
    ft = Table(title=f"Findings ({fl['total']})", box=box.SIMPLE_HEAD)
    for c in ("id", "severity", "finding", "why", "who"):
        ft.add_column(c, overflow="fold")
    for f in fl["findings"]:
        who = ", ".join([_h(h) for h in f["hosts"][:4]] + [m["id"] for m in f["macs"][:4]]
                        + f["names"][:2])
        ft.add_row(T(f["id"]), T(f["severity"], SEV_STYLE.get(f["severity"], "")),
                   T(f["title"]), T(f["why"]), T(who or "-"))
    if not fl["findings"]:
        ft.add_row(T("-"), T("-"), T("no findings at this severity"), T(""), T(""))
    console.print(ft)
