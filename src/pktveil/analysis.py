"""Open a capture safely and run the parse worker on it."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from dataclasses import dataclass, field

from pktveil.pseudo import Pseudonymizer

MAX_BYTES = 1 << 30
MAX_PACKETS = 5_000_000
WORKER_TIMEOUT = 600

# -I: no user site, no PYTHON* env, no cwd on sys.path. The worker gets exactly the
# parent's absolute import path (where pktveil and scapy were already loaded from).
_BOOT = ("import sys, json; sys.path[:] = json.loads(sys.argv.pop(1)); "
         "from pktveil.decode import worker_main; sys.exit(worker_main())")


class CaptureError(Exception):
    """A capture we refuse or cannot read. The message is safe to show."""


def open_regular(path: str, max_bytes: int = MAX_BYTES) -> int:
    """fd of a regular file, opened without following a final symlink (security (2)).

    O_NONBLOCK so a FIFO cannot hang us before the type check; the fstat then
    refuses anything that is not a regular file (FIFO, device, socket, directory).
    """
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(path, flags)
    except OSError as e:
        raise CaptureError(f"cannot open the capture ({e.strerror})") from None
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise CaptureError("not a regular file")
    if st.st_size > max_bytes:
        os.close(fd)
        raise CaptureError(f"the capture is {st.st_size} bytes; the limit is {max_bytes}")
    os.set_blocking(fd, True)
    return fd


@dataclass
class Analysis:
    data: dict
    source: str
    pseudo: Pseudonymizer = field(default_factory=Pseudonymizer)

    @property
    def flows(self) -> dict:
        if not hasattr(self, "_flows"):
            self._flows = {f["id"]: f for f in self.data["flows"]}
        return self._flows

    @property
    def findings(self) -> dict:
        if not hasattr(self, "_findings"):
            self._findings = {f["id"]: f for f in self.data["findings"]}
        return self._findings


def analyze(path: str, *, max_bytes: int = MAX_BYTES, max_packets: int = MAX_PACKETS,
            timeout: int = WORKER_TIMEOUT, options: dict | None = None,
            pseudo: Pseudonymizer | None = None) -> Analysis:
    fd = open_regular(path, max_bytes)
    opts = dict(options or {}, max_packets=max_packets, cpu_seconds=timeout)
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    imp = [pkg_parent] + [p for p in sys.path if p and os.path.isabs(p) and p != pkg_parent]
    try:
        proc = subprocess.run(  # noqa: S603 - fixed argv, our own interpreter and module
            [sys.executable, "-I", "-c", _BOOT, json.dumps(imp), str(fd), json.dumps(opts)],
            pass_fds=(fd,), stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"}, check=False)
    except subprocess.TimeoutExpired:
        raise CaptureError(f"parsing took longer than {timeout} s; stopped") from None
    finally:
        os.close(fd)
    try:
        data = json.loads(proc.stdout or b"{}")
    except ValueError:
        data = {}
    if proc.returncode != 0 or "flows" not in data:
        reason = data.get("error") if isinstance(data, dict) else None
        if not reason and proc.returncode < 0:
            reason = f"the parse worker was stopped by signal {-proc.returncode} (limits)"
        raise CaptureError(reason or "the capture could not be parsed")
    return Analysis(data=data, source=os.path.basename(path), pseudo=pseudo or Pseudonymizer())
