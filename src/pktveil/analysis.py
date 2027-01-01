"""Open a capture safely and run the parse worker on it."""
from __future__ import annotations

import hashlib
import json
import os
import selectors
import stat
import subprocess
import sys
import time
from dataclasses import dataclass, field

from pktveil.pseudo import Pseudonymizer

MAX_BYTES = 1 << 30
MAX_PACKETS = 5_000_000
WORKER_TIMEOUT = 600
MAX_WORKER_OUTPUT = 512 << 20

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


def _run_worker(fd: int, opts: dict, timeout: int) -> dict:
    pkg_parent = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    imp = [pkg_parent] + [p for p in sys.path if p and os.path.isabs(p) and p != pkg_parent]
    out, rc = _bounded(
        [sys.executable, "-I", "-c", _BOOT, json.dumps(imp), str(fd), json.dumps(opts)],
        fd, timeout)
    try:
        data = json.loads(out or b"{}")
    except ValueError:
        data = {}
    if rc != 0 or not isinstance(data, dict) or "error" in data:
        reason = data.get("error") if isinstance(data, dict) else None
        if not reason and rc < 0:
            reason = f"the parse worker was stopped by signal {-rc} (limits)"
        raise CaptureError(reason or "the capture could not be parsed")
    return data


def _bounded(argv: list, fd: int, timeout: int, cap: int = MAX_WORKER_OUTPUT):
    """Run the worker; read at most `cap` bytes of its stdout within `timeout` seconds."""
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, our own interpreter and module
        argv, pass_fds=(fd,), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8"})
    deadline = time.monotonic() + timeout
    chunks, size = [], 0
    try:
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise CaptureError(f"parsing took longer than {timeout} s; stopped")
                if not sel.select(left):
                    continue
                chunk = os.read(proc.stdout.fileno(), 1 << 20)
                if not chunk:
                    break
                size += len(chunk)
                if size > cap:
                    raise CaptureError("the parse worker's output exceeded the limit; stopped")
                chunks.append(chunk)
        rc = proc.wait(timeout=max(1, deadline - time.monotonic()))
    except (CaptureError, subprocess.TimeoutExpired) as e:
        proc.kill()
        proc.wait()
        if isinstance(e, CaptureError):
            raise
        raise CaptureError(f"parsing took longer than {timeout} s; stopped") from None
    finally:
        proc.stdout.close()
    return b"".join(chunks), rc


def file_sha256(fd: int) -> str:
    h = hashlib.sha256()
    os.lseek(fd, 0, os.SEEK_SET)
    while chunk := os.read(fd, 1 << 20):
        h.update(chunk)
    os.lseek(fd, 0, os.SEEK_SET)
    return h.hexdigest()


def flow_payload(path: str, flow: dict, max_bytes: int = 4096, timeout: int = 120,
                 expect_sha256: str | None = None, max_file: int = MAX_BYTES) -> dict:
    """Raw payload of one flow, from the worker. The caller masks and envelopes it."""
    fd = open_regular(path, max_file)
    try:
        if expect_sha256 and file_sha256(fd) != expect_sha256:
            raise CaptureError("the capture file changed since it was opened")
        opts = {"mode": "payload", "max": max_bytes, "cpu_seconds": timeout,
                "flow": [flow["proto"], flow["a"], flow["ap"], flow["b"], flow["bp"]]}
        return _run_worker(fd, opts, timeout)
    finally:
        os.close(fd)


def analyze(path: str, *, max_bytes: int = MAX_BYTES, max_packets: int = MAX_PACKETS,
            timeout: int = WORKER_TIMEOUT, options: dict | None = None,
            pseudo: Pseudonymizer | None = None) -> Analysis:
    fd = open_regular(path, max_bytes)
    opts = dict(options or {}, max_packets=max_packets, cpu_seconds=timeout)
    try:
        sha = file_sha256(fd)
        size = os.fstat(fd).st_size
        data = _run_worker(fd, opts, timeout)
    finally:
        os.close(fd)
    if "flows" not in data:
        raise CaptureError("the capture could not be parsed")
    data["meta"]["sha256"] = sha
    data["meta"]["size"] = size
    return Analysis(data=data, source=os.path.basename(path), pseudo=pseudo or Pseudonymizer())
