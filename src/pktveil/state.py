"""Sessions, unlock grants, the hash-chained audit, and the human-only TTY check.

Layout (all 0700 dirs, 0600 files):
    $XDG_STATE_HOME/pktveil/  (default ~/.local/state/pktveil)
        audit.jsonl
        sessions/<sid>/key            the pseudonym key: it IS the re-identification key
        sessions/<sid>/captures.json  capture_id -> real path, sha256, size
        sessions/<sid>/unlocks.json   per-flow payload grants written by `pktveil unlock`
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import secrets
import shutil
import sys
import time
from pathlib import Path

CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CODE_TTL = 120          # MUST-H4: valid for at most 2 minutes
CODE_TRIES = 3
UNLOCK_TTL_MAX = 3600   # security (2): capped at 60 minutes
UNLOCK_TTL_DEFAULT = 600


def state_dir() -> Path:
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(os.path.expanduser("~"), ".local",
                                                            "state")
    d = Path(base) / "pktveil"
    _mkdir(d)
    return d


def _mkdir(d: Path) -> None:
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(d, 0o700)


def write_private(path: Path, data: bytes) -> None:
    """Atomic write, 0600, never through a symlink."""
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def read_private(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        chunks = []
        while c := os.read(fd, 65536):
            chunks.append(c)
        return b"".join(chunks)
    finally:
        os.close(fd)


# ----------------------------------------------------------------- sessions


class Session:
    def __init__(self, sid: str, root: Path):
        self.sid = sid
        self.dir = root / "sessions" / sid

    @classmethod
    def create(cls) -> Session:
        root = state_dir()
        _mkdir(root / "sessions")
        sid = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
        s = cls(sid, root)
        _mkdir(s.dir)
        write_private(s.dir / "key", secrets.token_bytes(32))
        write_private(s.dir / "captures.json", b"{}")
        write_private(s.dir / "unlocks.json", b"[]")
        return s

    @classmethod
    def load(cls, sid: str | None = None) -> Session:
        root = state_dir()
        sessions = sorted((root / "sessions").glob("*/key"), key=lambda p: p.stat().st_mtime) \
            if (root / "sessions").is_dir() else []
        if sid is None:
            if not sessions:
                raise LookupError("no pktveil session yet; start `pktveil mcp` first")
            # qa T046 finding 1: never guess the newest one. Use the only session that has
            # captures; if several do, the human must name it (the AI's command includes it).
            used = [p.parent.name for p in sessions
                    if read_private(p.parent / "captures.json").strip() not in (b"{}", b"")]
            if len(used) == 1:
                return cls(used[0], root)
            if not used:
                raise LookupError("no session has an open capture yet; pass --session")
            raise LookupError("several sessions have captures (" + ", ".join(used[-5:]) +
                              "); pass --session: use the exact command the AI shows you")
        if "/" in sid or sid.startswith("."):
            raise LookupError("bad session id")
        s = cls(sid, root)
        if not (s.dir / "key").is_file():
            raise LookupError("unknown session")
        return s

    @property
    def key(self) -> bytes:
        return read_private(self.dir / "key")

    def captures(self) -> dict:
        return json.loads(read_private(self.dir / "captures.json"))

    def add_capture(self, cid: str, path: str, sha256: str, size: int) -> None:
        with self._lock():
            c = self.captures()
            c[cid] = {"path": path, "sha256": sha256, "size": size}
            write_private(self.dir / "captures.json", json.dumps(c).encode())

    def grants(self) -> list:
        return json.loads(read_private(self.dir / "unlocks.json"))

    def add_grant(self, cid: str, sha256: str, flow_id: str, ttl: int) -> float:
        ttl = max(1, min(int(ttl), UNLOCK_TTL_MAX))
        exp = time.time() + ttl
        with self._lock():
            now = time.time()
            g = [x for x in self.grants() if x["expires"] > now]
            g.append({"capture": cid, "sha256": sha256, "flow": flow_id, "expires": exp})
            write_private(self.dir / "unlocks.json", json.dumps(g).encode())
        return exp

    def granted(self, cid: str, sha256: str, flow_id: str) -> float | None:
        now = time.time()
        for x in self.grants():
            if x["capture"] == cid and x["sha256"] == sha256 and x["flow"] == flow_id \
                    and x["expires"] > now:
                return x["expires"]
        return None

    @contextlib.contextmanager
    def _lock(self):
        fd = os.open(self.dir / ".lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)


def list_sessions() -> list[dict]:
    root = state_dir() / "sessions"
    out = []
    if root.is_dir():
        for d in sorted(root.iterdir()):
            if (d / "key").is_file():
                out.append({"id": d.name, "age_days": round((time.time() - (d / "key").stat()
                                                             .st_mtime) / 86400, 2)})
    return out


def prune_sessions(days: float = 7.0) -> int:
    root = state_dir() / "sessions"
    n = 0
    for s in list_sessions():
        if s["age_days"] >= days:
            shutil.rmtree(root / s["id"], ignore_errors=True)
            n += 1
    return n


# ----------------------------------------------------------------- audit


def _canon(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def audit_path() -> Path:
    return state_dir() / "audit.jsonl"


def audit(event: str, **fields) -> str:
    """Append one hash-chained entry and return its hash. Tamper-evident, not tamper-proof."""
    path = audit_path()
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        size = os.lseek(fd, 0, os.SEEK_END)
        prev = "0" * 64
        if size:
            os.lseek(fd, max(0, size - 65536), os.SEEK_SET)
            tail = os.read(fd, 65536).rstrip(b"\n").rsplit(b"\n", 1)[-1]
            try:
                prev = json.loads(tail)["hash"]
            except (ValueError, KeyError):
                prev = hashlib.sha256(tail).hexdigest()
        entry = {"ts": round(time.time(), 3), "event": event, **fields, "prev": prev}
        entry["hash"] = hashlib.sha256(_canon(entry)).hexdigest()
        os.write(fd, _canon(entry) + b"\n")
        return entry["hash"]
    finally:
        os.close(fd)


def audit_verify(path: Path | None = None) -> tuple[bool, int, str]:
    """(ok, entries checked, message)."""
    path = path or audit_path()
    if not path.exists():
        return True, 0, "no audit log yet"
    prev = "0" * 64
    n = 0
    for n, line in enumerate(read_private(path).splitlines(), 1):
        try:
            e = json.loads(line)
            h = e.pop("hash")
        except (ValueError, KeyError):
            return False, n, f"line {n} is not a valid entry"
        if e.get("prev") != prev:
            return False, n, f"line {n}: chain broken (prev does not match)"
        if hashlib.sha256(_canon(e)).hexdigest() != h:
            return False, n, f"line {n}: entry was changed"
        prev = h
    return True, n, f"{n} entries, chain intact, head {prev}"


def audit_entries(n: int = 20) -> list[dict]:
    path = audit_path()
    if not path.exists():
        return []
    lines = read_private(path).splitlines()[-n:]
    return [json.loads(x) for x in lines if x.strip()]


# ----------------------------------------------------------------- human-only step (MUST-H4)


class NotHuman(Exception):
    pass


def require_tty() -> None:
    """The cheap part of MUST-H4, checked before any work: stdin and stdout are TTYs."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise NotHuman("this step needs an interactive terminal (stdin and stdout)")


def human_confirm(what: str, *, tty_path: str | int = "/dev/tty", now=time.monotonic) -> None:
    """Refuse unless stdin AND stdout are TTYs and /dev/tty opens; then the human must type
    back a random single-use code within 2 minutes, at most 3 tries. Raises NotHuman.

    This stops an MCP-only client and accidental non-interactive shell calls. It does NOT
    stop an AI that has a same-user shell and can open a pty: see the README."""
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise NotHuman("this step needs an interactive terminal (stdin and stdout)")
    try:
        # A tty is not seekable, so "r+" text mode fails: one reader, one writer.
        fd = os.dup(tty_path) if isinstance(tty_path, int) else \
            os.open(tty_path, os.O_RDWR | getattr(os, "O_NOCTTY", 0))  # int: the tests' pty
    except OSError:
        raise NotHuman("no controlling terminal") from None
    rd = os.fdopen(os.dup(fd), "r", encoding="utf-8", errors="replace")
    wr = os.fdopen(fd, "w", encoding="utf-8", errors="replace")
    with rd, wr:
        code = "".join(secrets.choice(CODE_ALPHABET) for _ in range(6))
        start = now()
        wr.write(f"\n{what}\nTo confirm, type this code within 2 minutes: {code}\n")
        wr.flush()
        for _ in range(CODE_TRIES):
            wr.write("code: ")
            wr.flush()
            got = rd.readline().strip().upper()
            if now() - start > CODE_TTL:
                raise NotHuman("the code expired")
            if secrets.compare_digest(got, code):
                return
            wr.write("wrong code\n")
            wr.flush()
        raise NotHuman("three wrong codes")


def parse_ttl(s: str) -> int:
    s = s.strip().lower()
    mult = {"s": 1, "m": 60, "h": 3600}
    try:
        v = int(s[:-1]) * mult[s[-1]] if s and s[-1] in mult else int(s)
    except (ValueError, KeyError):
        raise ValueError("ttl must look like 90s, 10m or 1h") from None
    if v <= 0:
        raise ValueError("ttl must be positive")
    if v > UNLOCK_TTL_MAX:
        raise ValueError("ttl is capped at 60m")
    return v
