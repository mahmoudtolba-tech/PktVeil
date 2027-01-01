"""MUST-H2: the one function every untrusted string goes through before a terminal.

Network data (DNS names, banners, payloads) and model-supplied text can carry
ANSI/OSC escapes, carriage returns, backspaces or bidi controls that rewrite
what the human sees. Rich would also read "[red]..." as markup. So: escape every
C0/C1 control, DEL, bidi control and every Unicode format (Cf) character
(zero-width, word joiner, soft hyphen, tags), and hand Rich a Text, never markup.
"""
from __future__ import annotations

import unicodedata

from rich.text import Text

_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def escape(value: object, limit: int = 512) -> str:
    """Printable, single-line, length-capped text. Controls become \\xNN / \\uNNNN."""
    s = value if isinstance(value, str) else str(value)
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or o == 0x7F or 0x80 <= o <= 0x9F:
            out.append(f"\\x{o:02x}")
        elif o in _BIDI or 0x2028 <= o <= 0x2029 or unicodedata.category(ch) == "Cf":
            out.append(f"\\u{o:04x}")
        elif ch == "\\":
            out.append("\\\\")
        else:
            out.append(ch)
    res = "".join(out)
    if len(res) > limit:
        res = res[:limit] + f"...(+{len(res) - limit} chars)"
    return res


def text(value: object, style: str = "", limit: int = 512) -> Text:
    """A Rich Text for an untrusted value: escaped, and never parsed as markup."""
    return Text(escape(value, limit), style=style)


def escape_bytes(data: bytes, limit: int = 4096) -> str:
    """Bytes from the wire as escaped text (for the untrusted envelope in S2)."""
    return escape(data[:limit].decode("latin-1"), limit=limit * 4)
