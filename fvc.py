"""Detect Sourcify verifications whose "source" is the bytecode itself.

A verification is a *byte dump* when the compiled bytecode it matched is, for the most part,
spelled out as literal hex in the verified sources (Yul `verbatim_*`, `hex"…"` literals, `data`
sections, 32-byte `0x…` words). Such a source reproduces any bytecode and carries no information.

The measure is `coverage`: the fraction of bytecode bytes covered by occurrences of literal hex
chunks taken from the sources.
"""
from __future__ import annotations

import re

VERBATIM = re.compile(r"verbatim_\d+i_\d+o")
HEX_STR = re.compile(r"""hex(?:"([0-9a-fA-F_]*)"|'([0-9a-fA-F_]*)')""")
HEX_NUM = re.compile(r"\b0x([0-9a-fA-F]{8,64})\b")
MIN_CHUNK = 8  # hex chars (4 bytes): shorter chunks match by chance


def literals(source: str) -> list[str]:
    """Lower-case hex chunks (even length, at least MIN_CHUNK chars) written literally in source."""
    out = []
    for m in HEX_STR.finditer(source):
        s = (m.group(1) if m.group(1) is not None else m.group(2)).replace("_", "").lower()
        if len(s) >= MIN_CHUNK and len(s) % 2 == 0:
            out.append(s)
    for m in HEX_NUM.finditer(source):
        s = m.group(1).lower()
        if len(s) % 2 == 0:
            out.append(s)
    return out


def coverage(code_hex: str, chunks: list[str]) -> float:
    """Fraction of bytes of code_hex covered by byte-aligned occurrences of the chunks."""
    code = code_hex.lower().removeprefix("0x")
    n = len(code) // 2
    if n == 0:
        return 0.0
    covered = bytearray(n)
    for c in set(chunks):
        start = code.find(c)
        while start != -1:
            if start % 2 == 0:
                covered[start // 2:(start + len(c)) // 2] = b"\1" * (len(c) // 2)
            start = code.find(c, start + 1)
    return sum(covered) / n
