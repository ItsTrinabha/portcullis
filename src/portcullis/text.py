"""Undo common obfuscation, then cut text into the windows the detector scores."""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass

# Cyrillic and Greek letters that look like Latin ones. NFKC does not fold these.
_HOMOGLYPHS = str.maketrans(
    "аеорсухіјѕԁһкмтвнАЕОРСУХІЈЅКМТВНοανιΑΒΕΗΙΚΜΝΟΡΤΧΥΖ",
    "aeopcyxijsdhkmtbhAEOPCYXIJSKMTBHoaviABEHIKMNOPTXYZ",
)
_B64 = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}")
_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")


def _decode_base64(text: str) -> str:
    """Return readable text hidden in base64 runs, or an empty string."""
    found = []
    for run in _B64.findall(text):
        try:
            raw = base64.b64decode(run + "=" * (-len(run) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if raw and sum(c.isprintable() or c.isspace() for c in raw) / len(raw) > 0.95:
            found.append(raw)
    return " ".join(found)


def normalize(text: str) -> str:
    decoded = _decode_base64(text)
    if decoded:
        text = f"{text} {decoded}"
    text = unicodedata.normalize("NFKC", text)
    # Category Cf holds zero-width characters, bidi controls and Unicode tag characters.
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return re.sub(r"\s+", " ", text.translate(_HOMOGLYPHS)).strip()


@dataclass(frozen=True)
class Segment:
    start: int
    end: int
    text: str


def segments(text: str, max_len: int = 400) -> list[Segment]:
    """Split into sentence-like pieces, keeping offsets into the original text."""
    out: list[Segment] = []
    pos = 0
    bounds = [(m.start(), m.end()) for m in _SPLIT.finditer(text)] + [(len(text), len(text))]
    for stop, nxt in bounds:
        for i in range(pos, stop, max_len):
            end = min(i + max_len, stop)
            if text[i:end].strip():
                out.append(Segment(i, end, text[i:end]))
        pos = nxt
    return out


def windows(segs: list[Segment], size: int = 3) -> list[tuple[int, int]]:
    """Index ranges to score: every segment alone, plus every run of `size`."""
    n = len(segs)
    single = [(i, i + 1) for i in range(n)]
    if n < 2:
        return single
    return single + [(i, min(i + size, n)) for i in range(max(1, n - size + 1))]
