"""JPEG structural parser.

Three primitives, used by both the carvers and the image-forensics module:

``header_end``    parse marker segments up to SOS and return where entropy data starts
``scan_entropy``  walk entropy-coded data applying the FF rule (FF00 stuffing,
                  FF D0-D7 restarts, FF DA next scan, FF D9 EOI)
``validate``      structure + "EOI exactly at the end" (+ optional decoder check)

The FF rule is also the pruning heuristic of the carvers: a random block of filler
violates it within a few hundred bytes, while real entropy-coded data obeys it by
construction. See the report, section on carving design.
"""

from __future__ import annotations

import io

STANDALONE = {0x01} | set(range(0xD0, 0xD8))


def header_end(data: bytes, off: int = 0, limit: int | None = None) -> int | None:
    end = len(data) if limit is None else min(limit, len(data))
    if data[off:off + 2] != b"\xff\xd8":
        return None
    i = off + 2
    while i + 1 < end:
        if data[i] != 0xFF:
            return None
        while i < end and data[i] == 0xFF:
            i += 1
        if i >= end:
            return None
        marker = data[i]
        i += 1
        if marker == 0xD9:
            return None
        if marker in STANDALONE:
            continue
        if i + 2 > end:
            return None
        seglen = (data[i] << 8) | data[i + 1]
        if seglen < 2:
            return None
        i += seglen
        if marker == 0xDA:
            return i if i <= end else None
    return None


def scan_entropy(data: bytes, pos: int, limit: int | None = None) -> tuple[int, bool]:
    """Return (end, eoi). ``end`` is just past EOI when eoi is True, else the first illegal byte."""
    end = len(data) if limit is None else min(limit, len(data))
    i = pos
    while True:
        j = data.find(b"\xff", i, end)
        if j < 0 or j + 1 >= end:
            return end, False
        n = data[j + 1]
        if n == 0x00 or 0xD0 <= n <= 0xD7:
            i = j + 2
        elif n == 0xD9:
            return j + 2, True
        elif n == 0xDA:
            if j + 4 > end:
                return j, False
            seglen = (data[j + 2] << 8) | data[j + 3]
            if not 5 <= seglen <= 64:  # reject FF DA inside filler
                return j, False
            i = j + 2 + seglen
        else:
            return j, False


def dimensions(data: bytes) -> tuple[int, int] | None:
    i, n = 2, len(data)
    while i + 8 < n:
        if data[i] != 0xFF:
            return None
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2, 0xC3):
            h = (data[i + 5] << 8) | data[i + 6]
            w = (data[i + 7] << 8) | data[i + 8]
            return w, h
        if marker == 0xDA:
            return None
        seglen = (data[i + 2] << 8) | data[i + 3]
        if seglen < 2:
            return None
        i += 2 + seglen
    return None


def quantization_tables(data: bytes) -> list[dict]:
    """Return the DQT tables in file order: [{'id', 'precision', 'values': [...64]}]."""
    tables: list[dict] = []
    i, n = 2, len(data)
    while i + 4 < n:
        if data[i] != 0xFF:
            break
        marker = data[i + 1]
        if marker == 0xDA:
            break
        seglen = (data[i + 2] << 8) | data[i + 3]
        if seglen < 2 or i + 2 + seglen > n:
            break
        if marker == 0xDB:
            p = i + 4
            stop = i + 2 + seglen
            while p < stop:
                pq, tq = data[p] >> 4, data[p] & 0x0F
                p += 1
                count = 64 * (2 if pq else 1)
                if p + count > stop:
                    break
                if pq:
                    vals = [int.from_bytes(data[p + 2 * k:p + 2 * k + 2], "big") for k in range(64)]
                else:
                    vals = list(data[p:p + 64])
                tables.append({"id": tq, "precision": 16 if pq else 8, "values": vals})
                p += count
        i += 2 + seglen
    return tables


def validate(blob: bytes, decode: bool = False) -> dict:
    """Structural validation. ``decode`` additionally asks Pillow to decode the image."""
    res = {"ok": False, "reason": "", "width": 0, "height": 0}
    if len(blob) < 128 or blob[:2] != b"\xff\xd8":
        res["reason"] = "no SOI"
        return res
    h = header_end(blob, 0)
    if h is None:
        res["reason"] = "malformed header"
        return res
    end, eoi = scan_entropy(blob, h)
    if not eoi:
        res["reason"] = "entropy stream illegal or unterminated"
        return res
    if end != len(blob):
        res["reason"] = "trailing bytes after EOI"
        return res
    d = dimensions(blob)
    if d is None:
        res["reason"] = "no SOF"
        return res
    res["width"], res["height"] = d
    if decode:
        try:
            from PIL import Image
            im = Image.open(io.BytesIO(blob))
            im.load()
            if im.size != d:
                res["reason"] = "decoded size differs from SOF"
                return res
        except Exception as exc:  # noqa: BLE001 - decoder failure is data, not a bug
            res["reason"] = f"decoder rejected: {type(exc).__name__}"
            return res
    res["ok"] = True
    res["reason"] = "valid"
    return res
