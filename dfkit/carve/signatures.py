"""File-type signatures and their validators.

A signature bundles four things a carver needs:

* ``header`` / ``footer`` byte patterns and a size ceiling,
* a ``validate`` function that decides whether a candidate byte string is a
  structurally complete object of that type,
* ``ooc`` — whether the type supports segment-based (out-of-order) reassembly.

Validators return ``{"ok": bool, "reason": str, "size": int}``. They are
deliberately strict about the *end* of an object: a carved object that ends in the
middle of its structure is reported as invalid rather than as a corrupt success,
because the alternative inflates every precision number in the results table.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable

from . import jpeg


# --------------------------------------------------------------------------- BMP
def validate_bmp(blob: bytes) -> dict:
    if len(blob) < 54 or blob[:2] != b"BM":
        return {"ok": False, "reason": "no BM signature", "size": 0}
    bf_size = struct.unpack_from("<I", blob, 2)[0]
    data_off = struct.unpack_from("<I", blob, 10)[0]
    dib = struct.unpack_from("<I", blob, 14)[0]
    if dib not in (12, 40, 52, 56, 108, 124):
        return {"ok": False, "reason": f"implausible DIB header size {dib}", "size": 0}
    if dib >= 40:
        w, h = struct.unpack_from("<ii", blob, 18)
        planes, bpp = struct.unpack_from("<HH", blob, 26)
        comp = struct.unpack_from("<I", blob, 30)[0]
    else:
        w, h = struct.unpack_from("<hh", blob, 18)
        planes, bpp = struct.unpack_from("<HH", blob, 26)
        comp = 0
    if planes != 1 or bpp not in (1, 4, 8, 16, 24, 32) or comp not in (0, 1, 2, 3):
        return {"ok": False, "reason": "implausible DIB fields", "size": 0}
    if not (0 < abs(w) <= 20000 and 0 < abs(h) <= 20000):
        return {"ok": False, "reason": "implausible dimensions", "size": 0}
    if bf_size != len(blob):
        return {"ok": False, "reason": f"bfSize {bf_size} != carved length {len(blob)}", "size": bf_size}
    if data_off >= len(blob) or data_off < 26:
        return {"ok": False, "reason": "pixel offset outside object", "size": bf_size}
    stride = ((bpp * abs(w) + 31) // 32) * 4
    need = data_off + stride * abs(h)
    if need > len(blob):
        return {"ok": False, "reason": "pixel array truncated", "size": bf_size}
    return {"ok": True, "reason": "valid", "size": bf_size}


# --------------------------------------------------------------------------- PDF
def validate_pdf(blob: bytes) -> dict:
    if not blob.startswith(b"%PDF-"):
        return {"ok": False, "reason": "no %PDF header", "size": 0}
    if not blob.rstrip(b"\r\n\x00 ").endswith(b"%%EOF"):
        return {"ok": False, "reason": "no %%EOF at end", "size": 0}
    if blob.count(b" obj") < 1 or blob.count(b"endobj") < 1:
        return {"ok": False, "reason": "no indirect objects", "size": 0}
    if b"startxref" not in blob[-2048:]:
        return {"ok": False, "reason": "no startxref near end", "size": 0}
    return {"ok": True, "reason": "valid", "size": len(blob)}


# -------------------------------------------------------------------------- JPEG
def validate_jpeg(blob: bytes) -> dict:
    res = jpeg.validate(blob, decode=False)
    return {"ok": res["ok"], "reason": res["reason"], "size": len(blob) if res["ok"] else 0}


@dataclass(frozen=True)
class Signature:
    name: str
    ext: str
    header: bytes
    footer: bytes | None
    max_size: int
    validate: Callable[[bytes], dict]
    ooc: bool = False
    description: str = ""

    def find_headers(self, data: bytes, limit: int = 4096) -> list[int]:
        out, i = [], 0
        while len(out) < limit:
            j = data.find(self.header, i)
            if j < 0:
                break
            out.append(j)
            i = j + 1
        return out

    def find_footers(self, data: bytes, start: int = 0, limit: int = 4096) -> list[int]:
        if not self.footer:
            return []
        out, i = [], start
        while len(out) < limit:
            j = data.find(self.footer, i)
            if j < 0:
                break
            out.append(j + len(self.footer))
            i = j + len(self.footer)
        return out


SIGNATURES: dict[str, Signature] = {
    "jpeg": Signature("jpeg", "jpg", b"\xff\xd8\xff", b"\xff\xd9", 8 << 20, validate_jpeg,
                      ooc=True, description="baseline/progressive JPEG"),
    "bmp": Signature("bmp", "bmp", b"BM", None, 16 << 20, validate_bmp,
                     description="Windows bitmap; length is in the header"),
    "pdf": Signature("pdf", "pdf", b"%PDF-", b"%%EOF", 32 << 20, validate_pdf,
                     description="PDF 1.x with xref trailer"),
}


def detect(blob: bytes) -> str | None:
    for name, sig in SIGNATURES.items():
        if blob.startswith(sig.header):
            return name
    return None
