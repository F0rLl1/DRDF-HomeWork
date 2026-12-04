"""Hashing helpers.

All evidence-level comparisons in dfkit use SHA-256; MD5 is kept because several
textbook acquisition procedures still record it and because the dual hash is a
cheap sanity check for accidental corruption during a copy.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

CHUNK = 1024 * 1024


def hash_file(path: str | os.PathLike, algo: str = "sha256", chunk: int = CHUNK) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while True:
            block = f.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def hash_bytes(data: bytes, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def dual_hash(path: str | os.PathLike) -> dict[str, str]:
    """Return {'sha256': ..., 'md5': ...} in a single pass over the file."""
    s, m = hashlib.sha256(), hashlib.md5()
    with open(path, "rb") as f:
        while True:
            block = f.read(CHUNK)
            if not block:
                break
            s.update(block)
            m.update(block)
    return {"sha256": s.hexdigest(), "md5": m.hexdigest(), "size": os.path.getsize(path)}


def short(digest: str, n: int = 12) -> str:
    return digest[:n]


def verify(path: str | os.PathLike, expected: str, algo: str = "sha256") -> bool:
    return hash_file(path, algo).lower() == expected.lower()
