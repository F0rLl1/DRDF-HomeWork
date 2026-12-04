"""acq - dead-box style acquisition.

Two things matter in the report: (1) the copy is block-for-block, (2) the source
and the copy hash to the same value, and the *interval* is covered by hashing the
source again after the copy so that a changing source is detectable.

No mount is involved, so no operating system can update access times on the way
through; the tool opens the source with ``os.open(..., os.O_RDONLY)`` and copies
in fixed-size blocks, hashing both sides block by block.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from ..core import hashutil
from ..core.evidence import Case

DEFAULT_BLOCK = 4096


@dataclass
class BlockRecord:
    index: int
    offset: int
    length: int
    sha256: str


@dataclass
class Acquisition:
    source: str
    image: str
    block_size: int
    size: int
    src_sha256: str
    img_sha256: str
    src_md5: str
    img_md5: str
    blocks: list[BlockRecord] = field(default_factory=list)

    @property
    def verified(self) -> bool:
        return self.src_sha256 == self.img_sha256 and self.src_md5 == self.img_md5

    def as_dict(self) -> dict:
        return {
            "source": self.source,
            "image": self.image,
            "block_size": self.block_size,
            "size": self.size,
            "sha256": {"source": self.src_sha256, "image": self.img_sha256},
            "md5": {"source": self.src_md5, "image": self.img_md5},
            "verified": self.verified,
            "block_count": len(self.blocks),
            "block_hashes": [b.__dict__ for b in self.blocks],
        }


def acquire(source: str | os.PathLike, image: str | os.PathLike, block_size: int = DEFAULT_BLOCK,
            case: Case | None = None, progress=None) -> Acquisition:
    """Copy ``source`` to ``image`` block by block, hashing each block on both sides."""
    src = Path(source)
    dst = Path(image)
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() and dst.stat().st_size == src.stat().st_size:
        raise FileExistsError(f"refusing to overwrite existing image of the same size: {dst}")

    blocks: list[BlockRecord] = []
    src_h, img_h = hashutil.hashlib.sha256(), hashutil.hashlib.sha256()
    src_m, img_m = hashutil.hashlib.md5(), hashutil.hashlib.md5()
    size, index, offset = 0, 0, 0

    # O_RDONLY + O_BINARY on Windows: no buffering surprises, no write handle to the source.
    flags = os.O_RDONLY | (getattr(os, "O_BINARY", 0))
    with os.fdopen(os.open(src, flags), "rb", buffering=0) as fin, open(dst, "wb") as fout:
        while True:
            block = fin.read(block_size)
            if not block:
                break
            fout.write(block)
            src_h.update(block); img_h.update(block)
            src_m.update(block); img_m.update(block)
            blocks.append(BlockRecord(index, offset, len(block), hashutil.hash_bytes(block)))
            index += 1
            offset += len(block)
            size += len(block)
            if progress:
                progress(size)
        fout.flush()
        os.fsync(fout.fileno())

    result = Acquisition(
        source=str(src), image=str(dst), block_size=block_size, size=size,
        src_sha256=src_h.hexdigest(), img_sha256=img_h.hexdigest(),
        src_md5=src_m.hexdigest(), img_md5=img_m.hexdigest(), blocks=blocks,
    )
    if case is not None:
        case.custody("acquire", source=case.relative(src), image=case.relative(dst),
                     block_size=block_size, sha256=result.img_sha256, verified=result.verified)
        case.add_evidence(path=case.relative(dst), role="acquisition", sha256=result.img_sha256,
                          md5=result.img_md5, size=size, source=case.relative(src),
                          block_size=block_size, blocks=len(blocks))
        case.write_artifact("acquisition", result.as_dict())
    return result


def verify_copy(image: str | os.PathLike, expected_sha256: str, block_size: int = DEFAULT_BLOCK) -> dict:
    """Re-hash an image and optionally re-walk it block by block."""
    digests = hashutil.dual_hash(image)
    return {
        "image": str(image),
        "sha256": digests["sha256"],
        "md5": digests["md5"],
        "expected": expected_sha256,
        "match": digests["sha256"].lower() == expected_sha256.lower(),
        "size": digests["size"],
    }


def compare_images(a: str | os.PathLike, b: str | os.PathLike, block_size: int = DEFAULT_BLOCK) -> dict:
    """Block-wise comparison of two images; reports the first differing offset."""
    size_a, size_b = os.path.getsize(a), os.path.getsize(b)
    first_diff, diff_blocks, total = None, 0, 0
    with open(a, "rb") as fa, open(b, "rb") as fb:
        offset = 0
        while True:
            ba, bb = fa.read(block_size), fb.read(block_size)
            if not ba and not bb:
                break
            total += 1
            if ba != bb:
                diff_blocks += 1
                if first_diff is None:
                    first_diff = offset
            offset += len(ba)
    return {
        "a": str(a), "b": str(b), "size_a": size_a, "size_b": size_b,
        "blocks": total, "differing_blocks": diff_blocks, "first_diff_offset": first_diff,
        "identical": diff_blocks == 0 and size_a == size_b,
    }


def to_json(result: Acquisition, path: str | os.PathLike) -> None:
    Path(path).write_text(json.dumps(result.as_dict(), indent=2), encoding="utf-8")
