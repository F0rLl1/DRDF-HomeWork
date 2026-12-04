"""Partition layer: MBR, GPT, and bare-volume detection.

The parser is deliberately tolerant: a forensic image may be truncated, may have a
destroyed partition table, or may be a bare file-system image with no table at
all. Each case is reported instead of raising, so the analyst sees why the layer
below could not be reached.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, asdict

MBR_SIG = b"\x55\xAA"
GPT_SIG = b"EFI PART"
MBR_TYPES = {
    0x01: "FAT12", 0x04: "FAT16 <32M", 0x05: "Extended", 0x06: "FAT16", 0x07: "NTFS/exFAT",
    0x0B: "FAT32 CHS", 0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA", 0x0F: "Extended LBA",
    0x82: "Linux swap", 0x83: "Linux", 0xEE: "GPT protective", 0xEF: "EFI system",
}


@dataclass
class Partition:
    index: int
    scheme: str
    type_id: str
    start_lba: int
    sectors: int
    bootable: bool = False
    name: str = ""
    guid: str = ""

    @property
    def offset(self) -> int:
        return self.start_lba * 512

    @property
    def size(self) -> int:
        return self.sectors * 512

    def as_dict(self) -> dict:
        d = asdict(self)
        d.update(offset=self.offset, size=self.size)
        return d


def _guid(raw: bytes) -> str:
    """Mixed-endian GUID as stored by GPT."""
    if len(raw) != 16:
        return ""
    a, b, c = struct.unpack_from("<IHH", raw, 0)
    d = raw[8:10][::-1].hex()
    e = raw[10:16].hex()
    return f"{a:08x}-{b:04x}-{c:04x}-{d}-{e}"


def read_mbr(data: bytes) -> list[Partition]:
    if len(data) < 512 or data[510:512] != MBR_SIG:
        return []
    parts: list[Partition] = []
    for i in range(4):
        off = 446 + i * 16
        status, ptype = data[off], data[off + 4]
        start, count = struct.unpack_from("<II", data, off + 8)
        if ptype == 0 or count == 0:
            continue
        parts.append(Partition(index=i + 1, scheme="MBR", type_id=MBR_TYPES.get(ptype, f"0x{ptype:02X}"),
                               start_lba=start, sectors=count, bootable=status == 0x80))
    return parts


def read_gpt(data: bytes) -> list[Partition]:
    if len(data) < 1024 or data[512:520] != GPT_SIG:
        return []
    header = data[512:1024]
    entry_lba, count, entry_size = struct.unpack_from("<QII", header, 72)
    parts: list[Partition] = []
    table_off = entry_lba * 512
    usable = min(count, 128)
    for i in range(usable):
        off = table_off + i * entry_size
        raw = data[off:off + entry_size]
        if len(raw) < 128 or raw[0:16] == b"\x00" * 16:
            continue
        first, last = struct.unpack_from("<QQ", raw, 32)
        name = raw[56:128].decode("utf-16-le", "replace").split("\x00")[0]
        parts.append(Partition(index=i + 1, scheme="GPT", type_id=_guid(raw[0:16]),
                               start_lba=first, sectors=max(0, last - first + 1),
                               name=name, guid=_guid(raw[16:32])))
    return parts


def looks_like_fat(data: bytes, offset: int = 0) -> bool:
    if len(data) < offset + 512:
        return False
    bs = data[offset:offset + 512]
    if bs[0] not in (0xEB, 0xE9):
        return False
    return bs[54:57] in (b"FAT", b"fat") or bs[82:87] == b"FAT32"


def read_volume(data: bytes) -> dict:
    """Detect the container at the start of ``data`` and return a layer description."""
    if len(data) < 512:
        return {"kind": "unknown", "reason": "image shorter than one sector"}
    gpt = read_gpt(data)
    if gpt:
        return {"kind": "gpt", "partitions": [p.as_dict() for p in gpt]}
    mbr = read_mbr(data)
    if mbr and any(p.type_id == "GPT protective" for p in mbr):
        return {"kind": "gpt-mbr-only", "partitions": [p.as_dict() for p in mbr]}
    if mbr:
        return {"kind": "mbr", "partitions": [p.as_dict() for p in mbr]}
    if looks_like_fat(data):
        return {"kind": "bare-fat", "partitions": [{"index": 0, "scheme": "none", "type_id": "FAT",
                                                    "start_lba": 0, "sectors": len(data) // 512,
                                                    "offset": 0, "size": len(data)}]}
    return {"kind": "unknown", "reason": "no MBR signature, no GPT header, no FAT boot sector"}
