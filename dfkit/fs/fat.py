"""FAT12/16/32 parser (read-only).

Why FAT: the course's file-system week uses FAT because every structure is small
enough to read by hand, which makes it a good target for a tool that a reader is
supposed to be able to audit. NTFS parsing is out of scope here and is listed as
a limitation in the report.

The parser handles:
  * BPB validation and FAT type detection by cluster count (not by the label string,
    which is frequently wrong on real media),
  * 12/16/32-bit FAT entry decoding,
  * long file names (LFN) reassembly, including their orphaned state after deletion,
  * deleted entries (first byte 0xE5) with contiguous-run fallback when the FAT
    chain has been zeroed by the allocator.
"""

from __future__ import annotations

import datetime as _dt
import struct
from dataclasses import dataclass, field
from pathlib import Path

ATTR_DIRECTORY = 0x10
ATTR_VOLUME_ID = 0x08
ATTR_LFN = 0x0F

EOC = {12: 0xFF8, 16: 0xFFF8, 32: 0x0FFFFFF8}
BAD = {12: 0xFF7, 16: 0xFFF7, 32: 0x0FFFFFF7}


@dataclass
class Entry:
    name: str
    short_name: str
    path: str
    attr: int
    cluster: int
    size: int
    deleted: bool = False
    is_dir: bool = False
    ctime: _dt.datetime | None = None
    mtime: _dt.datetime | None = None
    adate: _dt.datetime | None = None
    lfn: bool = False
    entry_offset: int = 0

    def as_dict(self) -> dict:
        return {
            "path": self.path, "name": self.name, "short_name": self.short_name,
            "deleted": self.deleted, "is_dir": self.is_dir, "cluster": self.cluster,
            "size": self.size, "attr": self.attr,
            "ctime": self.ctime.isoformat() if self.ctime else None,
            "mtime": self.mtime.isoformat() if self.mtime else None,
            "adate": self.adate.isoformat() if self.adate else None,
            "entry_offset": self.entry_offset,
        }


def _dos_dt(date: int, time: int, tenths: int = 0) -> _dt.datetime | None:
    if date == 0:
        return None
    try:
        return _dt.datetime(1980 + (date >> 9), (date >> 5) & 0x0F, date & 0x1F,
                            time >> 11, (time >> 5) & 0x3F, min(59, (time & 0x1F) * 2 + tenths // 100))
    except ValueError:
        return None


class FatVolume:
    def __init__(self, path: str | Path, offset: int = 0):
        self.path = str(path)
        with open(self.path, "rb") as f:
            f.seek(offset)
            self.data = f.read()
        self.base = offset
        self._parse_bpb()
        self._load_fat()

    # ------------------------------------------------------------------ BPB
    def _parse_bpb(self) -> None:
        b = self.data
        if len(b) < 512:
            raise ValueError("image shorter than one sector")
        self.bytes_per_sector = struct.unpack_from("<H", b, 11)[0]
        self.spc = b[13] or 1
        self.reserved = struct.unpack_from("<H", b, 14)[0]
        self.num_fats = b[16] or 1
        self.root_entries = struct.unpack_from("<H", b, 17)[0]
        total16 = struct.unpack_from("<H", b, 19)[0]
        total32 = struct.unpack_from("<I", b, 32)[0]
        fat16 = struct.unpack_from("<H", b, 22)[0]
        fat32 = struct.unpack_from("<I", b, 36)[0]
        self.total_sectors = total16 or total32
        self.fat_sectors = fat16 or fat32
        self.root_cluster = struct.unpack_from("<I", b, 44)[0] if fat16 == 0 else 0
        self.label = (b[71:82] if fat16 == 0 else b[43:54]).decode("ascii", "replace").strip()
        self.fs_type_label = (b[82:90] if fat16 == 0 else b[54:62]).decode("ascii", "replace").strip()
        self.serial = struct.unpack_from("<I", b, 67 if fat16 == 0 else 39)[0]
        self.oem = b[3:11].decode("ascii", "replace").strip()

        if self.bytes_per_sector not in (512, 1024, 2048, 4096):
            raise ValueError(f"implausible bytes/sector: {self.bytes_per_sector}")
        if self.spc & (self.spc - 1):
            raise ValueError(f"clusters per sector is not a power of two: {self.spc}")

        self.cluster_size = self.spc * self.bytes_per_sector
        self.root_sectors = (self.root_entries * 32 + self.bytes_per_sector - 1) // self.bytes_per_sector
        self.first_data_sector = self.reserved + self.num_fats * self.fat_sectors + self.root_sectors
        self.total_clusters = max(0, (self.total_sectors - self.first_data_sector) // self.spc)
        self.fat_bits = 12 if self.total_clusters < 4085 else (16 if self.total_clusters < 65525 else 32)
        self.max_cluster = self.total_clusters + 2

    def _load_fat(self) -> None:
        off = self.reserved * self.bytes_per_sector
        size = self.fat_sectors * self.bytes_per_sector
        self.fat_raw = self.data[off:off + size]

    # -------------------------------------------------------------- helpers
    def fat_entry(self, cluster: int) -> int:
        if self.fat_bits == 12:
            i = cluster + cluster // 2
            if i + 1 >= len(self.fat_raw):
                return 0xFFF
            word = struct.unpack_from("<H", self.fat_raw, i)[0]
            return (word >> 4) & 0xFFF if cluster & 1 else word & 0xFFF
        if self.fat_bits == 16:
            i = cluster * 2
            if i + 1 >= len(self.fat_raw):
                return 0xFFFF
            return struct.unpack_from("<H", self.fat_raw, i)[0]
        i = cluster * 4
        if i + 3 >= len(self.fat_raw):
            return 0x0FFFFFFF
        return struct.unpack_from("<I", self.fat_raw, i)[0] & 0x0FFFFFFF

    def cluster_offset(self, cluster: int) -> int:
        sector = self.first_data_sector + (cluster - 2) * self.spc
        return sector * self.bytes_per_sector

    def chain(self, start: int, limit: int | None = None) -> list[int]:
        out: list[int] = []
        seen: set[int] = set()
        c = start
        limit = limit or self.total_clusters + 2
        while 2 <= c < self.max_cluster and c not in seen and len(out) < limit:
            out.append(c)
            seen.add(c)
            nxt = self.fat_entry(c)
            if nxt >= EOC[self.fat_bits] or nxt == BAD[self.fat_bits] or nxt < 2:
                break
            c = nxt
        return out

    def read_clusters(self, clusters: list[int]) -> bytes:
        buf = bytearray()
        for c in clusters:
            off = self.cluster_offset(c)
            buf += self.data[off:off + self.cluster_size]
        return bytes(buf)

    def read_file(self, entry: Entry) -> bytes:
        if entry.size == 0 or entry.cluster < 2:
            return b""
        chain = self.chain(entry.cluster)
        need = (entry.size + self.cluster_size - 1) // self.cluster_size
        data = self.read_clusters(chain[:need]) if chain else b""
        if len(data) < entry.size:
            # Deleted file: the allocator may have zeroed the FAT chain. Fall back to a
            # contiguous run of clusters starting at the first cluster (the common case
            # when a file was written in one go and later deleted).
            span = list(range(entry.cluster, min(entry.cluster + need, self.max_cluster)))
            data = self.read_clusters(span)
        return data[:entry.size]

    # ------------------------------------------------------------ directory
    def _dir_bytes(self, cluster: int) -> bytes:
        if cluster == 0:  # fixed root directory area (FAT12/16)
            off = (self.reserved + self.num_fats * self.fat_sectors) * self.bytes_per_sector
            return self.data[off:off + self.root_sectors * self.bytes_per_sector]
        return self.read_clusters(self.chain(cluster))

    def listdir(self, cluster: int, prefix: str = "") -> list[Entry]:
        raw = self._dir_bytes(cluster)
        out: list[Entry] = []
        lfn_parts: list[str] = []
        lfn_valid = False
        for i in range(0, len(raw) - 31, 32):
            e = raw[i:i + 32]
            if e[0] == 0x00:
                break
            attr = e[11]
            if attr == ATTR_LFN:
                deleted = e[0] == 0xE5
                seq = e[0] & 0x3F
                chars = (e[1:11] + e[14:26] + e[28:32]).decode("utf-16-le", "replace")
                chars = chars.split("\x00")[0].split("\uffff")[0]
                if not deleted:
                    if e[0] & 0x40:
                        lfn_parts = []
                        lfn_valid = True
                    lfn_parts.insert(0, chars)
                else:
                    lfn_valid = False
                continue
            if attr & ATTR_VOLUME_ID:
                lfn_parts, lfn_valid = [], False
                continue
            if e[0] == 0xE5:
                deleted = True
            else:
                deleted = False
            name_bytes = bytearray(e[0:8])
            if name_bytes[0] == 0x05:
                name_bytes[0] = 0xE5
            if e[0] == 0xE5:
                name_bytes[0] = ord("?")  # first character of a deleted name is lost
            base = name_bytes.decode("cp437", "replace").rstrip()
            ext = e[8:11].decode("cp437", "replace").rstrip()
            if e[12] & 0x08:
                base = base.lower()
            if e[12] & 0x10:
                ext = ext.lower()
            short = (base + "." + ext) if ext else base
            name = short
            if lfn_valid and lfn_parts and not deleted:
                name = "".join(lfn_parts)
            if name in (".", ".."):
                lfn_parts, lfn_valid = [], False
                continue
            cluster = struct.unpack_from("<H", e, 26)[0] | (struct.unpack_from("<H", e, 20)[0] << 16)
            is_dir = bool(attr & ATTR_DIRECTORY)
            out.append(Entry(
                name=name, short_name=short, path=(prefix.rstrip("/") + "/" + name) if prefix else name,
                attr=attr, cluster=cluster, size=0 if is_dir else struct.unpack_from("<I", e, 28)[0],
                deleted=deleted, is_dir=is_dir,
                ctime=_dos_dt(struct.unpack_from("<H", e, 16)[0], struct.unpack_from("<H", e, 14)[0], e[13]),
                mtime=_dos_dt(struct.unpack_from("<H", e, 24)[0], struct.unpack_from("<H", e, 22)[0]),
                adate=_dos_dt(struct.unpack_from("<H", e, 18)[0], 0),
                lfn=bool(lfn_valid and lfn_parts), entry_offset=self.base + i,
            ))
            lfn_parts, lfn_valid = [], False
        return out

    def walk(self, max_depth: int = 8) -> list[Entry]:
        root = self.root_cluster if self.root_cluster else 0
        out: list[Entry] = []
        queue = [(root, "", 0)]
        seen: set[int] = set()
        while queue:
            cluster, prefix, depth = queue.pop(0)
            if depth > max_depth or (cluster in seen and cluster != 0):
                continue
            seen.add(cluster)
            for e in self.listdir(cluster, prefix):
                out.append(e)
                if e.is_dir and not e.deleted and e.cluster >= 2:
                    queue.append((e.cluster, e.path, depth + 1))
        return out

    # ------------------------------------------------------------------ info
    def info(self) -> dict:
        return {
            "path": self.path, "oem": self.oem, "label": self.label,
            "serial": f"{self.serial:08X}", "fs_type_label": self.fs_type_label,
            "fat_bits": self.fat_bits, "bytes_per_sector": self.bytes_per_sector,
            "sectors_per_cluster": self.spc, "cluster_size": self.cluster_size,
            "reserved_sectors": self.reserved, "num_fats": self.num_fats,
            "root_entries": self.root_entries, "fat_sectors": self.fat_sectors,
            "total_sectors": self.total_sectors, "total_clusters": self.total_clusters,
            "first_data_sector": self.first_data_sector,
            "volume_bytes": self.total_sectors * self.bytes_per_sector,
        }


def _safe_name(name: str) -> str:
    """Map a FAT name onto something every host file system accepts."""
    cleaned = "".join(ch if (ch.isalnum() or ch in "._-") else "_" for ch in name)
    cleaned = cleaned.rstrip(". ")   # Windows rejects trailing dots and spaces
    return cleaned or "unnamed"


def recover(vol: FatVolume, outdir: str | Path, entries: list[Entry] | None = None) -> list[dict]:
    """Write every deleted non-directory entry to ``outdir`` and describe the result."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []
    for e in (entries if entries is not None else vol.walk()):
        if not e.deleted or e.is_dir:
            continue
        data = vol.read_file(e)
        path = outdir / _safe_name(e.name)
        path.write_bytes(data)
        from ..core.hashutil import hash_bytes
        results.append({
            "path": e.path, "recovered_as": str(path), "declared_size": e.size,
            "recovered_size": len(data), "sha256": hash_bytes(data),
            "complete": len(data) == e.size and e.size > 0,
            "cluster": e.cluster, "mtime": e.mtime.isoformat() if e.mtime else None,
        })
    return results
