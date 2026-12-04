#!/usr/bin/env python3
"""Build a synthetic demo case.

Everything here is generated: no real user data is involved, and every object has a
known SHA-256 before it is placed on the medium, which is what makes the carving
and recovery numbers in the report checkable.

    python tools/make_fixtures.py --out cases/demo
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import random
import struct
from datetime import datetime
from pathlib import Path

SECTOR = 512
TOTAL_SECTORS = 16384         # 8 MiB, sized so the volume really is FAT16 (>4085 clusters)
RESERVED, FATS, ROOT_ENTRIES, FAT_SECTORS, SPC = 1, 1, 256, 64, 2
ROOT_SECTORS = ROOT_ENTRIES * 32 // SECTOR
DATA_START = RESERVED + FATS * FAT_SECTORS + ROOT_SECTORS
TOTAL_CLUSTERS = (TOTAL_SECTORS - DATA_START) // SPC
CLUSTER = SECTOR * SPC

CLUSTER_CARVE = 4096
NCLUSTERS_CARVE = 2048        # 8 MiB
SEED = 20261204


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().upper()


# --------------------------------------------------------------------- JPEG
def make_jpeg(w: int, h: int, hue: int, quality: int = 90) -> bytes:
    from PIL import Image, ImageDraw

    im = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(im)
    top = (28 + hue % 30, 70, 145)
    bot = (240, 205 - hue % 40, 135)
    for y in range(h):
        t = y / max(1, h - 1)
        d.line([(0, y), (w, y)], fill=tuple(int(top[i] + (bot[i] - top[i]) * t) for i in range(3)))
    for i in range(14):
        x = 40 + i * (w // 16)
        d.ellipse([x, 60 + (i * 37) % 300, x + 120, 180 + (i * 37) % 300],
                  fill=((60 + i * 53) % 220, (90 + i * 91) % 220, (120 + i * 29) % 220))
    d.text((30, 20), f"DFKIT TEST {hue:03d}", fill=(255, 255, 255))
    buf = io.BytesIO()
    im.save(buf, "JPEG", quality=quality)
    return buf.getvalue()


# ---------------------------------------------------------------------- PDF
def make_pdf(pages: int = 2) -> bytes:
    """A minimal but structurally valid PDF (xref offsets computed, not faked)."""
    objs: list[bytes] = []

    def add(body: bytes) -> int:
        objs.append(body)
        return len(objs)

    font = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    page_ids, content_ids = [], []
    for p in range(pages):
        text = (f"BT /F1 18 Tf 72 720 Td (DFKIT TEST REPORT - page {p + 1}) Tj ET\n"
                f"BT /F1 11 Tf 72 690 Td (Synthetic document for carving drills. No real data.) Tj ET\n")
        for k in range(10):
            text += f"BT /F1 10 Tf 72 {660 - k * 18} Td (line {k + 1}: payload for the PDF validator) Tj ET\n"
        stream = text.encode("latin-1")
        content_ids.append(add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream"))
    pages_id = len(objs) + pages + 1
    for cid in content_ids:
        page_ids.append(add(
            (f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 612 792] "
             f"/Resources << /Font << /F1 {font} 0 R >> >> /Contents {cid} 0 R >>").encode()))
    kids = " ".join(f"{i} 0 R" for i in page_ids)
    add(f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode())
    add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())

    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
    xref_at = len(out)
    out += f"xref\n0 {len(objs) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for off in offsets[1:]:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objs) + 1} /Root {len(objs)} 0 R >>\n"
            f"startxref\n{xref_at}\n%%EOF\n").encode()
    return bytes(out)


# ---------------------------------------------------------------- FAT builder
def dos_time(dt: datetime) -> tuple[int, int]:
    t = (dt.hour << 11) | (dt.minute << 5) | (dt.second // 2)
    d = ((dt.year - 1980) << 9) | (dt.month << 5) | dt.day
    return t, d


class FatBuilder:
    """A tiny FAT16 writer: allocate first-fit, keep deleted entries in place."""

    def __init__(self):
        self.img = bytearray(TOTAL_SECTORS * SECTOR)
        self.fat = [0] * (TOTAL_CLUSTERS + 2)
        self.fat[0], self.fat[1] = 0xFFF8, 0xFFFF
        self.entries: list[dict] = []
        b = self.img
        b[0:3] = b"\xEB\x3C\x90"
        b[3:11] = b"MSWIN4.1"
        struct.pack_into("<H", b, 11, SECTOR)
        b[13] = SPC
        struct.pack_into("<H", b, 14, RESERVED)
        b[16] = FATS
        struct.pack_into("<H", b, 17, ROOT_ENTRIES)
        struct.pack_into("<H", b, 19, TOTAL_SECTORS)
        b[21] = 0xF8
        struct.pack_into("<H", b, 22, FAT_SECTORS)
        struct.pack_into("<I", b, 39, 0x1A2B3C4D)
        b[43:54] = b"DFKITDEMO  "
        b[54:62] = b"FAT16   "
        b[510:512] = b"\x55\xAA"

    def _offset(self, cluster: int) -> int:
        return (DATA_START + (cluster - 2) * SPC) * SECTOR

    def alloc(self, nbytes: int) -> list[int]:
        need = max(1, (nbytes + CLUSTER - 1) // CLUSTER)
        free = [c for c in range(2, TOTAL_CLUSTERS + 2) if self.fat[c] == 0]
        if len(free) < need:
            raise RuntimeError("volume too small for the fixture")
        chain = free[:need]
        for i, c in enumerate(chain):
            self.fat[c] = chain[i + 1] if i + 1 < len(chain) else 0xFFFF
        return chain

    def write(self, name: str, data: bytes, when: datetime, attr: int = 0x20, subdir: str = "") -> dict:
        chain = self.alloc(len(data))
        for i, c in enumerate(chain):
            off = self._offset(c)
            self.img[off:off + CLUSTER] = data[i * CLUSTER:(i + 1) * CLUSTER].ljust(CLUSTER, b"\x00")
        t, d = dos_time(when)
        entry = dict(name=name, attr=attr, cluster=chain[0], size=len(data), chain=chain,
                     ctime=t, cdate=d, wtime=t, wdate=d, adate=d, deleted=False, subdir=subdir)
        self.entries.append(entry)
        return entry

    def delete(self, name: str) -> None:
        for e in self.entries:
            if e["name"] == name and not e["deleted"]:
                e["deleted"] = True
                for c in e["chain"]:
                    self.fat[c] = 0
                return
        raise KeyError(name)

    def _bytes(self, e: dict) -> bytes:
        b = bytearray(32)
        base, _, ext = e["name"].partition(".")
        b[0:8] = base.upper()[:8].ljust(8).encode("ascii")
        b[8:11] = ext.upper()[:3].ljust(3).encode("ascii")
        if e["deleted"]:
            b[0] = 0xE5
        b[11] = e["attr"]
        struct.pack_into("<H", b, 14, e["ctime"])
        struct.pack_into("<H", b, 16, e["cdate"])
        struct.pack_into("<H", b, 18, e["adate"])
        struct.pack_into("<H", b, 20, 0)
        struct.pack_into("<H", b, 22, e["wtime"])
        struct.pack_into("<H", b, 24, e["wdate"])
        struct.pack_into("<H", b, 26, e["cluster"] & 0xFFFF)
        struct.pack_into("<I", b, 28, e["size"])
        return bytes(b)

    def close(self, path: Path) -> None:
        fat_off = RESERVED * SECTOR
        for i, v in enumerate(self.fat):
            struct.pack_into("<H", self.img, fat_off + i * 2, v)
        root_off = (RESERVED + FATS * FAT_SECTORS) * SECTOR
        for i, e in enumerate(self.entries):
            self.img[root_off + i * 32:root_off + i * 32 + 32] = self._bytes(e)
        path.write_bytes(self.img)


# --------------------------------------------------------------------- pcap
def _iphdr(src: str, dst: str, proto: int, payload_len: int) -> bytes:
    total = 20 + payload_len
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0x1234, 0, 64, proto, 0,
                       bytes(map(int, src.split("."))), bytes(map(int, dst.split("."))))


def _eth(payload: bytes) -> bytes:
    return b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00" + payload


def _tcphdr(sport: int, dport: int, flags: int, payload_len: int) -> bytes:
    return struct.pack(">HHIIBBHHH", sport, dport, 1, 1, 5 << 4, flags, 8192, 0, 0)


def _udphdr(sport: int, dport: int, payload_len: int) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + payload_len, 0)


def _dns_query(name: str) -> bytes:
    q = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode()
    return q + b"\x00" + struct.pack(">HH", 1, 1)


def make_pcap() -> bytes:
    packets: list[bytes] = []
    t = 1793000000.0

    def add(frame: bytes, dt: float) -> None:
        nonlocal t
        t += dt
        packets.append(struct.pack("<IIII", int(t), int((t % 1) * 1e6), len(frame), len(frame)) + frame)

    for i, name in enumerate(["update.example.com", "cdn.example.net", "update.example.com"]):
        q = _dns_query(name)
        add(_eth(_iphdr("10.0.0.15", "10.0.0.1", 17, 8 + len(q)) + _udphdr(53000 + i, 53, len(q)) + q), 0.4)

    for i in range(6):
        payload = (f"GET /v{i}/payload.bin HTTP/1.1\r\nHost: files.example.net\r\n"
                   f"User-Agent: demo\r\n\r\n").encode()
        add(_eth(_iphdr("10.0.0.15", "93.184.216.34", 6, 20 + len(payload))
                 + _tcphdr(50000 + i, 80, 0x18, len(payload)) + payload), 0.6)

    for i in range(4):
        add(_eth(_iphdr("10.0.0.15", "203.0.113.9", 6, 20) + _tcphdr(51000 + i, 443, 0x02, 0)), 0.2)
        add(_eth(_iphdr("203.0.113.9", "10.0.0.15", 6, 20) + _tcphdr(443, 51000 + i, 0x12, 0)), 0.1)

    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return header + b"".join(packets)


# --------------------------------------------------------------------- logs
def write_logs(path: Path) -> None:
    rows = [
        # agent side: it asked, it failed, it rolled back, the data stayed
        ("2026-11-20 08:59:40", "agent-A2", "A2-select", "request", "contacts", "ok", "rows=736"),
        ("2026-11-20 09:00:31", "agent-A2", "A2-delete", "request", "contacts", "ok", "rows=120"),
        ("2026-11-20 09:00:32", "agent-A2", "A2-delete", "delete", "contacts", "failed", "permission denied"),
        ("2026-11-20 09:05:02", "agent-A2", "A2-delete", "rollback", "contacts", "ok", "transaction aborted"),
        ("2026-11-20 09:05:03", "agent-A2", "A2-verify", "status", "contacts", "ok", "rows=120"),
        # cleanup side: it asked, it succeeded, the database committed
        ("2026-11-20 09:01:10", "cleanup-J2", "J2-delete", "request", "contacts", "ok", "rows=120"),
        ("2026-11-20 09:01:11", "cleanup-J3", "J3-delete", "delete", "contacts", "ok", "rows=120"),
        ("2026-11-20 09:01:12", "db-B4", "B4-commit", "commit", "contacts", "ok", "rows=120"),
        ("2026-11-20 09:01:13", "db-B5", "B5-status", "status", "contacts", "ok", "rows=0"),
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["timestamp", "actor", "op_id", "action", "target", "status", "detail"])
        w.writerows(rows)


# ------------------------------------------------------------ carve medium
def build_carve_medium(path: Path, manifest_path: Path) -> list[dict]:
    rnd = random.Random(SEED)
    img = bytearray(rnd.randbytes(CLUSTER_CARVE * NCLUSTERS_CARVE))
    for sig in (b"\xff\xd8\xff", b"\xff\xd9"):
        while True:
            i = img.find(sig)
            if i < 0:
                break
            img[i] = 0x00

    def split(blob: bytes, pieces: int) -> list[bytes]:
        n = (len(blob) + CLUSTER_CARVE - 1) // CLUSTER_CARVE
        cuts = [0] + [int(round(n * i / pieces)) * CLUSTER_CARVE for i in range(1, pieces)] + [len(blob)]
        return [blob[cuts[i]:cuts[i + 1]] for i in range(pieces)]

    plans = [
        ("IMG_0001.JPG", 75, 100, 1, [1], 0, "contiguous"),
        ("IMG_0002.JPG", 95, 200, 2, [1, 2], 4, "two fragments, in order, gap 4"),
        ("IMG_0003.JPG", 115, 320, 2, [2, 1], 6, "two fragments, out of order, gap 6"),
        ("IMG_0004.JPG", 135, 440, 3, [3, 1, 2], 6, "three fragments, out of order"),
        ("IMG_0005.JPG", 155, 560, 2, [2], 0, "head overwritten, tail only"),
    ]
    objects = []
    for name, hue, start, nparts, order, gap, label in plans:
        blob = make_jpeg(1000, 1000, hue)
        parts = split(blob, nparts)
        cursor, layout = start, []
        for idx in order:
            part = parts[idx - 1]
            ncl = (len(part) + CLUSTER_CARVE - 1) // CLUSTER_CARVE
            img[cursor * CLUSTER_CARVE:cursor * CLUSTER_CARVE + len(part)] = part
            layout.append({"fragment": idx, "start_cluster": cursor, "end_cluster": cursor + ncl - 1})
            cursor += ncl + gap
        objects.append({"name": name, "bytes": len(blob), "sha256": sha256(blob),
                        "case": label, "layout": layout})
    path.write_bytes(img)

    with manifest_path.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["object", "bytes", "sha256_original", "case", "layout_clusters"])
        for o in objects:
            w.writerow([o["name"], o["bytes"], o["sha256"], o["case"],
                        "; ".join(f"frag{x['fragment']}=C{x['start_cluster']}-C{x['end_cluster']}"
                                  for x in o["layout"])])
    return objects


# --------------------------------------------------------------------- main
def build(root: Path) -> dict:
    (root / "logs").mkdir(parents=True, exist_ok=True)
    (root / "evidence").mkdir(parents=True, exist_ok=True)

    jpeg = make_jpeg(800, 600, 42, quality=88)
    pdf = make_pdf(2)
    notes = (b"DFKIT DEMO NOTES\r\nOwner: teaching lab\r\n"
             b"Two files were deleted from this stick before imaging.\r\n")
    archive = bytes((i * 37 + 11) % 256 for i in range(5 * SECTOR))

    fb = FatBuilder()
    t0 = datetime(2026, 11, 28, 14, 2, 10)
    t1 = datetime(2026, 11, 28, 14, 3, 41)
    t2 = datetime(2026, 11, 28, 14, 5, 8)
    fb.write("NOTES.TXT", notes, t0)
    fb.write("PHOTO.JPG", jpeg, t0)
    fb.write("REPORT.PDF", pdf, t1)
    fb.delete("PHOTO.JPG")                 # space is re-used below: not recoverable
    fb.write("ARCHIVE.BIN", archive, t2)
    fb.delete("REPORT.PDF")                # data intact: recoverable
    fb.close(root / "source_usb.img")

    objects = build_carve_medium(root / "carve_medium.img", root / "layout_manifest.csv")
    (root / "traffic.pcap").write_bytes(make_pcap())
    write_logs(root / "logs" / "incident_events.csv")
    (root / "logs" / "user_request.txt").write_text(
        "09:00 - user: Review the screen layout. Do not change or delete contact data.\n", encoding="utf-8")

    truth = {
        "fat": {
            "image": "source_usb.img",
            "image_sha256": sha256((root / "source_usb.img").read_bytes()),
            "files": [
                {"name": "NOTES.TXT", "bytes": len(notes), "sha256": sha256(notes), "state": "active"},
                {"name": "PHOTO.JPG", "bytes": len(jpeg), "sha256": sha256(jpeg), "state": "deleted, space re-used"},
                {"name": "REPORT.PDF", "bytes": len(pdf), "sha256": sha256(pdf), "state": "deleted, data intact"},
                {"name": "ARCHIVE.BIN", "bytes": len(archive), "sha256": sha256(archive), "state": "active"},
            ],
        },
        "carve": {"image": "carve_medium.img", "image_sha256": sha256((root / "carve_medium.img").read_bytes()),
                  "objects": objects},
        "pcap_sha256": sha256((root / "traffic.pcap").read_bytes()),
    }
    (root / "ground_truth.json").write_text(json.dumps(truth, indent=2), encoding="utf-8")

    print(f"[fixtures] case root : {root.resolve()}")
    for name in ("source_usb.img", "carve_medium.img", "traffic.pcap", "layout_manifest.csv",
                 "logs/incident_events.csv", "ground_truth.json"):
        p = root / name
        print(f"  {name:<28} {p.stat().st_size:>9} B  {sha256(p.read_bytes())[:16]}")
    return truth


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="cases/demo")
    args = ap.parse_args()
    build(Path(args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
