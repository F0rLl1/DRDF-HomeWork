"""Minimal pcap reader (course week 2).

Parses classic pcap (not pcapng), Ethernet II with optional 802.1Q tags, IPv4 and
IPv6, TCP/UDP, and extracts what a first-pass network review needs: conversations,
top talkers, DNS queries and HTTP Host headers. No external dependency, because
the point is to show the file format rather than to replace Wireshark.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from pathlib import Path

MAGICS = {
    b"\xa1\xb2\xc3\xd4": (">", 1e-6),   # written big-endian
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6),   # written little-endian
    b"\xa1\xb2\x3c\x4d": (">", 1e-9),   # nanosecond timestamps, big-endian
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9),   # nanosecond timestamps, little-endian
}

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"OPTIONS ", b"CONNECT ")


@dataclass
class Packet:
    index: int
    ts: float
    incl_len: int
    orig_len: int
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    proto: str = ""
    payload_len: int = 0
    flags: str = ""
    dns_query: str = ""
    http_host: str = ""


@dataclass
class Flow:
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    packets: int = 0
    bytes: int = 0
    first: float = 0.0
    last: float = 0.0

    @property
    def key(self) -> str:
        return f"{self.proto} {self.src}:{self.sport} -> {self.dst}:{self.dport}"


@dataclass
class Capture:
    path: str
    linktype: int = 0
    packets: list[Packet] = field(default_factory=list)

    def flows(self) -> list[Flow]:
        table: dict[tuple, Flow] = {}
        for p in self.packets:
            if not p.proto:
                continue
            key = (p.proto, p.src, p.sport, p.dst, p.dport)
            f = table.get(key)
            if f is None:
                f = Flow(p.proto, p.src, p.sport, p.dst, p.dport, first=p.ts, last=p.ts)
                table[key] = f
            f.packets += 1
            f.bytes += p.orig_len
            f.last = max(f.last, p.ts)
            f.first = min(f.first, p.ts)
        return sorted(table.values(), key=lambda f: -f.bytes)

    def summary(self) -> dict:
        flows = self.flows()
        protos: dict[str, int] = {}
        talkers: dict[str, int] = {}
        ports: dict[int, int] = {}
        for p in self.packets:
            protos[p.proto or "other"] = protos.get(p.proto or "other", 0) + 1
            if p.src:
                talkers[p.src] = talkers.get(p.src, 0) + p.orig_len
            if p.dport:
                ports[p.dport] = ports.get(p.dport, 0) + 1
        dns = sorted({p.dns_query for p in self.packets if p.dns_query})
        hosts = sorted({p.http_host for p in self.packets if p.http_host})
        ts = [p.ts for p in self.packets]
        return {
            "path": self.path, "packets": len(self.packets), "linktype": self.linktype,
            "flows": len(flows),
            "bytes": sum(p.orig_len for p in self.packets),
            "first": min(ts) if ts else None, "last": max(ts) if ts else None,
            "protocols": protos,
            "top_talkers": sorted(talkers.items(), key=lambda kv: -kv[1])[:5],
            "top_ports": sorted(ports.items(), key=lambda kv: -kv[1])[:8],
            "dns_queries": dns, "http_hosts": hosts,
            "flow_table": [f.__dict__ | {"key": f.key} for f in flows[:50]],
        }


def _ip(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def _tcp_flags(value: int) -> str:
    names = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U")]
    return "".join(n for bit, n in names if value & bit) or "-"


def _dns_name(payload: bytes, offset: int = 12) -> str:
    labels, hops = [], 0
    while offset < len(payload) and hops < 32:
        length = payload[offset]
        if length == 0:
            break
        if length & 0xC0:  # compression pointer; queries never use it, stop
            break
        labels.append(payload[offset + 1:offset + 1 + length].decode("ascii", "replace"))
        offset += 1 + length
        hops += 1
    return ".".join(labels)


def _http_host(payload: bytes) -> str:
    if not payload.startswith(HTTP_METHODS):
        return ""
    head = payload.split(b"\r\n\r\n", 1)[0]
    for line in head.split(b"\r\n")[1:]:
        if line.lower().startswith(b"host:"):
            return line.split(b":", 1)[1].strip().decode("ascii", "replace")
    return ""


def _parse_packet(index: int, ts: float, data: bytes, linktype: int) -> Packet:
    pkt = Packet(index=index, ts=ts, incl_len=len(data), orig_len=len(data))
    if linktype != 1 or len(data) < 14:
        return pkt
    ethertype = struct.unpack_from(">H", data, 12)[0]
    off = 14
    while ethertype == 0x8100 and len(data) >= off + 4:  # VLAN
        ethertype = struct.unpack_from(">H", data, off + 2)[0]
        off += 4
    if ethertype == 0x0800 and len(data) >= off + 20:
        ihl = (data[off] & 0x0F) * 4
        proto = data[off + 9]
        pkt.src, pkt.dst = _ip(data[off + 12:off + 16]), _ip(data[off + 16:off + 20])
        transport = off + ihl
        if proto == 6 and len(data) >= transport + 20:
            pkt.proto = "TCP"
            pkt.sport, pkt.dport = struct.unpack_from(">HH", data, transport)
            doff = (data[transport + 12] >> 4) * 4
            pkt.flags = _tcp_flags(data[transport + 13])
            payload = data[transport + doff:]
            pkt.payload_len = len(payload)
            pkt.http_host = _http_host(payload)
            if not pkt.http_host:
                for port in (pkt.dport, pkt.sport):
                    if port in (80, 8080, 8000):
                        pkt.http_host = _http_host(payload)
        elif proto == 17 and len(data) >= transport + 8:
            pkt.proto = "UDP"
            pkt.sport, pkt.dport = struct.unpack_from(">HH", data, transport)
            payload = data[transport + 8:]
            pkt.payload_len = len(payload)
            if 53 in (pkt.dport, pkt.sport) and len(payload) >= 13:
                pkt.dns_query = _dns_name(payload)
        elif proto == 1:
            pkt.proto = "ICMP"
    elif ethertype == 0x86DD and len(data) >= off + 40:
        pkt.src, pkt.dst = _ip(data[off + 8:off + 24]), _ip(data[off + 24:off + 40])
        next_header = data[off + 6]
        transport = off + 40
        if next_header == 6 and len(data) >= transport + 20:
            pkt.proto = "TCP"
            pkt.sport, pkt.dport = struct.unpack_from(">HH", data, transport)
            doff = (data[transport + 12] >> 4) * 4
            pkt.flags = _tcp_flags(data[transport + 13])
            pkt.payload_len = max(0, len(data) - transport - doff)
        elif next_header == 17 and len(data) >= transport + 8:
            pkt.proto = "UDP"
            pkt.sport, pkt.dport = struct.unpack_from(">HH", data, transport)
            pkt.payload_len = max(0, len(data) - transport - 8)
    return pkt


def read_pcap(path: str | Path, limit: int = 200_000) -> Capture:
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("file shorter than a pcap global header")
    magic = data[:4]
    if magic not in MAGICS:
        raise ValueError(f"not a classic pcap file (magic {magic.hex()})")
    endian, scale = MAGICS[magic]
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    cap = Capture(path=str(path), linktype=linktype)
    off, index = 24, 0
    while off + 16 <= len(data) and index < limit:
        ts_sec, ts_frac, incl, orig = struct.unpack_from(endian + "IIII", data, off)
        off += 16
        if off + incl > len(data):
            break
        raw = data[off:off + incl]
        off += incl
        pkt = _parse_packet(index, ts_sec + ts_frac * scale, raw, linktype)
        pkt.orig_len = orig
        cap.packets.append(pkt)
        index += 1
    return cap
