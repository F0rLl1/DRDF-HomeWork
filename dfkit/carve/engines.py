"""Carving engines.

Three strategies over one validator, so that a comparison isolates the *search*
rather than the acceptance test:

``hf``     header/footer (Foremost/Scalpel style): contiguous object only
``bgc``    bifragment gap carving (Garfinkel 2007): split point + gap size, the
           fragments kept in file order
``rbooc``  run-based out-of-order carving: segment the medium into maximal legal
           entropy runs, then test permutations of up to three runs, keeping the
           arrangement that accounts for the most bytes

``hf`` and ``bgc`` work for any registered signature; ``rbooc`` needs a signature
whose data stream has a cheap legality rule, which is why it is enabled for JPEG.
"""

from __future__ import annotations

import csv
import time
from dataclasses import dataclass, field
from pathlib import Path

from ..core.hashutil import hash_bytes
from . import jpeg
from .signatures import SIGNATURES, Signature

DEFAULT_CLUSTER = 4096
WINDOW = 96      # clusters searched around a header (96 * 4 KiB = 384 KiB)
GMAX = 8         # largest gap tested by BGC, in clusters


@dataclass
class Carved:
    algo: str
    index: int
    signature: str
    header_offset: int
    blob: bytes | None = None
    segments: list[tuple[int, int]] = field(default_factory=list)
    attempts: int = 0
    valids: int = 0
    elapsed_ms: float = 0.0
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.blob is not None

    def row(self) -> dict:
        return {
            "algo": self.algo, "index": self.index, "signature": self.signature,
            "header_offset": self.header_offset,
            "bytes": len(self.blob) if self.blob else 0,
            "sha256": hash_bytes(self.blob).upper() if self.blob else "",
            "segments": "|".join(f"{a}:{b}" for a, b in self.segments),
            "attempts": self.attempts, "valids": self.valids,
            "ms": round(self.elapsed_ms, 1), "valid": self.ok, "reason": self.reason,
        }


class Medium:
    def __init__(self, path: str | Path, cluster: int = DEFAULT_CLUSTER):
        with open(path, "rb") as f:
            self.data = f.read()
        self.path = str(path)
        self.csize = cluster
        self.nclusters = (len(self.data) + cluster - 1) // cluster
        self._runs: list[dict] | None = None

    # ------------------------------------------------------------- indexing
    def headers(self, sig: Signature) -> list[int]:
        return sig.find_headers(self.data)

    def footers(self, sig: Signature) -> list[int]:
        return sig.find_footers(self.data)

    def runs(self) -> list[dict]:
        """Maximal runs of legal JPEG entropy data, one linear pass over the medium.

        A run is at least half a cluster long so that isolated filler bytes do not
        become candidates.
        """
        if self._runs is not None:
            return self._runs
        c_size, data, n = self.csize, self.data, len(self.data)
        runs, c = [], 0
        while c * c_size < n:
            start = c * c_size
            end, eoi = jpeg.scan_entropy(data, start, min(n, start + 64 * c_size))
            if eoi and end - start >= 8:
                runs.append({"start": start, "end": end, "eoi": True, "cluster": c})
                c = max(c + 1, (end + c_size - 1) // c_size)
            elif (end // c_size) * c_size - start >= c_size // 2:
                aligned = (end // c_size) * c_size
                runs.append({"start": start, "end": aligned, "eoi": False, "cluster": c})
                c = max(c + 1, aligned // c_size)
            else:
                c += 1
        self._runs = runs
        return runs


def _accept(sig: Signature, blob: bytes) -> dict:
    if len(blob) > sig.max_size:
        return {"ok": False, "reason": "exceeds size ceiling"}
    return sig.validate(blob)


# ------------------------------------------------------------------------- HF
def carve_hf(medium: Medium, sig: Signature) -> list[Carved]:
    out: list[Carved] = []
    for header in medium.headers(sig):
        item = Carved("hf", len(out), sig.name, header)
        t0 = time.perf_counter()
        item.attempts = 1
        for end in medium.footers(sig)[:64]:
            if end <= header or end - header > sig.max_size:
                continue
            blob = medium.data[header:end]
            verdict = _accept(sig, blob)
            if verdict["ok"]:
                item.blob, item.valids, item.segments = blob, 1, [(header, end)]
                break
            item.reason = verdict["reason"]
        if item.blob is None and not item.reason:
            item.reason = "no footer after header"
        item.elapsed_ms = (time.perf_counter() - t0) * 1000
        out.append(item)
    return out


# ------------------------------------------------------------------------ BGC
def carve_bgc(medium: Medium, sig: Signature, gmax: int = GMAX, window: int = WINDOW,
              select: str = "first") -> list[Carved]:
    out: list[Carved] = []
    footers = medium.footers(sig)
    for header in medium.headers(sig):
        item = Carved("bgc", len(out), sig.name, header)
        t0 = time.perf_counter()
        base = header // medium.csize
        best: bytes | None = None
        best_segments: list[tuple[int, int]] = []
        first_valid: bytes | None = None

        # stage 1: contiguous
        for end in footers[:64]:
            if end <= header or end - header > sig.max_size:
                continue
            item.attempts += 1
            blob = medium.data[header:end]
            if _accept(sig, blob)["ok"]:
                item.valids += 1
                first_valid, best = blob, blob
                best_segments = [(header, end)]
                break

        if select == "first" and first_valid is not None:
            item.blob, item.segments = first_valid, best_segments
            item.elapsed_ms = (time.perf_counter() - t0) * 1000
            out.append(item)
            continue

        # stage 2: split point + gap, fragments kept in file order
        for p in range(1, window):
            head_end = (base + p) * medium.csize
            if head_end > len(medium.data):
                break
            for g in range(1, gmax + 1):
                tail_start = head_end + g * medium.csize
                if tail_start >= len(medium.data):
                    break
                for end in footers:
                    if end <= tail_start or end - header > sig.max_size:
                        continue
                    item.attempts += 1
                    blob = medium.data[header:head_end] + medium.data[tail_start:end]
                    if _accept(sig, blob)["ok"]:
                        item.valids += 1
                        if first_valid is None:
                            first_valid = blob
                        if best is None or len(blob) > len(best):
                            best = blob
                            best_segments = [(header, head_end), (tail_start, end)]
                        break
        item.blob = first_valid if select == "first" else best
        item.segments = best_segments
        if item.blob is None:
            item.reason = f"no split/gap combination validated ({item.attempts} tries)"
        item.elapsed_ms = (time.perf_counter() - t0) * 1000
        out.append(item)
    return out


# ---------------------------------------------------------------------- RB-OOC
def carve_rbooc(medium: Medium, sig: Signature, max_frag: int = 3, window: int = WINDOW) -> list[Carved]:
    out: list[Carved] = []
    if not sig.ooc:
        raise ValueError(f"signature {sig.name} does not expose a legality rule for run segmentation")
    all_runs = medium.runs()
    for header in medium.headers(sig):
        item = Carved("rbooc", len(out), sig.name, header)
        t0 = time.perf_counter()
        head_start = jpeg.header_end(medium.data, header)
        if head_start is None:
            item.reason = "header unparsable"
            item.elapsed_ms = (time.perf_counter() - t0) * 1000
            out.append(item)
            continue
        end1, eoi1 = jpeg.scan_entropy(medium.data, head_start, min(len(medium.data), head_start + 64 * medium.csize))
        head_end = end1 if eoi1 else (end1 // medium.csize) * medium.csize
        if head_end <= header:
            item.reason = "empty head fragment"
            item.elapsed_ms = (time.perf_counter() - t0) * 1000
            out.append(item)
            continue
        head = {"start": head_start, "end": head_end, "eoi": eoi1, "cluster": head_start // medium.csize}
        head_cluster = header // medium.csize
        candidates = [r for r in all_runs
                      if (r["end"] <= header or r["start"] >= head_end)
                      and abs(r["cluster"] - head_cluster) <= window]
        best: list[bytes | None] = [None]
        best_seq: list[list[tuple[int, int]]] = [[]]

        def attempt(seq: list[dict]) -> None:
            if not seq[-1]["eoi"]:
                return
            blob = medium.data[header:head["start"]]
            for run in seq:
                blob += medium.data[run["start"]:run["end"]]
            if len(blob) > sig.max_size:
                return
            item.attempts += 1
            if _accept(sig, blob)["ok"]:
                item.valids += 1
                if best[0] is None or len(blob) > len(best[0]):
                    best[0] = blob
                    best_seq[0] = [(header, head["start"])] + [(r["start"], r["end"]) for r in seq]

        attempt([head])
        for a in candidates:
            attempt([head, a])
        if max_frag >= 3:
            for a in candidates:
                for b in candidates:
                    if a is not b:
                        attempt([head, a, b])
        item.blob, item.segments = best[0], best_seq[0]
        if item.blob is None:
            item.reason = f"no run permutation validated ({item.attempts} tries, {len(candidates)} runs)"
        item.elapsed_ms = (time.perf_counter() - t0) * 1000
        out.append(item)
    return out


ENGINES = {"hf": carve_hf, "bgc": carve_bgc, "rbooc": carve_rbooc}


# --------------------------------------------------------------------- output
def save(medium: Medium, items: list[Carved], outdir: str | Path, sig: Signature) -> list[dict]:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for item in items:
        row = item.row()
        if item.ok:
            path = outdir / f"{sig.name}_{item.algo}_{item.index:03d}.{sig.ext}"
            path.write_bytes(item.blob)
            row["file"] = path.name
        rows.append(row)
    return rows


def write_manifest(rows: list[dict], path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fields = ["algo", "index", "signature", "header_offset", "bytes", "sha256",
              "segments", "attempts", "valids", "ms", "valid", "reason", "file"]
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def run(medium_path: str | Path, algo: str, signature: str = "jpeg", cluster: int = DEFAULT_CLUSTER,
        outdir: str | Path | None = None, gmax: int = GMAX, window: int = WINDOW) -> list[dict]:
    sig = SIGNATURES[signature]
    medium = Medium(medium_path, cluster)
    if algo == "bgc":
        items = carve_bgc(medium, sig, gmax=gmax, window=window)
    elif algo == "rbooc":
        items = carve_rbooc(medium, sig, window=window)
    elif algo == "hf":
        items = carve_hf(medium, sig)
    else:
        raise KeyError(f"unknown algorithm: {algo}")
    if outdir:
        return save(medium, items, outdir, sig)
    return [i.row() for i in items]
