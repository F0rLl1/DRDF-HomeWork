"""Image forensics: metadata, quantization tables, error level analysis.

Two questions this module answers, both from the image-forensics week:

1. *Where has this image been?*  EXIF (camera, software, timestamps), and the
   JPEG quantization tables, which act as a soft fingerprint of the encoder and
   its quality setting. Two images that were edited in different tools usually
   carry different tables even after a re-save at "the same" quality.
2. *Which regions were touched last?*  Error level analysis re-saves the image at a
   known quality and measures the per-pixel difference; regions that were pasted
   or re-compressed at a different quality stand out.
"""

from __future__ import annotations

import hashlib
import io
import math
from pathlib import Path

# IJG standard luminance table, used to invert the quality scaling.
STD_LUMA = [
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
]


def _require_pil():
    try:
        from PIL import Image  # noqa: F401
    except ImportError as exc:  # pragma: no cover - environment dependent
        raise RuntimeError("the img module needs Pillow: pip install dfkit[image]") from exc


def exif(path: str | Path) -> dict:
    _require_pil()
    from PIL import Image, ExifTags

    with Image.open(path) as im:
        raw = im.getexif()
        tags = {ExifTags.TAGS.get(k, str(k)): v for k, v in raw.items()}
        try:
            gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in raw.get_ifd(0x8825).items()}
        except Exception:  # noqa: BLE001 - malformed EXIF is common
            gps = {}
    for key in ("DateTime", "DateTimeOriginal", "DateTimeDigitized", "Make", "Model", "Software"):
        if key in tags and isinstance(tags[key], bytes):
            tags[key] = tags[key].decode("ascii", "replace").strip("\x00")
    return {"tags": tags, "gps": gps}


def quality_estimate(table: list[int]) -> int:
    """Invert the IJG scaling to an approximate quality factor."""
    ratios = [t / s for t, s in zip(table, STD_LUMA) if s]
    if not ratios:
        return 0
    ratios.sort()
    scale = ratios[len(ratios) // 2] * 100
    if scale <= 0:
        return 0
    # IJG: scale = 5000/q below 50, 200-2q at or above 50.
    q = (200 - scale) / 2 if scale < 100 else 5000 / scale
    return max(1, min(100, int(round(q))))


def jpeg_profile(path: str | Path) -> dict:
    _require_pil()
    from PIL import Image

    from ..carve import jpeg as jpegparse

    data = Path(path).read_bytes()
    with Image.open(io.BytesIO(data)) as im:
        tables = {k: list(v) for k, v in (im.quantization or {}).items()}
        size = im.size
        mode = im.mode
    parsed = jpegparse.quantization_tables(data)
    if not tables:
        tables = {t["id"]: t["values"] for t in parsed}
    digest = hashlib.sha256()
    for tid in sorted(tables):
        digest.update(bytes(tables[tid]))
    return {
        "path": str(path),
        "size": list(size),
        "mode": mode,
        "bytes": len(data),
        "quantization_tables": tables,
        "table_sha256": digest.hexdigest().upper(),
        "quality_estimate": quality_estimate(tables.get(0, [])) if tables else 0,
        "table_count": len(tables),
    }


def compare_profiles(profiles: list[dict]) -> dict:
    """Group images by quantization-table fingerprint."""
    groups: dict[str, list[str]] = {}
    for p in profiles:
        groups.setdefault(p["table_sha256"], []).append(Path(p["path"]).name)
    return {
        "distinct_fingerprints": len(groups),
        "groups": [{"table_sha256": k, "files": v,
                    "quality_estimate": next(p["quality_estimate"] for p in profiles if p["table_sha256"] == k)}
                   for k, v in groups.items()],
    }


def ela(path: str | Path, out_path: str | Path, quality: int = 90, scale: int = 12) -> dict:
    """Error level analysis: re-save at ``quality`` and amplify the difference."""
    _require_pil()
    from PIL import Image, ImageChops

    with Image.open(path) as im:
        original = im.convert("RGB")
        buffer = io.BytesIO()
        original.save(buffer, format="JPEG", quality=quality)
        buffer.seek(0)
        with Image.open(buffer) as recompressed:
            diff = ImageChops.difference(original, recompressed.convert("RGB"))
    amplified = diff.point(lambda v: min(255, int(v * scale)))
    amplified.save(out_path)
    hist = amplified.convert("L").histogram()
    total = sum(hist) or 1
    mean = sum(i * c for i, c in enumerate(hist)) / total
    # Fraction of pixels above a fixed threshold: a coarse "how much stands out".
    hot = sum(hist[48:]) / total
    return {
        "source": str(path), "output": str(out_path), "quality": quality, "scale": scale,
        "mean_error": round(mean, 2), "hot_fraction": round(hot, 4),
        "std_error": round(math.sqrt(sum((i - mean) ** 2 * c for i, c in enumerate(hist)) / total), 2),
    }


# ------------------------------------------------------------------ PNG / BMP
def image_info(path: str | Path) -> dict:
    """Generic container facts for non-JPEG inputs (used by the report module)."""
    _require_pil()
    from PIL import Image

    with Image.open(path) as im:
        return {
            "path": str(path), "format": im.format, "size": list(im.size), "mode": im.mode,
            "frames": getattr(im, "n_frames", 1),
        }
