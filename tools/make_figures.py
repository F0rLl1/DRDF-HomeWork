#!/usr/bin/env python3
"""Render console transcripts and the architecture diagram for the report.

    python tools/make_figures.py --case cases/demo

Console figures are drawn from the real stdout captured during the demo run
(``cases/demo/logs/*.txt``), so the text in a figure is the text the tool printed.
"""

from __future__ import annotations

import argparse
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

WIDTH = 1100
PAD = 16
LINE_H = 23
BAR_H = 34
BG = (30, 30, 30)
FG = (212, 212, 212)
DIM = (128, 128, 128)
ACCENT = (78, 201, 176)
WARN = (244, 135, 113)
OK = (106, 197, 126)
BLUE = (86, 156, 214)

FONT_CANDIDATES = [
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\cour.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def mono(size: int = 15):
    for path in FONT_CANDIDATES:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def _colour(line: str) -> tuple[int, int, int]:
    low = line.lower()
    if line.startswith("==") or line.startswith("[fixtures]") or line.startswith("[carve]"):
        return ACCENT
    if "false" in low or "failed" in low or "no rows" in low:
        return WARN
    if " true" in low or low.endswith("ok") or "verified" in low:
        return OK
    if line.startswith("PS>"):
        return BLUE
    if set(line.strip()) <= {"-", " "} and line.strip():
        return DIM
    return FG


def render_console(text: str, title: str, out_path: Path, width: int = WIDTH) -> Path:
    font = mono(16)
    lines: list[str] = []
    for raw in text.replace("\t", "    ").splitlines():
        if not raw.strip():
            lines.append("")
            continue
        lines.extend(textwrap.wrap(raw, width=112, subsequent_indent="    ") or [""])
    height = BAR_H + PAD * 2 + LINE_H * (len(lines) + 1)
    img = Image.new("RGB", (width, height), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, width, BAR_H - 1], fill=(45, 45, 48))
    for i, colour in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([14 + i * 20, 12, 26 + i * 20, 24], fill=colour)
    d.text((width // 2 - len(title) * 4, 9), title, font=mono(14), fill=(200, 200, 200))
    y = BAR_H + PAD
    d.text((PAD, y), "PS> " + title, font=font, fill=BLUE)
    y += LINE_H
    for line in lines:
        d.text((PAD, y), line, font=font, fill=_colour(line))
        y += LINE_H
    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path)
    return out_path


# ---------------------------------------------------------------- diagram
def render_architecture(out_path: Path) -> Path:
    """Draw the module diagram at 1150 x 760 so it stays legible at 16.4 cm width."""
    W, H = 1150, 760
    img = Image.new("RGB", (W, H), (255, 255, 255))
    d = ImageDraw.Draw(img)
    title_font, box_font, small = mono(26), mono(20), mono(17)

    def box(x, y, w, body, title, fill=(246, 248, 252), edge=(120, 140, 170)):
        h = 36 + 24 * len(body) + 8
        d.rounded_rectangle([x, y, x + w, y + h], radius=9, fill=fill, outline=edge, width=2)
        d.text((x + 12, y + 7), title, font=box_font, fill=(20, 40, 70))
        for i, line in enumerate(body):
            d.text((x + 12, y + 36 + i * 24), line, font=small, fill=(60, 60, 60))
        return y + h

    def arrow(x1, y1, x2, y2):
        d.line([x1, y1, x2, y2], fill=(90, 110, 150), width=2)
        d.polygon([(x2, y2), (x2 - 8, y2 - 5), (x2 - 8, y2 + 5)], fill=(90, 110, 150))

    d.text((22, 14), "dfkit architecture", font=title_font, fill=(20, 30, 50))
    d.text((22, 52), "one CLI, six analysis modules, one case directory", font=small, fill=(90, 90, 90))

    box(20, 84, 210, ["sub-commands", "tables + JSON"], "dfkit CLI", fill=(232, 240, 252))

    modules = [
        ("acq", ["block clone", "SHA-256 + MD5", "per-block hashes"]),
        ("fs", ["MBR / GPT", "FAT12/16/32", "deleted files"]),
        ("carve", ["HF / BGC / RB-OOC", "JPEG, BMP, PDF"]),
        ("img", ["EXIF, DQT", "error level analysis"]),
        ("tl", ["FAT + logs", "UTC timeline"]),
        ("net / log", ["pcap flows", "commit vs rollback"]),
    ]
    bus_x, y = 244, 84
    bottom = y
    for name, body in modules:
        bottom = box(268, y, 250, body, name)
        d.line([bus_x, y + 26, 260, y + 26], fill=(150, 165, 195), width=1)
        arrow(260, y + 26, 266, y + 26)
        y = bottom + 14

    d.line([bus_x, 150, bus_x, bottom - 40], fill=(90, 110, 150), width=2)
    d.line([230, 150, bus_x, 150], fill=(90, 110, 150), width=2)

    box(20, 560, 210, ["evidence/", "carved/  recovered/", "artifacts/  reports/"], "case directory")
    arrow(bus_x, 600, 232, 600)

    box(580, 84, 250, ["hash, register,", "custody log, time"], "core")
    box(580, 210, 250, ["artifacts -> report", "case_report.html"], "report")
    arrow(518, 130, 578, 130)
    arrow(518, 400, 578, 250)

    box(870, 84, 260, ["source_usb.img", "carve_medium.img", "traffic.pcap", "incident_events.csv"],
        "inputs (generated)")
    box(870, 260, 260, ["HF 1/5", "BGC 1/5 (+1 FP)", "RB-OOC 4/5", "20 tests, 3.5 s"],
        "results (this report)")
    box(870, 460, 260, ["evidence read-only", "every object hashed", "assumptions recorded"],
        "guarantees")
    arrow(832, 140, 868, 150)

    d.text((580, 330), "design rules", font=box_font, fill=(20, 40, 70))
    for i, line in enumerate([
        "one validator per type",
        "an object ends where",
        "  its structure ends",
        "no mounting: bytes only",
        "record the time zone used",
    ]):
        d.text((580, 366 + i * 28), "- " + line, font=small, fill=(60, 60, 60))

    img.save(out_path)
    return out_path



def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default="cases/demo")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    case = Path(args.case)
    out_dir = Path(args.out) if args.out else case / "figures"
    logs = case / "logs"
    out_dir.mkdir(parents=True, exist_ok=True)

    def cat(*names: str) -> str:
        parts = []
        for n in names:
            p = logs / n
            if p.exists():
                parts.append(p.read_text(encoding="utf-8", errors="replace").strip())
        return "\n".join(parts)

    def head(name: str, marker: str) -> str:
        """Real output, cut at a section marker so the figure stays readable."""
        p = logs / name
        if not p.exists():
            return ""
        text = p.read_text(encoding="utf-8", errors="replace")
        return text.split(marker)[0].strip()

    def scrub(text: str) -> str:
        """Keep the printed output but show the case path relative, as the README does."""
        raw = str(case.resolve()).replace("\\", "\\\\")
        return text.replace(raw, "cases\\\\demo").replace(str(case.resolve()), "cases/demo")

    render_architecture(out_dir / "fig1_architecture.png")
    render_console(scrub(cat("01_fixtures.txt", "02a_acquire.txt", "02c_fsinfo.txt", "02e_recover.txt")),
                   "acquisition, file system and deleted-file recovery", out_dir / "fig2_fs.png")
    render_console(scrub(cat("03a_carve.txt", "03b_eval.txt")),
                   "carving: HF, BGC and RB-OOC on the same medium", out_dir / "fig3_carve.png")
    render_console(scrub(head("05a_pcap.txt", "\nflows (top by bytes):") + "\n"
                         + head("05b_logchain.txt", "\noperations:")),
                   "network capture summary and operation reconstruction", out_dir / "fig4_net_log.png")
    render_console(scrub(cat("06a_timeline.txt", "06b_report.txt")),
                   "timeline and case report", out_dir / "fig5_timeline.png")
    for p in sorted(out_dir.glob("*.png")):
        print(f"{p}  {p.stat().st_size} B")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())



