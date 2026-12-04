"""Case report assembly.

Reads what the other modules left in ``<case>/artifacts`` and renders a single
self-contained HTML file plus a Markdown twin. The report is deliberately plain:
every number in it can be traced back to a JSON artifact, and every artifact is
listed with its own SHA-256 so the report itself can be checked.
"""

from __future__ import annotations

import datetime as _dt
import html
import json
from pathlib import Path

from ..core.evidence import Case
from ..core.hashutil import hash_file

CSS = """
body{font:14px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;margin:32px auto;max-width:1000px;color:#1c1c1e}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #e5e5ea;padding-bottom:4px}
h3{font-size:14px;margin:16px 0 6px}
table{border-collapse:collapse;width:100%;margin:8px 0 16px;font-size:13px}
th,td{border:1px solid #e5e5ea;padding:5px 8px;text-align:left;vertical-align:top}
th{background:#f5f5f7}code{font-family:Consolas,monospace;font-size:12px}
.meta{color:#666}.kv td:first-child{width:190px;color:#444}
.badge{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;background:#e8f3ff;color:#0a58c9}
"""


def _table(rows: list[dict], columns: list[str]) -> str:
    head = "".join(f"<th>{html.escape(c)}</th>" for c in columns)
    body = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(r.get(c, '')))}</td>" for c in columns) + "</tr>"
        for r in rows
    )
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _kv(pairs: list[tuple[str, object]]) -> str:
    rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(str(v))}</td></tr>" for k, v in pairs)
    return f'<table class="kv">{rows}</table>'


def build(case_dir: str | Path, out_name: str = "case_report.html") -> dict:
    case = Case(case_dir, create=False)
    register = case.load_register()
    artifacts = {p.stem: p for p in (case.root / "artifacts").glob("*.json")}

    def art(name):
        path = artifacts.get(name)
        return json.loads(path.read_text(encoding="utf-8")) if path else None

    acquisition = art("acquisition")
    fs_info = art("fs")
    carve = art("carve_summary")
    timeline = art("timeline_summary")
    log_analysis = art("log_analysis")
    images = art("img_profiles")

    parts: list[str] = [
        "<!doctype html><meta charset='utf-8'>",
        f"<title>Case report - {html.escape(case.root.name)}</title><style>{CSS}</style>",
        f"<h1>Case report: {html.escape(case.root.name)}</h1>",
        f"<p class='meta'>generated {_dt.datetime.now(_dt.timezone.utc):%Y-%m-%dT%H:%M:%SZ} by dfkit</p>",
    ]

    parts.append("<h2>1. Evidence register</h2>")
    if register:
        parts.append(_table(
            [{"role": r.get("role", ""), "path": r.get("path", ""), "size": r.get("size", ""),
              "sha256": r.get("sha256", "")[:32] + "...", "md5": r.get("md5", "")} for r in register],
            ["role", "path", "size", "sha256", "md5"]))
    else:
        parts.append("<p class='meta'>no acquisitions registered</p>")

    if acquisition:
        parts.append("<h2>2. Acquisition</h2>")
        parts.append(_kv([
            ("image", acquisition["image"]),
            ("size (bytes)", acquisition["size"]),
            ("block size", acquisition["block_size"]),
            ("blocks hashed", acquisition["block_count"]),
            ("SHA-256 (source)", acquisition["sha256"]["source"]),
            ("SHA-256 (image)", acquisition["sha256"]["image"]),
            ("verified", acquisition["verified"]),
        ]))

    if fs_info:
        parts.append("<h2>3. File system</h2>")
        parts.append(_kv([(k, fs_info.get(k)) for k in
                          ("label", "fat_bits", "cluster_size", "total_clusters", "volume_bytes")]))
        entries = fs_info.get("entries", [])
        if entries:
            parts.append(_table(entries[:200], ["path", "size", "cluster", "deleted", "mtime"]))
            if len(entries) > 200:
                parts.append(f"<p class='meta'>{len(entries)} entries, first 200 shown; see artifacts.</p>")

    if carve:
        parts.append("<h2>4. Carving</h2>")
        parts.append(_kv([("algorithm", carve.get("algo")), ("signature", carve.get("signature")),
                          ("objects", carve.get("objects")), ("valid", carve.get("valid")),
                          ("attempts", carve.get("attempts")),
                          ("elapsed ms", carve.get("elapsed_ms"))]))
        rows = carve.get("rows", [])
        if rows:
            parts.append(_table(rows, ["index", "bytes", "valid", "attempts", "ms", "file", "sha256"]))

    if images:
        parts.append("<h2>5. Image profiles</h2>")
        parts.append(_table(images, ["file", "size", "quality_estimate", "table_sha256"]))

    if timeline:
        parts.append("<h2>6. Timeline</h2>")
        parts.append(_kv([("events", timeline.get("events")), ("first", timeline.get("first")),
                          ("last", timeline.get("last")), ("flagged", timeline.get("flagged")),
                          ("by source", timeline.get("by_source"))]))

    if log_analysis:
        parts.append("<h2>7. Operation reconstruction</h2>")
        parts.append(_kv([("steps", log_analysis.get("steps")),
                          ("operations", log_analysis.get("operations"))]))
        findings = log_analysis.get("findings", [])
        if findings:
            parts.append(_table(findings, ["kind", "target", "actor", "at", "rows", "op_id", "note"]))

    parts.append("<h2>8. Artifact integrity</h2>")
    rows = []
    for name, path in sorted(artifacts.items()):
        rows.append({"artifact": path.name, "bytes": path.stat().st_size, "sha256": hash_file(path)})
    parts.append(_table(rows, ["artifact", "bytes", "sha256"]))

    html_text = "\n".join(parts)
    out_dir = case.root / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / out_name
    out_path.write_text(html_text, encoding="utf-8")
    return {"html": str(out_path), "bytes": out_path.stat().st_size, "artifacts": len(artifacts)}
