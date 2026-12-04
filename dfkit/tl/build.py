"""Timeline construction (course week 7).

Sources supported: FAT directory timestamps from an image, CSV event logs, and
JSON Lines. Every event is normalised to UTC; naive timestamps are attached to an
explicit ``--tz`` rather than silently treated as UTC, and the CSV keeps a column
saying which was the case.

The module also runs three cheap consistency checks that are worth having in a
first-pass timeline:

* ``mtime_before_ctime`` — modification time earlier than creation time,
* ``future`` — an event after the analysis start (a clock that is ahead),
* ``duplicate_burst`` — more than N events sharing one second, which is normal for
  scripted activity and suspicious for user activity.
"""

from __future__ import annotations

import csv
import datetime as _dt
import html
import json
from dataclasses import dataclass, field
from pathlib import Path

from ..core.timeutil import iso, parse_ts

FIELDS = ["utc", "local_hint", "source", "actor", "action", "object", "detail", "tz_assumed", "flags"]


@dataclass
class Event:
    when: _dt.datetime
    source: str
    action: str
    object: str = ""
    actor: str = ""
    detail: str = ""
    tz_assumed: bool = False
    flags: list[str] = field(default_factory=list)

    def row(self) -> dict:
        return {
            "utc": iso(self.when),
            "local_hint": self.when.strftime("%Y-%m-%d %H:%M:%S"),
            "source": self.source, "actor": self.actor, "action": self.action,
            "object": self.object, "detail": self.detail,
            "tz_assumed": "yes" if self.tz_assumed else "no",
            "flags": ",".join(self.flags),
        }


def from_fat(image: str | Path, offset: int = 0, tz=_dt.timezone.utc) -> list[Event]:
    """FAT timestamps are local wall-clock with no zone; ``tz`` is recorded as an assumption."""
    from ..fs.fat import FatVolume

    vol = FatVolume(image, offset)
    events: list[Event] = []
    for e in vol.walk():
        if e.deleted:
            continue
        for attr, label in ((e.ctime, "created"), (e.mtime, "modified"), (e.adate, "accessed")):
            if attr is None:
                continue
            when = attr.replace(tzinfo=tz).astimezone(_dt.timezone.utc)
            flags = []
            if e.mtime and e.ctime and e.mtime < e.ctime:
                flags.append("mtime_before_ctime")
            events.append(Event(when=when, source="fat", action=label, object=e.path,
                                detail=f"cluster={e.cluster} size={e.size} deleted={e.deleted}",
                                tz_assumed=True, flags=flags))
    return events


def from_csv(path: str | Path, tz=_dt.timezone.utc, time_col: str = "timestamp") -> list[Event]:
    events: list[Event] = []
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            raw = row.get(time_col) or row.get("time") or row.get("utc")
            if not raw:
                continue
            when = parse_ts(raw, tz)
            events.append(Event(
                when=when, source=row.get("source", Path(path).stem),
                action=row.get("action") or row.get("event") or "",
                object=row.get("object") or row.get("target") or "",
                actor=row.get("actor") or row.get("user") or "",
                detail=row.get("detail") or row.get("status") or "",
                tz_assumed=when.tzinfo is None,
            ))
    return events


def from_jsonl(path: str | Path, tz=_dt.timezone.utc) -> list[Event]:
    events: list[Event] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        obj = json.loads(line)
        raw = obj.get("utc") or obj.get("timestamp") or obj.get("time")
        if raw is None:
            continue
        events.append(Event(when=parse_ts(raw, tz), source=obj.get("source", Path(path).stem),
                            action=obj.get("action", ""), object=obj.get("object", ""),
                            actor=obj.get("actor", ""), detail=obj.get("detail", "")))
    return events


def flag_anomalies(events: list[Event], burst: int = 5) -> list[Event]:
    now = _dt.datetime.now(_dt.timezone.utc)
    buckets: dict[str, int] = {}
    for e in events:
        if e.when > now:
            e.flags.append("future")
        buckets[e.when.strftime("%Y-%m-%dT%H:%M:%S")] = buckets.get(e.when.strftime("%Y-%m-%dT%H:%M:%S"), 0) + 1
    for e in events:
        if buckets[e.when.strftime("%Y-%m-%dT%H:%M:%S")] >= burst:
            e.flags.append("duplicate_burst")
    return events


def build(sources: list[Event], burst: int = 5) -> list[Event]:
    events = sorted(sources, key=lambda e: e.when)
    return flag_anomalies(events, burst)


def write_csv(events: list[Event], path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for e in events:
            writer.writerow(e.row())


HTML_HEAD = """<!doctype html><meta charset="utf-8"><title>dfkit timeline</title>
<style>
body{font:13px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#1c1c1e}
h1{font-size:18px;margin:0 0 4px}
p.meta{color:#666;margin:0 0 16px}
table{border-collapse:collapse;width:100%}
th,td{border-bottom:1px solid #e5e5ea;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#f5f5f7;position:sticky;top:0}
tr.src-fat td:first-child{border-left:3px solid #0a84ff}
tr.src-log td:first-child{border-left:3px solid #34c759}
tr.src-net td:first-child{border-left:3px solid #ff9f0a}
tr.flagged{background:#fff4e5}
code{font-family:Consolas,monospace;font-size:12px}
</style>
<h1>Timeline</h1><p class="meta">{count} events, UTC, generated by dfkit</p>
<table><thead><tr><th>UTC</th><th>Source</th><th>Actor</th><th>Action</th><th>Object</th><th>Detail</th><th>Flags</th></tr></thead><tbody>
"""


def write_html(events: list[Event], path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = []
    for e in events:
        cls = f"src-{e.source.split('_')[0]}"
        if e.flags:
            cls += " flagged"
        rows.append(
            f'<tr class="{cls}"><td><code>{iso(e.when)}</code></td><td>{html.escape(e.source)}</td>'
            f"<td>{html.escape(e.actor)}</td><td>{html.escape(e.action)}</td>"
            f"<td>{html.escape(e.object)}</td><td>{html.escape(e.detail)}</td>"
            f"<td>{html.escape(','.join(e.flags))}</td></tr>"
        )
    path.write_text(HTML_HEAD.replace("{count}", str(len(events))) + "\n".join(rows) + "</tbody></table>",
                    encoding="utf-8")


def summary(events: list[Event]) -> dict:
    by_source: dict[str, int] = {}
    for e in events:
        by_source[e.source] = by_source.get(e.source, 0) + 1
    return {
        "events": len(events),
        "by_source": by_source,
        "first": iso(events[0].when) if events else None,
        "last": iso(events[-1].when) if events else None,
        "flagged": sum(1 for e in events if e.flags),
    }
