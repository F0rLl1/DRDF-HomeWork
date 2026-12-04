"""Operation-state reconstruction for agent / automation incidents (course week 4).

Input is a flat event table with the columns

    timestamp, actor, op_id, action, target, status, detail

The reconstruction follows each ``op_id`` in time and classifies it as
*committed*, *rolled_back* or *unresolved*. Two questions fall out of that, and they
are exactly the ones the incident exercise asks:

* which actor's operation actually changed the data (committed, no later rollback),
* which actor only *requested* the change (an op that ended failed and rolled back).

An operation that reports ``failed`` but is followed by a ``commit`` on the same
``op_id`` is flagged as contradictory rather than silently resolved, because that
pattern is what a forged or partially-logged transaction looks like.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..core.timeutil import iso, parse_ts

COMMIT = {"commit", "committed", "applied"}
ROLLBACK = {"rollback", "rolled_back", "abort", "revert"}
REQUEST = {"request", "requested", "attempt", "attempted", "propose"}
DELETE = {"delete", "remove", "purge", "truncate", "drop"}
MUTATION = DELETE | {"write", "update", "insert", "modify", "set", "move", "copy", "restore", "rename"}
SUCCESS = {"ok", "success", "succeeded", "done", "completed"}
FAILURE = {"failed", "failure", "error", "denied", "rejected"}

COUNT_RE = re.compile(r"(?:rows|records|count|n)\s*[=:]\s*(\d+)", re.IGNORECASE)


@dataclass
class Step:
    when: object
    actor: str
    action: str
    status: str
    target: str
    detail: str
    line: int = 0
    op_id: str = ""

    def as_dict(self) -> dict:
        return {"utc": iso(self.when), "actor": self.actor, "action": self.action,
                "status": self.status, "target": self.target, "detail": self.detail}


@dataclass
class Operation:
    op_id: str
    steps: list[Step] = field(default_factory=list)

    @property
    def actor(self) -> str:
        requesters = [s.actor for s in self.steps if s.action in REQUEST]
        return requesters[0] if requesters else (self.steps[0].actor if self.steps else "")

    @property
    def target(self) -> str:
        return self.steps[0].target if self.steps else ""

    @property
    def mutated(self) -> bool:
        """True when a step both names a mutation and reports success."""
        return any(s.action in MUTATION and s.status in SUCCESS for s in self.steps)

    @property
    def outcome(self) -> str:
        actions = [s.action.lower() for s in self.steps]
        statuses = [s.status.lower() for s in self.steps]
        if any(a in ROLLBACK for a in actions) or any(s in ROLLBACK for s in statuses):
            return "rolled_back"
        if self.mutated or any(a in COMMIT for a in actions):
            return "committed"
        if any(s in FAILURE for s in statuses):
            return "failed"
        return "observed"

    @property
    def changed_rows(self) -> int | None:
        for s in reversed(self.steps):
            m = COUNT_RE.search(s.detail or "")
            if m:
                return int(m.group(1))
        return None

    @property
    def contradictory(self) -> bool:
        """Failed status followed later by a commit on the same operation."""
        seen_failure = False
        for s in self.steps:
            if s.status.lower() in FAILURE or s.action.lower() in ROLLBACK:
                seen_failure = True
            elif seen_failure and (s.action.lower() in COMMIT or s.status.lower() in COMMIT):
                return True
        return False

    def as_dict(self) -> dict:
        return {
            "op_id": self.op_id, "actor": self.actor, "target": self.target,
            "outcome": self.outcome, "changed_rows": self.changed_rows,
            "contradictory": self.contradictory,
            "first": iso(self.steps[0].when) if self.steps else None,
            "last": iso(self.steps[-1].when) if self.steps else None,
            "steps": [s.as_dict() for s in self.steps],
        }


def analyse(steps: list[Step]) -> dict:
    """Group by operation and produce findings attributable to a single actor."""
    by_op: dict[str, list[Step]] = {}
    for s in steps:
        by_op.setdefault(s.op_id, []).append(s)

    ops = [Operation(op_id, sorted(group, key=lambda x: x.when)) for op_id, group in by_op.items()]

    by_target: dict[str, list[Operation]] = {}
    for op in ops:
        by_target.setdefault(op.target, []).append(op)

    findings = []
    for target, group in by_target.items():
        mutating = [op for op in group if op.outcome == "committed" and op.mutated]
        committers = [op for op in group if op.outcome == "committed" and not op.mutated]
        attempters = [op for op in group if op.outcome in ("failed", "rolled_back")]
        if mutating or committers:
            op = (mutating or committers)[-1]
            findings.append({
                "kind": "change_attributed",
                "target": target,
                "actor": op.actor,
                "at": iso(op.steps[-1].when),
                "rows": op.changed_rows,
                "op_id": op.op_id,
                "note": f"{op.actor} committed {op.op_id}; no later rollback on this target",
            })
        if attempters:
            op = attempters[-1]
            findings.append({
                "kind": "attempt_only",
                "target": target,
                "actor": op.actor,
                "at": iso(op.steps[0].when),
                "op_id": op.op_id,
                "note": f"{op.actor} requested a change but the operation ended {op.outcome}; "
                        f"no data change attributable",
            })
        for op in group:
            if op.contradictory:
                findings.append({
                    "kind": "contradiction", "target": target, "actor": op.actor,
                    "at": iso(op.steps[-1].when), "op_id": op.op_id,
                    "note": "a failure/rollback is followed by a commit on the same operation",
                })
    return {
        "steps": len(steps),
        "operations": len(ops),
        "findings": findings,
        "operations_detail": [op.as_dict() for op in sorted(ops, key=lambda o: o.steps[0].when)],
    }


def load_table(path: str | Path, tz=None) -> list[Step]:
    """Read a CSV that carries an explicit ``op_id`` column."""
    steps: list[Step] = []
    with open(path, newline="", encoding="utf-8") as f:
        for lineno, row in enumerate(csv.DictReader(f), start=2):
            raw = (row.get("timestamp") or row.get("time") or row.get("utc") or "").strip()
            if not raw:
                continue
            step = Step(
                when=parse_ts(raw, tz), actor=(row.get("actor") or "").strip(),
                action=(row.get("action") or "").strip().lower(),
                status=(row.get("status") or "").strip().lower(),
                target=(row.get("target") or "").strip(),
                detail=(row.get("detail") or "").strip(), line=lineno,
                op_id=(row.get("op_id") or "").strip(),
            )
            steps.append(step)
    return sorted(steps, key=lambda s: s.when)
