"""Case directory layout, evidence register and chain-of-custody log.

A case is a plain directory:

    <case>/
      evidence/          write-once acquisitions (opened read-only by every tool)
      carved/            output of the carving engines
      recovered/         files reconstructed from file-system metadata
      artifacts/         machine-readable JSON produced by each command
      reports/           rendered reports

The register is an append-only JSON array; the custody log is JSON Lines so that a
partial write never corrupts earlier entries.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
from pathlib import Path

from . import hashutil

SUBDIRS = ("evidence", "carved", "recovered", "artifacts", "reports", "logs")


class Case:
    def __init__(self, root: str | os.PathLike, create: bool = True):
        self.root = Path(root).expanduser().resolve()
        if create:
            for name in SUBDIRS:
                (self.root / name).mkdir(parents=True, exist_ok=True)
        self.register_path = self.root / "artifacts" / "evidence_register.json"
        self.custody_path = self.root / "artifacts" / "chain_of_custody.jsonl"

    # -- register ---------------------------------------------------------
    def load_register(self) -> list[dict]:
        if not self.register_path.exists():
            return []
        try:
            return json.loads(self.register_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            return []

    def add_evidence(self, **fields) -> dict:
        entries = self.load_register()
        fields.setdefault("registered_utc", _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        entries.append(fields)
        self.register_path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        return fields

    # -- custody ----------------------------------------------------------
    def custody(self, action: str, **fields) -> None:
        self.custody_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action,
            **fields,
        }
        with self.custody_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    # -- artifacts --------------------------------------------------------
    def write_artifact(self, name: str, payload) -> Path:
        path = self.root / "artifacts" / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        return path

    def read_artifact(self, name: str):
        path = self.root / "artifacts" / f"{name}.json"
        if not path.exists():
            return None
        return json.loads(path.read_text(encoding="utf-8"))

    def relative(self, path: str | os.PathLike) -> str:
        try:
            return str(Path(path).resolve().relative_to(self.root))
        except ValueError:
            return str(path)


def register_file(case: Case, path: str | os.PathLike, role: str, **extra) -> dict:
    digests = hashutil.dual_hash(path)
    return case.add_evidence(path=case.relative(path), role=role, **digests, **extra)
