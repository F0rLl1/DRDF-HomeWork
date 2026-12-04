#!/usr/bin/env python3
"""Evaluate the carving engines against the generated ground truth.

    python tools/eval_carving.py --case cases/demo

Runs ``hf``, ``bgc`` and ``rbooc`` over the fixture medium, then compares every
carved object's SHA-256 with the manifest the fixture generator wrote *before* the
objects were fragmented:

    exact    hash matches the original object
    corrupt  a structurally valid object whose hash does not match (false positive)
    missed   the original object was not produced in valid form at all

Outputs ``results/carving_eval.json`` and ``results/carving_eval.csv``.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dfkit.carve import engines  # noqa: E402


def evaluate(case: Path) -> dict:
    truth = json.loads((case / "ground_truth.json").read_text(encoding="utf-8"))
    objects = truth["carve"]["objects"]
    medium = case / truth["carve"]["image"]
    by_hash = {o["sha256"]: o for o in objects}

    report = {"medium": str(medium), "objects": len(objects), "algorithms": {}}
    for algo in ("hf", "bgc", "rbooc"):
        t0 = time.perf_counter()
        rows = engines.run(medium, algo, signature="jpeg", cluster=4096)
        elapsed = (time.perf_counter() - t0) * 1000
        valid = [r for r in rows if r["valid"]]
        exact = [r for r in valid if r["sha256"] in by_hash]
        false_pos = [r for r in valid if r["sha256"] not in by_hash]
        found = {r["sha256"] for r in exact}
        missed = [o for o in objects if o["sha256"] not in found]
        report["algorithms"][algo] = {
            "objects": len(rows),
            "valid": len(valid),
            "exact": len(exact),
            "false_positive": len(false_pos),
            "missed": len(missed),
            "attempts": sum(r["attempts"] for r in rows),
            "validations": sum(r["valids"] for r in rows),
            "elapsed_ms": round(elapsed, 1),
            "per_object": [
                {"object": o["name"], "case": o["case"], "recovered": o["sha256"] in found,
                 "bytes": o["bytes"]}
                for o in objects
            ],
            "false_positive_detail": [
                {"bytes": r["bytes"], "sha256": r["sha256"][:16], "attempts": r["attempts"]}
                for r in false_pos
            ],
        }
    return report


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", default="cases/demo")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    case = Path(args.case)
    report = evaluate(case)
    out_dir = Path(args.out) if args.out else case / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "carving_eval.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    header = ["algo", "objects", "valid", "exact", "false_positive", "missed", "attempts", "elapsed_ms"]
    with (out_dir / "carving_eval.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        for algo, r in report["algorithms"].items():
            w.writerow([algo] + [r[k] for k in header[1:]])

    print(f"{'algo':<7}{'valid':>6}{'exact':>6}{'fp':>4}{'missed':>7}{'validations':>12}{'ms':>9}")
    print("-" * 51)
    for algo, r in report["algorithms"].items():
        print(f"{algo:<7}{r['valid']:>6}{r['exact']:>6}{r['false_positive']:>4}{r['missed']:>7}"
              f"{r['validations']:>12}{r['elapsed_ms']:>9.1f}")
    print()
    for algo, r in report["algorithms"].items():
        misses = [o["object"] for o in r["per_object"] if not o["recovered"]]
        print(f"{algo}: {r['exact']}/{report['objects']} exact"
              + (f"; not recovered: {', '.join(misses)}" if misses else "")
              + (f"; {r['false_positive']} false positive(s)" if r["false_positive"] else ""))
    print(f"\nresults -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
