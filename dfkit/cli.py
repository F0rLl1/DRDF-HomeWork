"""dfkit command line interface.

Each sub-command prints a compact table for the terminal and, when ``--case`` is
given, writes the full result as JSON into ``<case>/artifacts`` so the case report
can pick it up. Exit status is 0 on success, 2 on a usage problem, 1 on a runtime
failure.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .acq import imaging
from .carve import engines
from .carve.signatures import SIGNATURES
from .core.evidence import Case, register_file
from .fs import fat as fatmod
from .fs import partitions
from .img import forensics
from .log import chain as logchain
from .net import pcap as pcapmod
from .report import build as reportbuild
from .tl import build as tlbuild


# --------------------------------------------------------------------- output
def print_table(rows: list[dict], columns: list[str], max_rows: int = 40) -> None:
    if not rows:
        print("  (no rows)")
        return
    widths = {c: len(c) for c in columns}
    for row in rows[:max_rows]:
        for c in columns:
            widths[c] = max(widths[c], len(str(row.get(c, ""))))
    line = "  ".join(c.ljust(widths[c]) for c in columns)
    print(line)
    print("  ".join("-" * widths[c] for c in columns))
    for row in rows[:max_rows]:
        print("  ".join(str(row.get(c, "")).ljust(widths[c]) for c in columns))
    if len(rows) > max_rows:
        print(f"  ... {len(rows) - max_rows} more row(s)")


def _case(args) -> Case | None:
    return Case(args.case) if getattr(args, "case", None) else None


def _tz(name: str):
    import datetime as _dt
    if not name:
        return _dt.timezone.utc
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:  # noqa: BLE001 - fall back to a fixed offset
        if name.startswith("UTC") and len(name) > 3:
            sign = -1 if name[3] == "-" else 1
            hours = int(name[4:].replace(":30", "")) if len(name) > 4 else 0
            return _dt.timezone(_dt.timedelta(hours=sign * hours))
        return _dt.timezone.utc


# ------------------------------------------------------------------ acq
def cmd_acq_acquire(args):
    case = _case(args)
    t0 = time.perf_counter()
    result = imaging.acquire(args.src, args.dst, block_size=args.block, case=case)
    elapsed = (time.perf_counter() - t0) * 1000
    print(f"[acq] {args.src} -> {args.dst}")
    print_table([
        {"item": "size", "value": f"{result.size} B"},
        {"item": "blocks", "value": f"{len(result.blocks)} x {result.block_size} B"},
        {"item": "sha256 src", "value": result.src_sha256},
        {"item": "sha256 img", "value": result.img_sha256},
        {"item": "md5 src", "value": result.src_md5},
        {"item": "verified", "value": result.verified},
        {"item": "elapsed", "value": f"{elapsed:.1f} ms"},
    ], ["item", "value"])
    return 0 if result.verified else 1


def cmd_acq_verify(args):
    res = imaging.verify_copy(args.image, args.sha256)
    print_table([res], ["image", "size", "sha256", "match"])
    return 0 if res["match"] else 1


def cmd_acq_compare(args):
    res = imaging.compare_images(args.a, args.b)
    print_table([res], ["a", "b", "size_a", "size_b", "blocks", "differing_blocks", "first_diff_offset"])
    return 0 if res["identical"] else 1


# ------------------------------------------------------------------- fs
def cmd_fs_info(args):
    vol = partitions.read_volume(Path(args.image).read_bytes())
    print(f"[fs] container: {vol['kind']}")
    if vol.get("partitions"):
        print_table(vol["partitions"], ["index", "scheme", "type_id", "start_lba", "sectors", "offset", "name"])
    case = _case(args)
    info = None
    offset = args.offset
    if offset == 0 and vol.get("partitions"):
        offset = vol["partitions"][0].get("offset", 0)
    if vol["kind"] in ("bare-fat", "mbr", "gpt"):
        try:
            volume = fatmod.FatVolume(args.image, offset)
            info = volume.info()
            print()
            print_table([{k: v for k, v in info.items() if k != "path"}],
                        ["label", "fat_bits", "bytes_per_sector", "cluster_size", "total_clusters", "volume_bytes"])
        except Exception as exc:  # noqa: BLE001
            print(f"[fs] no FAT volume at offset {offset}: {exc}")
    if case:
        case.write_artifact("fs", {"container": vol, "volume": info})
    return 0


def cmd_fs_ls(args):
    volume = fatmod.FatVolume(args.image, args.offset)
    entries = volume.walk()
    if args.deleted:
        entries = [e for e in entries if e.deleted]
    rows = [e.as_dict() for e in entries]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print_table([{"path": r["path"], "size": r["size"], "cluster": r["cluster"],
                      "deleted": r["deleted"], "mtime": r["mtime"]} for r in rows],
                    ["path", "size", "cluster", "deleted", "mtime"], max_rows=args.limit)
        print(f"  {len(rows)} entr{'y' if len(rows) == 1 else 'ies'}")
    return 0


def cmd_fs_recover(args):
    volume = fatmod.FatVolume(args.image, args.offset)
    results = fatmod.recover(volume, args.out)
    print_table(results, ["path", "declared_size", "recovered_size", "complete", "sha256"], max_rows=50)
    case = _case(args)
    if case:
        case.write_artifact("recovered", results)
        for r in results:
            register_file(case, r["recovered_as"], role="recovered")
    return 0


# ----------------------------------------------------------------- carve
def cmd_carve_run(args):
    sig = SIGNATURES[args.sig]
    algos = ["hf", "bgc", "rbooc"] if args.algo == "all" else [args.algo]
    all_rows: list[dict] = []
    for algo in algos:
        if algo == "rbooc" and not sig.ooc:
            print(f"[carve] {algo}: signature {sig.name} has no legality rule, skipped")
            continue
        t0 = time.perf_counter()
        rows = engines.run(args.image, algo, signature=args.sig, cluster=args.cluster,
                           outdir=args.out, gmax=args.gmax, window=args.window)
        elapsed = (time.perf_counter() - t0) * 1000
        valid = sum(1 for r in rows if r["valid"])
        print(f"== {algo:6s} {len(rows)} candidate(s), {valid} valid, {elapsed:.1f} ms")
        print_table([{"#": r["index"], "bytes": r["bytes"], "valid": r["valid"],
                      "attempts": r["attempts"], "ms": r["ms"], "file": r.get("file", ""),
                      "sha256": (r["sha256"] or "")[:24]} for r in rows],
                    ["#", "bytes", "valid", "attempts", "ms", "file", "sha256"], max_rows=20)
        all_rows.extend(rows)
    if args.manifest:
        engines.write_manifest(all_rows, args.manifest)
        print(f"[carve] manifest -> {args.manifest}")
    case = _case(args)
    if case:
        by_algo: dict[str, list[dict]] = {}
        for r in all_rows:
            by_algo.setdefault(r["algo"], []).append(r)
        summary = {
            "signature": args.sig, "cluster": args.cluster,
            "algos": {k: {"objects": len(v), "valid": sum(1 for x in v if x["valid"]),
                          "attempts": sum(x["attempts"] for x in v),
                          "elapsed_ms": round(sum(x["ms"] for x in v), 1)} for k, v in by_algo.items()},
            "rows": all_rows,
        }
        case.write_artifact("carve_summary", summary)
    return 0


# ------------------------------------------------------------------- img
def cmd_img_meta(args):
    rows, profiles = [], []
    for path in args.files:
        suffix = Path(path).suffix.lower()
        if suffix in (".jpg", ".jpeg"):
            prof = forensics.jpeg_profile(path)
            prof["file"] = Path(path).name
            profiles.append(prof)
            ex = forensics.exif(path).get("tags", {}) if args.exif else {}
            rows.append({"file": Path(path).name, "size": "x".join(map(str, prof["size"])),
                         "bytes": prof["bytes"], "quality~": prof["quality_estimate"],
                         "tables": prof["table_count"], "table_sha256": prof["table_sha256"][:16],
                         "make": ex.get("Make", ""), "model": ex.get("Model", ""),
                         "software": ex.get("Software", ""), "datetime": ex.get("DateTime", "")})
        else:
            info = forensics.image_info(path)
            rows.append({"file": Path(path).name, "size": "x".join(map(str, info["size"])),
                         "bytes": Path(path).stat().st_size, "quality~": "", "tables": "",
                         "table_sha256": "", "make": "", "model": "", "software": "", "datetime": ""})
    print_table(rows, ["file", "size", "bytes", "quality~", "tables", "table_sha256", "make", "model", "software", "datetime"])
    if len(profiles) > 1:
        cmp = forensics.compare_profiles(profiles)
        print(f"\n[img] {cmp['distinct_fingerprints']} distinct quantization-table fingerprint(s)")
        for g in cmp["groups"]:
            print(f"  q~{g['quality_estimate']:>3}  {g['table_sha256'][:16]}  {', '.join(g['files'])}")
    case = _case(args)
    if case:
        case.write_artifact("img_profiles", rows)
    return 0


def cmd_img_ela(args):
    res = forensics.ela(args.file, args.out, quality=args.quality, scale=args.scale)
    print_table([res], ["source", "output", "quality", "scale", "mean_error", "std_error", "hot_fraction"])
    return 0


# -------------------------------------------------------------------- tl
def cmd_tl_build(args):
    tz = _tz(args.tz)
    events = []
    for image in args.fat or []:
        events += tlbuild.from_fat(image, args.offset, tz=tz)
    for path in args.csv or []:
        events += tlbuild.from_csv(path, tz=tz)
    for path in args.jsonl or []:
        events += tlbuild.from_jsonl(path, tz=tz)
    if not events:
        print("[tl] no events; give --fat, --csv or --jsonl")
        return 2
    events = tlbuild.build(events, burst=args.burst)
    out = Path(args.out)
    tlbuild.write_csv(events, out)
    if args.html:
        tlbuild.write_html(events, args.html)
    summary = tlbuild.summary(events)
    print_table([{"metric": k, "value": json.dumps(v) if isinstance(v, dict) else v}
                 for k, v in summary.items()], ["metric", "value"])
    print_table([{"utc": e.row()["utc"], "source": e.source, "action": e.action,
                  "object": e.object[:36], "flags": ",".join(e.flags)} for e in events],
                ["utc", "source", "action", "object", "flags"], max_rows=25)
    case = _case(args)
    if case:
        case.write_artifact("timeline_summary", summary)
    return 0


# ------------------------------------------------------------------- net
def cmd_net_pcap(args):
    cap = pcapmod.read_pcap(args.file)
    summary = cap.summary()
    print_table([{"metric": k, "value": json.dumps(v) if isinstance(v, (dict, list)) else v}
                 for k, v in summary.items() if k != "flow_table"], ["metric", "value"])
    print("\nflows (top by bytes):")
    print_table([{"flow": f["key"], "packets": f["packets"], "bytes": f["bytes"]}
                 for f in summary["flow_table"][: args.top]], ["flow", "packets", "bytes"], max_rows=args.top)
    if args.json:
        print(json.dumps(summary, indent=2))
    case = _case(args)
    if case:
        case.write_artifact("net_summary", summary)
    return 0


# ------------------------------------------------------------------- log
def cmd_log_chain(args):
    tz = _tz(args.tz)
    steps = logchain.load_table(args.csv, tz=tz)
    result = logchain.analyse(steps)
    print_table([{"metric": "steps", "value": result["steps"]},
                 {"metric": "operations", "value": result["operations"]}], ["metric", "value"])
    print("\nfindings:")
    print_table(result["findings"], ["kind", "target", "actor", "at", "rows", "note"], max_rows=30)
    print("\noperations:")
    print_table([{"op_id": o["op_id"], "actor": o["actor"], "outcome": o["outcome"],
                  "rows": o["changed_rows"], "contradictory": o["contradictory"]}
                 for o in result["operations_detail"]],
                ["op_id", "actor", "outcome", "rows", "contradictory"], max_rows=30)
    if args.json:
        print(json.dumps(result, indent=2))
    case = _case(args)
    if case:
        case.write_artifact("log_analysis", result)
    return 0


# ---------------------------------------------------------------- report
def cmd_report_build(args):
    res = reportbuild.build(args.case, out_name=args.name)
    print(json.dumps(res, indent=2))
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="dfkit", description="digital forensics toolkit")
    p.add_argument("--version", action="version", version=f"dfkit {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    acq = sub.add_parser("acq", help="acquisition and hashing").add_subparsers(dest="sub", required=True)
    a = acq.add_parser("acquire"); a.add_argument("--src", required=True); a.add_argument("--dst", required=True)
    a.add_argument("--block", type=int, default=4096); a.add_argument("--case")
    a.set_defaults(func=cmd_acq_acquire)
    a = acq.add_parser("verify"); a.add_argument("--image", required=True); a.add_argument("--sha256", required=True)
    a.set_defaults(func=cmd_acq_verify)
    a = acq.add_parser("compare"); a.add_argument("--a", required=True); a.add_argument("--b", required=True)
    a.set_defaults(func=cmd_acq_compare)

    fs = sub.add_parser("fs", help="file system").add_subparsers(dest="sub", required=True)
    a = fs.add_parser("info"); a.add_argument("image"); a.add_argument("--offset", type=int, default=0)
    a.add_argument("--case"); a.set_defaults(func=cmd_fs_info)
    a = fs.add_parser("ls"); a.add_argument("image"); a.add_argument("--offset", type=int, default=0)
    a.add_argument("--deleted", action="store_true"); a.add_argument("--json", action="store_true")
    a.add_argument("--limit", type=int, default=60); a.set_defaults(func=cmd_fs_ls)
    a = fs.add_parser("recover"); a.add_argument("image"); a.add_argument("--out", required=True)
    a.add_argument("--offset", type=int, default=0); a.add_argument("--case"); a.set_defaults(func=cmd_fs_recover)

    carve = sub.add_parser("carve", help="file carving").add_subparsers(dest="sub", required=True)
    a = carve.add_parser("run"); a.add_argument("image")
    a.add_argument("--algo", default="all", choices=["hf", "bgc", "rbooc", "all"])
    a.add_argument("--sig", default="jpeg", choices=sorted(SIGNATURES))
    a.add_argument("--cluster", type=int, default=4096); a.add_argument("--out")
    a.add_argument("--manifest"); a.add_argument("--gmax", type=int, default=engines.GMAX)
    a.add_argument("--window", type=int, default=engines.WINDOW)
    a.add_argument("--case"); a.set_defaults(func=cmd_carve_run)

    img = sub.add_parser("img", help="image forensics").add_subparsers(dest="sub", required=True)
    a = img.add_parser("meta"); a.add_argument("files", nargs="+"); a.add_argument("--exif", action="store_true")
    a.add_argument("--case"); a.set_defaults(func=cmd_img_meta)
    a = img.add_parser("ela"); a.add_argument("file"); a.add_argument("--out", required=True)
    a.add_argument("--quality", type=int, default=90); a.add_argument("--scale", type=int, default=12)
    a.set_defaults(func=cmd_img_ela)

    tl = sub.add_parser("tl", help="timeline").add_subparsers(dest="sub", required=True)
    a = tl.add_parser("build"); a.add_argument("--fat", action="append"); a.add_argument("--csv", action="append")
    a.add_argument("--jsonl", action="append"); a.add_argument("--offset", type=int, default=0)
    a.add_argument("--tz", default="UTC"); a.add_argument("--out", required=True); a.add_argument("--html")
    a.add_argument("--burst", type=int, default=5); a.add_argument("--case"); a.set_defaults(func=cmd_tl_build)

    net = sub.add_parser("net", help="network capture").add_subparsers(dest="sub", required=True)
    a = net.add_parser("pcap"); a.add_argument("file"); a.add_argument("--json", action="store_true")
    a.add_argument("--top", type=int, default=10); a.add_argument("--case"); a.set_defaults(func=cmd_net_pcap)

    log = sub.add_parser("log", help="log reconstruction").add_subparsers(dest="sub", required=True)
    a = log.add_parser("chain"); a.add_argument("csv"); a.add_argument("--tz", default="UTC")
    a.add_argument("--json", action="store_true"); a.add_argument("--case"); a.set_defaults(func=cmd_log_chain)

    rep = sub.add_parser("report", help="case report").add_subparsers(dest="sub", required=True)
    a = rep.add_parser("build"); a.add_argument("--case", required=True); a.add_argument("--name", default="case_report.html")
    a.set_defaults(func=cmd_report_build)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (FileNotFoundError, ValueError, KeyError) as exc:
        print(f"dfkit: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
