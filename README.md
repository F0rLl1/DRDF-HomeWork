# dfkit — a small, auditable digital forensics toolkit

`dfkit` is a command-line toolkit written for the *Advanced Digital Forensics* course.
It covers the parts of the course that can be implemented and tested on synthetic
media without special hardware:

| module | course week | what it does |
|---|---|---|
| `acq` | 1, 6 | block-level imaging with dual hashing, evidence register, verify |
| `fs` | 5 | MBR/GPT parsing, FAT12/16/32 walking, deleted-entry recovery |
| `carve` | 8 | header/footer, bifragment gap carving, run-based out-of-order carving (JPEG, BMP, PDF) |
| `img` | 6 | EXIF, JPEG quantization tables, error level analysis |
| `tl` | 7 | multi-source timeline, UTC normalisation, anomaly flags |
| `net` | 2 | pcap parsing, flow summary, DNS and HTTP host extraction |
| `log` | 4 | operation state reconstruction (commit / rollback) for agent incidents |
| `report` | — | assembles a case directory into one HTML report |

Everything is read-only with respect to evidence: the tools open source images in
`rb` mode and never write inside a case's `evidence/` directory.

## Install

```bash
git clone <repo-url>
cd dfkit
python -m pip install -e .
```

Only the `img` module needs Pillow; the rest is standard library.

## Quick start

```bash
# build a demo case (synthetic media, no real data)
python tools/make_fixtures.py --out cases/demo

# 1. acquire and hash
dfkit acq acquire --src cases/demo/source_usb.img --dst cases/demo/evidence/usb.img --case cases/demo

# 2. look at the file system, including deleted entries
dfkit fs info cases/demo/evidence/usb.img
dfkit fs ls   cases/demo/evidence/usb.img --deleted

# 3. carve the fragmented JPEGs
dfkit carve run cases/demo/evidence/carve.img --algo rbooc --out cases/demo/carved

# 4. timeline and report
dfkit tl build --case cases/demo --out cases/demo/timeline.csv
dfkit report build --case cases/demo
```

## Output contract

Every command prints a human table and writes machine-readable JSON into the case
directory (`<case>/artifacts/*.json`). Hashes are SHA-256 unless stated otherwise.

## Tests

```bash
python -m pytest -q
```

The fixtures are generated, not shipped: `tools/make_fixtures.py` writes a FAT16
image with deleted files, an 8 MiB medium with out-of-order JPEG fragments, a small
pcap, and the two log files from the incident exercise.
