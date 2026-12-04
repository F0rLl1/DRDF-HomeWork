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
git clone https://github.com/F0rLl1/DRDF-HomeWork.git
cd DRDF-HomeWork
python -m pip install -e .
```

Only the `img` module needs Pillow; the rest is standard library.

## Quick start

The sequence below is the one that produced the results in the report
(`report/final_report.pdf`), so a clean checkout reproduces them.

```bash
# build a demo case (synthetic media, no real data)
python tools/make_fixtures.py --out cases/demo

# 1. acquire and hash
dfkit acq acquire --src cases/demo/source_usb.img \
                  --dst cases/demo/evidence/usb.img --case cases/demo

# 2. file system, including deleted entries, and recovery
dfkit fs info    cases/demo/evidence/usb.img --case cases/demo
dfkit fs recover cases/demo/evidence/usb.img \
                 --out cases/demo/recovered --case cases/demo

# 3. carve all three strategies on the fragmented medium
dfkit carve run  cases/demo/carve_medium.img --algo all \
                 --out cases/demo/carved --case cases/demo

# 4. image forensics, network, log chain
dfkit img meta   cases/demo/carved/*.jpg --exif --case cases/demo
dfkit net pcap   cases/demo/traffic.pcap --case cases/demo
dfkit log chain  cases/demo/logs/incident_events.csv --case cases/demo

# 5. merged timeline and the case report
dfkit tl build   --case cases/demo --fat cases/demo/evidence/usb.img \
                 --csv cases/demo/logs/incident_events.csv \
                 --tz Asia/Shanghai --out cases/demo/timeline.csv
dfkit report build --case cases/demo

# 6. score the three carving strategies against the ground truth
python tools/eval_carving.py --case cases/demo
```

## Output contract

Every command prints a human table and writes machine-readable JSON into the case
directory (`<case>/artifacts/*.json`). Hashes are SHA-256 unless stated otherwise.

## Tests

```bash
python -m unittest discover -s tests
```

The fixtures are generated, not shipped: `tools/make_fixtures.py` writes a FAT16
image with deleted files, an 8 MiB medium with out-of-order JPEG fragments, a small
pcap, and the two log files from the incident exercise.

## Report

`report/final_report.pdf` is the submitted report: functions, design,
implementation and results, with the numbers taken from `cases/demo`.

## Licence

MIT, see `LICENSE`.
