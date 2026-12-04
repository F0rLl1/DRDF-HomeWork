# dfkit design notes

This file records the decisions behind the code so that the report and the
repository do not drift apart.

## Layers

```
CLI (dfkit/cli.py)
  |
  +-- acq      acquisition + hashing        -> core/hashutil, core/evidence
  +-- fs       MBR/GPT, FAT12/16/32          -> fs/partitions, fs/fat
  +-- carve    HF / BGC / RB-OOC             -> carve/signatures, carve/jpeg, carve/engines
  +-- img      EXIF, DQT, ELA                -> img/forensics
  +-- tl       multi-source timeline         -> tl/build
  +-- net      pcap parsing                  -> net/pcap
  +-- log      operation reconstruction      -> log/chain
  +-- report   case assembly                 -> report/build
```

Every module is importable without the CLI, returns plain dictionaries, and can be
tested against a generated fixture. The CLI is a thin shell: parse arguments, call
the module, print a table, optionally persist JSON.

## Case directory

```
<case>/evidence      acquisitions (written once)
<case>/carved        output of the carving engines
<case>/recovered     files rebuilt from file-system metadata
<case>/artifacts     JSON results, evidence register, custody log
<case>/reports       rendered HTML
```

The register (`artifacts/evidence_register.json`) is an append-only array; the
custody log is JSON Lines so a truncated write cannot corrupt earlier records.

## Design decisions

**No mounting.** Images are parsed as byte strings. Nothing is mounted, so the
operating system cannot update access times or replay a journal while the analyst
reads. This is also what makes the tool usable without administrator rights, which
matters for a course lab account.

**One validator per type.** All carving strategies share the same acceptance test.
Otherwise a comparison of algorithms measures the validators, not the search.

**Strict end-of-object rule.** A carved object must end exactly where its structure
says it ends (`FFD9` for JPEG, `bfSize` for BMP, `%%EOF` + `startxref` for PDF).
Lenient validation inflates precision, because a truncated object still "decodes".

**Report what was assumed.** FAT stores local time with no zone, so the timeline
marks those events `tz_assumed=yes` rather than silently treating them as UTC.

**Fail loudly at the boundary, tolerantly inside.** The partition layer reports
"no MBR, no GPT, no FAT" instead of raising; the FAT layer raises on an implausible
BPB because continuing would produce fabricated entries.

## Complexity

| operation | cost |
|---|---|
| acquisition | O(n) bytes, one read + one write, dual hash in the same pass |
| FAT walk | O(entries + clusters) |
| HF | O(headers x footers) validations |
| BGC | O(headers x window x gmax x footers) validations, window 96 clusters, gmax 8 |
| RB-OOC | one O(n) run scan, then O(headers x candidates^2) validations (<= 3 fragments) |
| timeline | O(events log events) |
| pcap | O(packets) |

RB-OOC is the cheapest of the three on the fixture (5 validations, ~10 ms) because
the run scan removes almost all candidates before validation; BGC pays for its
brute-force split/gap enumeration (~2.3 s, ~2 300 validations).

## Known limitations

* FAT only. NTFS `$MFT` parsing is not implemented; the report says so instead of
  pretending the tool covers it.
* No compressed or encrypted containers, no `.pcapng`.
* RB-OOC assumes JPEG-like legality rules; BMP and PDF are handled by HF only.
* The timeline does not resolve clock skew across sources; it only flags events in
  the future and modification-before-creation pairs.
