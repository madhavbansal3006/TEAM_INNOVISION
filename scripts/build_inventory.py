#!/usr/bin/env python3
"""Turn the measured JSON facts into dataset_inventory.csv (standard library only).

Usage:  python3 -I scripts/build_inventory.py <stats.json> <inventory.csv>
Also prints a Markdown file table (used as the appendix of the report).
"""
import csv
import json
import os
import sys

COLUMNS = ["dataset", "filename", "file_size", "format", "timestamp_available",
           "can_id_available", "payload_available", "label_available", "notes"]


def describe(rel, f, twins):
    """Return (dataset, format, timestamp, id, payload, label, notes)."""
    name = os.path.basename(rel)
    ext = os.path.splitext(name)[1][1:].upper()
    if "rows" not in f:
        dataset = ("ROAD" if rel.startswith("road") else
                   "SynCAN" if rel.startswith("SynCAN") else "Car-Hacking")
        notes = {"README.md": "Documentation; its column order differs from the CSVs",
                 "readme.md": "Documentation; its column order and metadata key names differ from the files",
                 "License terms.txt": "Licence: non-commercial, no redistribution, no field use",
                 "anonymized.dbc": "Signal definitions (105 messages, 664 signals); names are anonymised",
                 "data_table.csv": "Summary of capture counts; not CAN traffic",
                 }.get(name, "Capture metadata, not traffic")
        if rel == "road/attacks/capture_metadata.json":
            notes = "Source of raw-log attack labels (interval + ID + byte pattern)"
        return dataset, ext, "n/a", "n/a", "n/a", "n/a", notes

    rows = f"{f['rows']} rows; "
    if rel.startswith("SynCAN"):
        notes = rows + "time in ms; 1-4 signals per row (ragged); signals, not raw bytes"
        if f["header"] is None:
            notes += "; NO HEADER"
        notes += (f"; window labels: {f['labels']['1']} rows =1, {f['attack_segments']} attack segments"
                  if f["labels"].get("1") else "; all labels 0 (normal)")
        return "SynCAN", "CSV", "yes", "yes", "no", "yes", notes
    if "Car-Hacking" in rel and ext == "TXT":
        notes = rows + "normal by file, no label column; last line truncated; byte-identical copy exists"
        if "normal_run_data/" in rel:
            notes += "; DUPLICATE - use the top-level copy only"
        return "Car-Hacking", "TXT", "yes", "yes", "yes", "partial", notes
    if "Car-Hacking" in rel:
        notes = (rows + f"no header; variable DLC; label is LAST field; {f['labels']['T']} T rows; "
                 "last 891068 rows are identical in all 4 attack CSVs")
        return "Car-Hacking", "CSV", "yes", "yes", "yes", "yes", notes
    if ext == "LOG":
        notes = rows + "candump format; payload always 8 bytes; ID FFF is a placeholder"
        if "/ambient/" in rel:
            label, notes = "partial", notes + "; normal by file, no label column"
            if f["time"]["gaps_over_1s"]:
                notes += f"; {f['time']['gaps_over_1s']} gaps over 1 s"
        elif name.startswith("accelerator"):
            label, notes = "partial", notes + "; attack state is file-level only (no injected frames or interval)"
        else:
            label, notes = "partial", notes + "; no label column: derive labels from capture_metadata.json"
        if "masquerade" in name:
            notes += "; subset of its non-masquerade twin (keep both in the same split)"
        return "ROAD", "LOG (candump)", "yes", "yes", "yes", label, notes
    notes = rows + "decoded signals, decimal ID, 25 columns; ID FFF rows removed"
    label = "yes"
    if name.startswith("accelerator"):
        label, notes = "partial", notes + "; compromised vehicle but ALL labels are 0"
    elif f["labels"].get("1"):
        notes += f"; {f['labels']['1']} rows labelled 1"
    if "/ambient/" in rel and "attack" in name:
        notes = "DO NOT USE AS NORMAL: byte-identical copy of signal_extractions/attacks file; " + notes
    elif rel in twins:
        notes += "; identical copy wrongly present in signal_extractions/ambient"
    return "ROAD", "CSV", "yes", "yes", "no", label, notes


def main():
    with open(sys.argv[1]) as fh:
        stats = json.load(fh)
    twins = {p for group in stats["identical_files"] for p in group}
    print("| File | Size (bytes) | Data rows | Span (s) |\n|---|---:|---:|---:|")
    with open(sys.argv[2], "w", newline="", encoding="utf-8") as fh:
        out = csv.writer(fh)
        out.writerow(COLUMNS)
        for rel, f in stats["files"].items():
            d = describe(rel, f, twins)
            out.writerow([d[0], rel, f["bytes"], *d[1:]])
            rows = f"{f['rows']:,}" if "rows" in f else "n/a"
            span = f"{f['time']['span_s']:,.1f}" if "rows" in f else "n/a"
            print(f"| `{rel}` | {f['bytes']:,} | {rows} | {span} |")


if __name__ == "__main__":
    main()
