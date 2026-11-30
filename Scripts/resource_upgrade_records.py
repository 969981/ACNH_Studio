#!/usr/bin/env python3
"""Compare BCSV records using an explicitly verified unsigned integer key."""
import argparse
import hashlib
import json
from pathlib import Path
from resource_upgrade_bcsv import inspect, compare


def read_rows(path, key_hash):
    meta = inspect(path)
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        raise ValueError("source changed during inspection")
    fields = {f["hash"]: f for f in meta["fields"]}
    key = fields.get(key_hash.upper())
    if not key or key["width_hint"] not in (1, 2, 4, 8):
        raise ValueError("missing key or unsupported inferred key width")
    start = 28 + 8 * meta["column_count"]
    rows = {}
    for i in range(meta["row_count"]):
        row = data[start+i*meta["row_size"]:start+(i+1)*meta["row_size"]]
        ident = int.from_bytes(row[key["offset"]:key["offset"]+key["width_hint"]], "little")
        if ident in rows:
            raise ValueError(f"duplicate key: {ident}")
        rows[ident] = (i, row)
    return meta, rows


def diff_records(old, new, key_hash):
    a_meta, a = read_rows(old, key_hash)
    b_meta, b = read_rows(new, key_hash)
    schema = compare(a_meta, b_meta)
    if schema["status"] == "schema_changed":
        raise ValueError("schema changed: review BCSV schema report before comparing records")
    common = a.keys() & b.keys()
    changed, reordered = {}, []
    for ident in sorted(common):
        ai, ar = a[ident]
        bi, br = b[ident]
        if ai != bi:
            reordered.append(ident)
        if ar[4:] != br[4:]:
            fields = {}
            for f in a_meta["fields"]:
                x, y = f["offset"], f["offset"]+f["width_hint"]
                if ar[x:y] != br[x:y]:
                    fields[f["hash"]] = {"old_hex": ar[x:y].hex(), "new_hex": br[x:y].hex()}
            changed[str(ident)] = {"fields": fields, "old_payload_sha256": hashlib.sha256(ar[4:]).hexdigest(),
                                   "new_payload_sha256": hashlib.sha256(br[4:]).hexdigest()}
    added, removed = sorted(b.keys()-a.keys()), sorted(a.keys()-b.keys())
    return {"schema": 1, "key_hash": key_hash.upper(), "source": schema,
            "counts": {"added": len(added), "removed": len(removed), "changed": len(changed),
                       "unchanged": len(common)-len(changed), "reordered": len(reordered)},
            "added_ids": added, "removed_ids": removed, "changed": changed, "reordered_ids": reordered,
            "warning": "Raw payload comparison excludes the first four row bookkeeping bytes; key semantics must be externally verified."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old", type=Path, required=True)
    p.add_argument("--new", type=Path, required=True)
    p.add_argument("--key-hash", required=True, help="Verified unsigned little-endian key CRC32, e.g. 54706054 for ItemParam")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.out.resolve() in (args.old.resolve(), args.new.resolve()):
        p.error("cannot overwrite source")
    report = diff_records(args.old, args.new, args.key_hash)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
