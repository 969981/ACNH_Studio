#!/usr/bin/env python3
"""Compare ACNH VSCB structural headers without decoding or guessing field types."""
import argparse
import json
from pathlib import Path
from acnh_formats import FormatError, bounded, detect, number


def inspect(path):
    if path.is_symlink():
        raise ValueError(f"symlink source: {path}")
    data = path.read_bytes()
    if detect(data) != "bcsv":
        raise FormatError("not ACNH VSCB")
    rows, size, count = number(data, 0, 4), number(data, 4, 4), number(data, 8, 2)
    if rows > 1_000_000 or not 4 <= size <= 1 << 20 or count > 4096:
        raise FormatError("BCSV dimensions out of range")
    start = 0x1C + count * 8
    bounded(data, 0x1C, count * 8)
    if start + rows * size > len(data):
        raise FormatError("truncated BCSV rows")
    fields = []
    for i in range(count):
        h = f"{number(data, 0x1C + i * 8, 4):08X}"
        offset = number(data, 0x20 + i * 8, 4)
        if not 4 <= offset < size:
            raise FormatError(f"invalid field offset: {offset}")
        fields.append({"hash": h, "offset": offset, "order": i})
    if len({f["hash"] for f in fields}) != count:
        raise FormatError("duplicate field hashes: manual review required")
    offsets = sorted({f["offset"] for f in fields} | {size})
    widths = {a: b-a for a, b in zip(offsets, offsets[1:])}
    for f in fields:
        f["width_hint"] = widths[f["offset"]]
    import hashlib
    return {"sha256": hashlib.sha256(data).hexdigest(), "row_count": rows,
            "row_size": size, "column_count": count, "fields": fields}


def compare(old, new):
    a = {f["hash"]: f for f in old["fields"]}
    b = {f["hash"]: f for f in new["fields"]}
    added = sorted(b.keys() - a.keys())
    removed = sorted(a.keys() - b.keys())
    changes = {h: {"old": a[h], "new": b[h]}
               for h in sorted(a.keys() & b.keys()) if a[h] != b[h]}
    header = {k: {"old": old[k], "new": new[k]} for k in
              ("row_count", "row_size", "column_count") if old[k] != new[k]}
    structural = bool(added or removed or changes or old["row_size"] != new["row_size"])
    status = ("schema_changed" if structural else "content_changed"
              if old["sha256"] != new["sha256"] else "unchanged")
    return {"status": status, "header_changes": header, "added_fields": added,
            "removed_fields": removed, "changed_fields": changes,
            "old_sha256": old["sha256"], "new_sha256": new["sha256"]}


def scan(root):
    root = root.resolve(strict=True)
    folder = root / "Bcsv"
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError("missing or unsafe Bcsv directory")
    result = {}
    for path in sorted(folder.rglob("*.bcsv")):
        if not path.resolve().is_relative_to(root):
            raise ValueError(f"unsafe path: {path}")
        result[path.relative_to(root).as_posix()] = inspect(path)
    if not result:
        raise ValueError("no BCSV files found")
    return result


def compare_roots(old_root, new_root):
    a, b = scan(old_root), scan(new_root)
    tables = {p: compare(a[p], b[p]) for p in sorted(a.keys() & b.keys())}
    return {"schema": 1, "added_tables": {p: b[p] for p in sorted(b.keys()-a.keys())},
            "removed_tables": {p: a[p] for p in sorted(a.keys()-b.keys())},
            "tables": tables, "old_schemas": a, "new_schemas": b,
            "warning": "Widths are inferred from offsets; types and semantic changes are not proven."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-romfs", type=Path, required=True)
    p.add_argument("--new-romfs", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if any(args.out.resolve().is_relative_to(r.resolve()) for r in
           (args.old_romfs, args.new_romfs)):
        p.error("report must be outside both original RomFS roots")
    result = compare_roots(args.old_romfs, args.new_romfs)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as f:
        json.dump(result, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
