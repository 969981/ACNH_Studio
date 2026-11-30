#!/usr/bin/env python3
"""Inventory and diff unpacked ACNH RomFS resources, independent of NCA names."""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path

SCHEMA = 1
SUFFIX = ".Nin_NX_NVN.zs"
FAMILIES = ("FtrIcon", "ClosetIcon", "GardeningIcon", "NpcIcon", "NpcBromide")


def category(rel):
    parts = rel.split("/")
    if parts[0] == "Bcsv" and rel.endswith(".bcsv"):
        return "bcsv"
    if parts[0] == "Message":
        return "message"
    if parts[0] == "Model" and rel.endswith(SUFFIX):
        name = parts[-1]
        for family in FAMILIES:
            if name.startswith("Layout_" + family + "_"):
                return "image:" + family
    return None


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def scan(root, version):
    root = root.resolve(strict=True)
    for directory in ("Bcsv", "Message", "Model"):
        if not (root / directory).is_dir():
            raise ValueError(f"missing RomFS directory: {directory}")
    files = {}
    for directory in ("Bcsv", "Message", "Model"):
        for path in sorted((root / directory).rglob("*")):
            rel = path.relative_to(root).as_posix()
            kind = category(rel)
            if not kind or not path.is_file():
                continue
            if path.is_symlink() or not path.resolve().is_relative_to(root):
                raise ValueError(f"unsafe resource path: {rel}")
            before = path.stat()
            digest = sha256(path)
            after = path.stat()
            if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                raise ValueError(f"file changed during scan: {rel}")
            files[rel] = {"category": kind, "bytes": after.st_size, "sha256": digest}
    counts = dict(sorted(Counter(v["category"] for v in files.values()).items()))
    expected = {"bcsv", "message"} | {"image:" + f for f in FAMILIES}
    missing = expected - counts.keys()
    if missing:
        raise ValueError("empty expected categories: " + ", ".join(sorted(missing)))
    return {"schema": SCHEMA, "version": version, "counts": counts, "files": files}


def load(path):
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if data.get("schema") != SCHEMA or not isinstance(data.get("files"), dict):
        raise ValueError(f"unsupported manifest: {path}")
    return data


def diff(old, new):
    a, b = old["files"], new["files"]
    added = sorted(b.keys() - a.keys())
    removed = sorted(a.keys() - b.keys())
    changed = sorted(p for p in a.keys() & b.keys() if a[p] != b[p])
    return {"schema": SCHEMA, "old_version": old["version"], "new_version": new["version"],
            "counts": {"added": len(added), "removed": len(removed),
                       "changed": len(changed), "unchanged": len(a.keys() & b.keys()) - len(changed)},
            "old_category_counts": old["counts"], "new_category_counts": new["counts"],
            "added": {p: b[p] for p in added}, "removed": {p: a[p] for p in removed},
            "changed": {p: {"old": a[p], "new": b[p]} for p in changed}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    s = sub.add_parser("scan")
    s.add_argument("--romfs", type=Path, required=True)
    s.add_argument("--version", required=True)
    s.add_argument("--out", type=Path, required=True)
    d = sub.add_parser("diff")
    d.add_argument("--old", type=Path, required=True)
    d.add_argument("--new", type=Path, required=True)
    d.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "scan":
        if args.out.resolve().is_relative_to(args.romfs.resolve()):
            parser.error("output must be outside the original RomFS")
        result = scan(args.romfs, args.version)
    else:
        if args.out.resolve() in (args.old.resolve(), args.new.resolve()):
            parser.error("output must not overwrite an input manifest")
        result = diff(load(args.old), load(args.new))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, ensure_ascii=False, sort_keys=True, indent=2)
        handle.write("\n")
    print(json.dumps(result["counts"], ensure_ascii=False, sort_keys=True))


if __name__ == "__main__":
    main()
