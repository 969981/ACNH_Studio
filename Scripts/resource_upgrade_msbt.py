#!/usr/bin/env python3
"""Lossless TXT2 span fingerprints by MSBT label, independently of text index."""
import argparse
import hashlib
import json
from pathlib import Path
from acnh_formats import FormatError, bounded, detect, number, decompress, parse_sarc


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inspect_msbt(data):
    if detect(data) != "msbt" or len(data) < 32:
        raise FormatError("invalid MSBT header")
    order = {b"\xff\xfe": "little", b"\xfe\xff": "big"}.get(data[8:10])
    if not order or data[12] not in (0, 1, 2):
        raise FormatError("unsupported MSBT byte order or encoding")
    n = number(data, 14, 2, order)
    if n > 64:
        raise FormatError("too many MSBT sections")
    at, sections = 32, {}
    for _ in range(n):
        tag = bounded(data, at, 4).decode("ascii")
        size = number(data, at+4, 4, order)
        if tag in sections:
            raise FormatError("duplicate MSBT section")
        sections[tag] = bounded(data, at+16, size)
        at = (at+16+size+15)&~15
    if "TXT2" not in sections:
        raise FormatError("missing TXT2")
    txt = sections["TXT2"]
    u32 = lambda d, p: number(d, p, 4, order)
    count = u32(txt, 0)
    if count > 200_000:
        raise FormatError("too many TXT2 entries")
    offsets = [u32(txt, 4+i*4) for i in range(count)]
    if any(x < 4+4*count or x > len(txt) for x in offsets) or offsets != sorted(offsets):
        raise FormatError("invalid TXT2 offsets")
    spans = [txt[a:b] for a,b in zip(offsets, offsets[1:]+[len(txt)])]
    labels = {}
    if "LBL1" in sections:
        lbl = sections["LBL1"]
        groups = u32(lbl, 0)
        if groups > 100_000:
            raise FormatError("too many label groups")
        for g in range(groups):
            count_g, pos = u32(lbl,4+g*8), u32(lbl,8+g*8)
            if count_g > 200_000 or (count_g and pos < 4+8*groups):
                raise FormatError("invalid LBL1 group")
            for _ in range(count_g):
                length = number(lbl,pos,1)
                name = bounded(lbl,pos+1,length).decode("utf-8","strict")
                idx = u32(lbl,pos+1+length)
                if not name or idx >= count or name in labels:
                    raise FormatError("invalid or duplicate label")
                labels[name] = idx
                pos += 5+length
    linked = set(labels.values())
    return {"sha256": digest(data), "byteorder": order, "encoding": data[12],
            "labels": {name: {"index": i, "sha256": digest(spans[i]), "bytes": len(spans[i])}
                       for name,i in sorted(labels.items())},
            "unlabelled": {str(i): digest(span) for i,span in enumerate(spans) if i not in linked},
            "other_sections": {k:digest(v) for k,v in sections.items() if k not in ("TXT2","LBL1")}}


def compare_msbt(a,b):
    x,y = a["labels"], b["labels"]
    same = x.keys() & y.keys()
    changed = {k: {"old":x[k], "new":y[k]} for k in sorted(same)
               if (x[k]["sha256"],a["encoding"],a["byteorder"]) != (y[k]["sha256"],b["encoding"],b["byteorder"])}
    moved = sorted(k for k in same if x[k]["index"] != y[k]["index"])
    return {"added_labels":sorted(y.keys()-x.keys()), "removed_labels":sorted(x.keys()-y.keys()),
            "raw_span_changed":changed, "index_moved":moved,
            "unlabelled_changed":a["unlabelled"] != b["unlabelled"],
            "other_sections_changed":a["other_sections"] != b["other_sections"],
            "encoding_changed":(a["encoding"],a["byteorder"]) != (b["encoding"],b["byteorder"])}


def read_archive(path):
    data = path.read_bytes()
    raw, _ = decompress(data)
    _, members = parse_sarc(raw)
    return {"sha256":digest(data), "members":{name:payload for name,payload in members}}


def compare_archives(old,new):
    a,b = read_archive(old),read_archive(new)
    x,y = a["members"],b["members"]
    changed = {}
    for name in sorted(x.keys() & y.keys()):
        if x[name] == y[name]:
            continue
        entry = {"old_sha256":digest(x[name]),"new_sha256":digest(y[name])}
        if detect(x[name]) == detect(y[name]) == "msbt":
            entry["msbt"] = compare_msbt(inspect_msbt(x[name]),inspect_msbt(y[name]))
        changed[name] = entry
    def describe(m,names):
        result = {}
        for name in sorted(names):
            entry = {"sha256":digest(m[name])}
            if detect(m[name]) == "msbt":
                entry["labels"] = sorted(inspect_msbt(m[name])["labels"])
            result[name] = entry
        return result
    return {"old_sha256":a["sha256"],"new_sha256":b["sha256"],
            "added_members":describe(y,y.keys()-x.keys()),"removed_members":describe(x,x.keys()-y.keys()),
            "changed_members":changed,"unchanged_members":len(x.keys()&y.keys())-len(changed),
            "warning":"Raw TXT2 spans include terminators/control bytes and may include padding; changes are not proof of displayed text differences."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-romfs", type=Path, required=True)
    p.add_argument("--new-romfs", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    roots = [r.resolve(strict=True) for r in (args.old_romfs,args.new_romfs)]
    if any(args.out.resolve().is_relative_to(r) for r in roots):
        p.error("output must be outside RomFS")
    sets = []
    for r in roots:
        folder = r/"Message"
        if not folder.is_dir() or folder.is_symlink():
            raise ValueError("missing or unsafe Message folder")
        files = {p.name:p for p in folder.glob("*.sarc.zs")}
        if not files or any(p.is_symlink() for p in files.values()):
            raise ValueError("empty or unsafe message archive set")
        sets.append(files)
    a,b = sets
    added,removed = sorted(b.keys()-a.keys()),sorted(a.keys()-b.keys())
    reports = {}
    for name in sorted(a.keys()&b.keys()):
        if digest(a[name].read_bytes()) != digest(b[name].read_bytes()):
            reports[name] = compare_archives(a[name],b[name])
    for name in added:
        archive = read_archive(b[name])
        reports[name] = {"status":"added_archive","sha256":archive["sha256"],
                         "members":{k:{"sha256":digest(v),"labels":sorted(inspect_msbt(v)["labels"]) if detect(v)=="msbt" else None} for k,v in archive["members"].items()}}
    for name in removed:
        archive = read_archive(a[name])
        reports[name] = {"status":"removed_archive","sha256":archive["sha256"],
                         "members":{k:{"sha256":digest(v),"labels":sorted(inspect_msbt(v)["labels"]) if detect(v)=="msbt" else None} for k,v in archive["members"].items()}}
    report = {"schema":1,"added_archives":added,"removed_archives":removed,"archives":reports,
              "unchanged_archives":len(a.keys()&b.keys())-sum(k in a and k in b for k in reports)}
    args.out.parent.mkdir(parents=True,exist_ok=True)
    with args.out.open("x",encoding="utf-8") as f:
        json.dump(report,f,ensure_ascii=False,indent=2,sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    main()
