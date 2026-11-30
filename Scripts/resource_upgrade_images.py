#!/usr/bin/env python3
"""Version-independent, strict single-BRTI PNG export and two-layer cache."""
import argparse
import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
from pathlib import Path
from importlib.metadata import version
from resource_upgrade_inventory import category, SUFFIX, sha256
from acnh303_babybed_texture_export import extract, convert
from acnh303_assets import png_info, valid_name
from acnh303_media_l3 import validate_png

DEPENDENCIES = ("resource_upgrade_images.py", "resource_upgrade_inventory.py",
                "acnh303_babybed_texture_export.py", "probe_acnh_babybed_textures.py",
                "acnh_formats.py", "acnh303_assets.py", "acnh303_media_l3.py")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(decoder):
    home = Path(__file__).resolve().parent
    evidence = {"decoder_sha256": sha256(decoder),
                "scripts": {name: sha256(home/name) for name in DEPENDENCIES},
                "python": sys.version, "platform": platform.platform(),
                "pillow": version("Pillow"), "zstandard": version("zstandard"),
                "command": "wimgt DECODE --dest"}
    return digest(json.dumps(evidence, sort_keys=True).encode()), evidence


def checked_png(path):
    meta = png_info(path)
    validate_png(path)
    return meta


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as f:
        tmp = Path(f.name)
        try:
            json.dump(data, f, ensure_ascii=False, sort_keys=True, indent=2)
            f.write("\n")
        except BaseException:
            f.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def copy_checked(src, dst, meta):
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        if checked_png(dst) != meta:
            raise ValueError(f"existing output conflicts: {dst}")
        return
    with tempfile.NamedTemporaryFile(dir=dst.parent, delete=False) as f:
        tmp = Path(f.name)
    try:
        shutil.copyfile(src, tmp)
        if checked_png(tmp) != meta:
            raise ValueError("copy verification failed")
        os.replace(tmp, dst)
    finally:
        tmp.unlink(missing_ok=True)


def source_list(root):
    root = root.resolve(strict=True)
    folder = root/"Model"
    if not folder.is_dir() or folder.is_symlink():
        raise ValueError("missing or unsafe Model directory")
    result = []
    seen = set()
    for p in sorted(folder.rglob("*"+SUFFIX)):
        rel = p.relative_to(root).as_posix()
        kind = category(rel)
        if not kind or not kind.startswith("image:"):
            continue
        if not p.is_file() or p.is_symlink() or not p.resolve().is_relative_to(root):
            raise ValueError(f"unsafe source: {rel}")
        family = kind.split(":")[1]
        name = p.name.removeprefix("Layout_"+family+"_").removesuffix(SUFFIX)+".png"
        if not valid_name(name):
            raise ValueError(f"unsafe output name: {name}")
        out = family+"/"+name
        if out.casefold() in seen:
            raise ValueError(f"duplicate output path: {out}")
        seen.add(out.casefold())
        result.append((p,rel,name,out))
    if not result:
        raise ValueError("no recognized layout image sources")
    return result


def check_entry(cache, entry, source_hash, name):
    if entry.get("source_sha256") != source_hash or entry.get("native_name") != name[:-4]:
        raise ValueError("cached source identity/name mismatch")
    bntx = entry.get("bntx_sha256","")
    if len(bntx)!=64 or any(c not in "0123456789abcdef" for c in bntx):
        raise ValueError("invalid cached BNTX key")
    png = cache/"bntx"/bntx/"image.png"
    if checked_png(png) != entry["png"]:
        raise ValueError("cached PNG hash or metadata mismatch")
    return png


def process(rec, decoder, cache, output, timeout=120):
    path, rel, name, target = rec
    source_hash = sha256(path)
    index = cache/"sources"/(source_hash+".json")
    if index.exists():
        entry = json.loads(index.read_text("utf-8"))
        png = check_entry(cache, entry, source_hash, name)
        mode = "source_cache_hit"
    else:
        original, containers = extract(path, rel)
        if digest(original) != source_hash:
            raise ValueError("source changed while extracting")
        if len(containers)!=1 or len(containers[0]["native_textures"])!=1:
            raise ValueError("not exactly one BNTX and one BRTI; manual component review required")
        c = containers[0]
        native = c["native_textures"][0]["name"]
        if native != name[:-4]:
            raise ValueError(f"BRTI name mismatch: {native!r} != {name[:-4]!r}")
        blob = c["bntx_bytes"]
        bntx = digest(blob)
        folder = cache/"bntx"/bntx
        png, metadata = folder/"image.png", folder/"meta.json"
        if metadata.exists():
            info = json.loads(metadata.read_text("utf-8"))
            if info.get("bntx_sha256") != bntx or info.get("native_name") != native or checked_png(png)!=info["png"]:
                raise ValueError("BNTX cache provenance or PNG mismatch")
            mode = "bntx_cache_hit"
        else:
            with tempfile.TemporaryDirectory(prefix="acnh-upgrade-") as tmp:
                results = convert(decoder, blob, Path(tmp), timeout)
                if len(results)!=1:
                    raise ValueError("decoder must yield exactly one validated PNG")
                converted = results[0][0]
                meta = checked_png(converted)
                copy_checked(converted,png,meta)
                info = {"bntx_sha256":bntx,"native_name":native,"png":meta}
                write_json(metadata,info)
            mode = "decoded"
        entry = {"source_sha256":source_hash,"bntx_sha256":bntx,"native_name":native,"png":info["png"]}
        write_json(index,entry)
    if sha256(path)!=source_hash:
        raise ValueError("source changed during export")
    copy_checked(png,output/target,entry["png"])
    return {"source":rel,"output":target,"status":mode,**entry}


def run(root, decoder, cache, output, selected=None, limit=None):
    root, decoder, cache, output = (p.resolve() for p in (root,decoder,cache,output))
    if not decoder.is_file():
        raise ValueError("decoder missing")
    if any(p.is_relative_to(root) for p in (cache,output)) or cache.is_relative_to(output) or output.is_relative_to(cache):
        raise ValueError("RomFS, cache and output must be separate")
    key, evidence = fingerprint(decoder)
    rows = source_list(root)
    if selected is not None:
        if not set(selected).issubset({r[1] for r in rows}):
            raise ValueError("requested source not in recognized layout inventory")
        rows = [r for r in rows if r[1] in selected]
    full = len(rows)
    if limit is not None:
        if limit<1:
            raise ValueError("limit must be positive")
        rows=rows[:limit]
    report={"schema":1,"tool_fingerprint":key,"tool_evidence":evidence,
            "selected_count":full,"attempted":len(rows),"partial":selected is not None or len(rows)!=full,
            "results":[],"runtime_ui_verified":False}
    for rec in rows:
        try:
            result=process(rec,decoder,cache/key,output)
        except Exception as exc:
            result={"source":rec[1],"status":"failed","error":str(exc)[:500]}
        report["results"].append(result)
    from collections import Counter
    report["counts"]=dict(Counter(r["status"] for r in report["results"]))
    report["complete"] = not report["partial"] and not report["counts"].get("failed",0)
    return report


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--romfs",type=Path,required=True)
    p.add_argument("--wimgt",type=Path,required=True)
    p.add_argument("--cache",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--source",action="append",help="Exact relative source, repeatable")
    p.add_argument("--limit",type=int)
    a=p.parse_args()
    if a.report.resolve().is_relative_to(a.romfs.resolve()) or a.report.exists():
        p.error("report must be a new file outside RomFS")
    r=run(a.romfs,a.wimgt,a.cache,a.out,a.source,a.limit)
    write_json(a.report,r)
    print(json.dumps(r["counts"],sort_keys=True))
    return 1 if r["counts"].get("failed",0) else 0


if __name__=="__main__":
    raise SystemExit(main())
