#!/usr/bin/env python3
"""Rebuild ACNH Studio 3.0.3 resources from the verified original archive."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
from import_studio_resources import PREFIX, PIN, EXPECTED, verify

SCRIPTS = Path(__file__).resolve().parent

def run(name, *args):
    subprocess.run([sys.executable, str(SCRIPTS/name), *map(str,args)], check=True)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=SCRIPTS.parent)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--cache", type=Path)
    p.add_argument("--wimgt", type=Path)
    p.add_argument("--skip-images", action="store_true")
    a = p.parse_args()
    root = a.root.resolve(strict=True)
    rom = root/PREFIX
    out = a.out.resolve()
    if not a.skip_images and (not a.wimgt or not a.wimgt.is_file() or not a.cache):
        p.error("full conversion requires --wimgt and --cache; or explicitly use --skip-images")
    if out.is_relative_to(rom) or rom.is_relative_to(out):
        p.error("output must be separate from source")
    manifest = json.loads((root/"resource-manifests/original-3.0.3.json").read_text("utf-8"))
    if manifest.get("source_commit") != PIN or manifest.get("counts") != EXPECTED or manifest.get("complete") is not True:
        raise ValueError("Original archive is not a verified 3.0.3 snapshot")
    from collections import Counter
    from import_studio_resources import category
    files = manifest["files"]
    if dict(Counter(category(path) for path in files)) != EXPECTED:
        raise ValueError("Archive manifest coverage mismatch")
    for path, meta in files.items():
        actual = verify(root/path, meta["git_blob"])
        if any(actual[k] != meta[k] for k in actual):
            raise ValueError("Source digest mismatch: "+path)
    out.mkdir(parents=True, exist_ok=False)
    state = {"source_commit": PIN, "version": "3.0.3", "stages": {}, "complete": False,
             "publication_ready": False}
    report = out/"conversion-state.json"
    def save():
        report.write_text(json.dumps(state, indent=2, sort_keys=True)+"\n", encoding="utf-8")
    save()
    try:
        for kind in ("tables", "messages", "byml"):
            run("unpack_acnh.py", "--root", root, "--out", out/"UnPack", "--kind", kind,
                "--strict", "--extract-members", "--resume")
            state["stages"][kind] = json.loads((out/"UnPack/_meta/summary.json").read_text("utf-8"))
            save()
        run("unpack_acnh.py", "--root", root, "--out", out/"UnPack", "--verify", "--strict")
        # Same pinned ROM is the schema baseline for 3.0.3 only, not a future-version check.
        run("resource_upgrade_catalog.py", "--old-romfs", rom, "--new-romfs", rom,
            "--version", "3.0.3", "--out", out/"catalog")
        state["stages"]["catalog"] = json.loads((out/"catalog/catalog-manifest.json").read_text("utf-8"))
        save()
        if not a.skip_images:
            run("resource_upgrade_images.py", "--romfs", rom, "--wimgt", a.wimgt.resolve(),
                "--cache", a.cache.resolve(), "--out", out/"images", "--report", out/"images-report.json")
            images = json.loads((out/"images-report.json").read_text("utf-8"))
            state["stages"]["images"] = {"counts": images["counts"], "complete": images["complete"]}
            if not images["complete"]:
                raise ValueError("Image conversion incomplete")
        else:
            state["stages"]["images"] = {"status": "explicitly_skipped"}
        state["complete"] = not a.skip_images and all(
            not state["stages"][kind]["status_counts"].get(status, 0)
            for kind in ("tables", "messages", "byml") for status in ("failed", "unsupported", "partial"))
    except Exception as e:
        state["error"] = str(e)
        raise
    finally:
        save()
if __name__ == "__main__":
    main()
