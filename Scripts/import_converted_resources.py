#!/usr/bin/env python3
"""Archive already-converted ACNH data, selecting original PNGs using historical evidence."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import tempfile
import shutil
from import_studio_resources import SOURCE, PIN, PREFIX, git, verify, publish
from resource_upgrade_legacy_images import candidates

DATA_PREFIXES = ("UnPack/1/Bcsv/", "UnPack/1/Message/", "UnPack/1/Param/",
                 "assets/evidence/rom-database/", "assets/evidence/rom-items/",
                 "assets/evidence/rom-villager/", "assets/evidence/rom-completeness/",
                 "assets/evidence/rom-clothing-layout/")
REPORT_PREFIXES = ("assets/evidence/rom-items/batch-", "assets/evidence/rom-villager/batch-",
                   "assets/evidence/rom-completeness/native-layout-batches/")

def tree(source):
    result = {}
    for entry in git(source, "ls-tree", "-r", "-z", PIN, "--", "UnPack/1/Bcsv", "UnPack/1/Message",
                     "UnPack/1/Param", "assets").split(b"\0"):
        if not entry:
            continue
        head, path = entry.split(b"\t", 1)
        mode, kind, sha = head.decode("ascii").split()
        if mode == "100644" and kind == "blob":
            result[path.decode("utf-8")] = sha
    return result

def restore(source, paths):
    if paths:
        git(source, "--literal-pathspecs", "restore", "--source="+PIN, "--worktree",
            "--pathspec-from-file=-", "--pathspec-file-nul",
            data=b"".join(p.encode()+b"\0" for p in paths))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--destination", type=Path, default=Path("."))
    p.add_argument("--publish-branch")
    p.add_argument("--batch", type=int, default=500)
    a = p.parse_args()
    root = a.destination.resolve(strict=True)
    if not 1 <= a.batch <= 1000:
        p.error("batch must be 1..1000")
    if a.publish_branch:
        if git(root, "status", "--porcelain").strip() or git(root, "branch", "--show-current").decode().strip()!=a.publish_branch:
            p.error("Publishing requires a clean worktree on the selected branch")
    with tempfile.TemporaryDirectory(prefix="acnh-converted-") as tmp:
        source = Path(tmp)
        git(source, "init")
        git(source, "remote", "add", "origin", SOURCE)
        git(source, "config", "remote.origin.promisor", "true")
        git(source, "config", "remote.origin.partialclonefilter", "blob:none")
        git(source, "fetch", "--depth=1", "--filter=blob:none", "origin", PIN)
        objects = tree(source)
        reports = sorted(x for x in objects if x.startswith(REPORT_PREFIXES) and x.endswith(".json"))
        if not reports:
            raise ValueError("No historical image evidence")
        restore(source, reports)
        png_hashes = defaultdict(set)
        for name in reports:
            report = source/name
            verify(report, objects[name])
            for row in candidates(json.loads(report.read_bytes())):
                png = row["png_path"]
                if not png.startswith("assets/images/") or not png.endswith(".png") or ".." in Path(png).parts:
                    raise ValueError("Invalid evidence PNG path: "+png)
                if png in objects:
                    png_hashes[png].add(row["png_sha256"])
        files = sorted(set(png_hashes) | {x for x in objects if x.startswith(DATA_PREFIXES)})
        if not png_hashes or not all(any(x.startswith(prefix) for x in files) for prefix in DATA_PREFIXES):
            raise ValueError("Empty expected archive category")
        manifest = {}
        for offset in range(0, len(files), a.batch):
            batch = files[offset:offset+a.batch]
            missing = [x for x in batch if not (root/x).exists()]
            restore(source, missing)
            for name in batch:
                dest = root/name
                if not dest.exists():
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if not dest.parent.resolve().is_relative_to(root):
                        raise ValueError("Unsafe destination: "+name)
                    temp = dest.with_name(dest.name+".import-tmp")
                    shutil.copyfile(source/name,temp)
                    try:
                        meta = verify(temp,objects[name])
                        if name in png_hashes and meta["sha256"] not in png_hashes[name]:
                            raise ValueError("Historical PNG evidence mismatch: "+name)
                        temp.replace(dest)
                    finally:
                        temp.unlink(missing_ok=True)
                    (source/name).unlink(missing_ok=True)
                meta = verify(dest,objects[name])
                if name in png_hashes and meta["sha256"] not in png_hashes[name]:
                    raise ValueError("Historical PNG evidence mismatch: "+name)
                manifest[name] = {"git_blob":objects[name], **meta,
                                  "kind":"historical_original_png" if name in png_hashes else "historical_data_or_evidence"}
            if a.publish_branch:
                publish(root,a.publish_branch,batch,f"Archive converted resources {offset+1}-{offset+len(batch)}")
            print(f"Verified {offset+len(batch)}/{len(files)}",flush=True)
        output = root/"resource-manifests"/"converted-3.0.3.json"
        output.parent.mkdir(exist_ok=True)
        output.write_text(json.dumps({"source_commit":PIN,"counts":dict(Counter(x["kind"] for x in manifest.values())),
                                      "complete":True,"historical_snapshot":True,
                                      "fresh_decode_verified":False,"files":manifest},sort_keys=True,indent=2)+"\n",encoding="utf-8")
        if a.publish_branch:
            publish(root,a.publish_branch,[output.relative_to(root).as_posix()],"Verify historical converted resource archive")
if __name__ == "__main__":
    main()
