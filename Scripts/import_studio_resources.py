#!/usr/bin/env python3
"""Copy pinned ACNH RomFS files without renaming or re-encoding them."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

SOURCE = "https://github.com/969981/ACNH_Resources.git"
PIN = "48f6c579c52ad3a4fe1d12957b0e3060f2244d76"
PREFIX = "e10617820db06889e1638499478da0de_NCA/1/"
FAMILIES = ("FtrIcon", "GardeningIcon", "ClosetIcon", "NpcIcon", "NpcBromide")
EXPECTED = {"bcsv": 234, "message": 155, "field_param": 636,
            "image:FtrIcon": 25794, "image:GardeningIcon": 383,
            "image:ClosetIcon": 5480, "image:NpcIcon": 488, "image:NpcBromide": 481}

def git(root, *args, data=None):
    return subprocess.run(["git", "-C", str(root), *args], input=data,
                          stdout=subprocess.PIPE, check=True).stdout

def category(path):
    if not path.startswith(PREFIX):
        return None
    rel = path[len(PREFIX):]
    if rel.startswith("Bcsv/") and rel.endswith(".bcsv"):
        return "bcsv"
    if rel.startswith("Message/"):
        return "message"
    if rel.startswith("Param/Field/"):
        return "field_param"
    if rel.startswith("Model/") and rel.endswith(".Nin_NX_NVN.zs"):
        for family in FAMILIES:
            if Path(rel).name.startswith("Layout_" + family + "_"):
                return "image:" + family
    return None

def inventory(source):
    result = {}
    for entry in git(source, "ls-tree", "-r", "-z", PIN, "--", PREFIX).split(b"\0"):
        if not entry:
            continue
        header, raw_path = entry.split(b"\t", 1)
        mode, kind, sha = header.decode("ascii").split()
        path = raw_path.decode("utf-8")
        cat = category(path)
        if cat:
            if mode != "100644" or kind != "blob" or path in result:
                raise ValueError("Unexpected source entry: " + path)
            result[path] = {"category": cat, "git_blob": sha}
    counts = dict(collections.Counter(x["category"] for x in result.values()))
    if counts != EXPECTED:
        raise ValueError(f"Pinned inventory differs from expected baseline: {counts}")
    return dict(sorted(result.items()))

def verify(path, expected):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Not a regular file: {path}")
    size = path.stat().st_size
    blob = hashlib.sha1(f"blob {size}\0".encode())
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""):
            blob.update(block)
            sha.update(block)
    if blob.hexdigest() != expected:
        raise ValueError(f"Git blob mismatch: {path}")
    return {"bytes": size, "sha256": sha.hexdigest()}

def publish(root, branch, paths, message):
    if paths:
        git(root, "--literal-pathspecs", "add", "--pathspec-from-file=-",
            "--pathspec-file-nul", data=b"".join(p.encode()+b"\0" for p in paths))
    status = subprocess.run(["git", "-C", str(root), "diff", "--cached", "--quiet"])
    if status.returncode == 1:
        git(root, "commit", "-m", message)
        git(root, "push", "origin", "HEAD:refs/heads/"+branch)
    elif status.returncode != 0:
        raise RuntimeError("Cannot inspect staged changes")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--destination", type=Path, default=Path("."))
    p.add_argument("--source", type=Path, help="Existing local source Git repository containing the pinned commit")
    p.add_argument("--batch", type=int, default=500)
    p.add_argument("--publish-branch", help="Explicit opt-in: commit and push verified batches")
    a = p.parse_args()
    root = a.destination.resolve(strict=True)
    if a.batch < 1 or a.batch > 1000:
        p.error("batch must be 1..1000")
    if a.publish_branch:
        if git(root, "status", "--porcelain").strip():
            p.error("publishing requires a clean destination Git worktree")
        if git(root, "branch", "--show-current").decode().strip() != a.publish_branch:
            p.error("check out the intended publish branch first")
    with tempfile.TemporaryDirectory(prefix="acnh-source-") as tmp:
        source = a.source.resolve(strict=True) if a.source else Path(tmp)
        if not a.source:
            git(source, "init")
            git(source, "remote", "add", "origin", SOURCE)
            git(source, "config", "remote.origin.promisor", "true")
            git(source, "config", "remote.origin.partialclonefilter", "blob:none")
            git(source, "fetch", "--depth=1", "--filter=blob:none", "origin", PIN)
        rows = inventory(source)
        print("Selected original files:", len(rows), flush=True)
        paths = list(rows)
        for offset in range(0, len(paths), a.batch):
            batch = paths[offset:offset+a.batch]
            missing = []
            for path in batch:
                dest = root / path
                if dest.exists() or dest.is_symlink():
                    rows[path].update(verify(dest, rows[path]["git_blob"]))
                else:
                    missing.append(path)
            if missing:
                # Restore only requested paths; do not check out the full source repository.
                # Existing source worktrees are never changed: read via git cat-file instead.
                if not a.source:
                    git(source, "--literal-pathspecs", "restore", "--source="+PIN,
                        "--worktree", "--pathspec-from-file=-", "--pathspec-file-nul",
                        data=b"".join(x.encode()+b"\0" for x in missing))
                for path in missing:
                    dest = root / path
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    if not dest.parent.resolve().is_relative_to(root):
                        raise ValueError("Unsafe destination: " + path)
                    data = git(source, "cat-file", "blob", rows[path]["git_blob"]) if a.source else (source/path).read_bytes()
                    temp = dest.with_name(dest.name+".import-tmp")
                    with temp.open("xb") as f:
                        f.write(data)
                    try:
                        rows[path].update(verify(temp, rows[path]["git_blob"]))
                        os.replace(temp, dest)
                    finally:
                        temp.unlink(missing_ok=True)
            if a.publish_branch:
                publish(root, a.publish_branch, batch, f"Archive ACNH original resources {offset+1}-{offset+len(batch)}")
            print(f"Verified {offset+len(batch)}/{len(paths)}", flush=True)
        manifest = root/"resource-manifests"/"original-3.0.3.json"
        manifest.parent.mkdir(parents=True, exist_ok=True)
        report = {"source": SOURCE, "source_commit": PIN, "original_root": PREFIX,
                  "counts": EXPECTED, "files": rows, "complete": True}
        manifest.write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2)+"\n", encoding="utf-8")
        if a.publish_branch:
            publish(root, a.publish_branch, [manifest.relative_to(root).as_posix()], "Verify complete ACNH 3.0.3 original resource archive")
if __name__ == "__main__":
    main()
