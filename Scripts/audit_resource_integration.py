#!/usr/bin/env python3
"""Read-only audit of pinned resource trees. Never merges or deletes files."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess

BRANCHES = ("acnh-3.0.3", "converted-3.0.3", "rebuilt-3.0.3",
            "metadata-3.0.3", "villager-images-3.0.3",
            "itemparam-named-3.0.3", "remake-3.0.3")
MANIFESTS = {
    "acnh-3.0.3": ("resource-manifests/original-3.0.3.json", 33651),
    "converted-3.0.3": ("resource-manifests/converted-3.0.3.json", 34769),
}
PREFIXES = ("e10617820db06889e1638499478da0de_NCA/", "UnPack/",
            "assets/", "derived/", "resource-manifests/")

def git(*args):
    return subprocess.check_output(["git", *args])

def tree(ref):
    entries = {}
    for entry in git("ls-tree", "-r", "-z", ref).split(b"\0"):
        if not entry:
            continue
        header, path = entry.split(b"\t", 1)
        mode, kind, oid = header.decode("ascii").split()
        path = path.decode("utf-8")
        if kind == "blob" and path.startswith(PREFIXES):
            entries[path] = (mode, oid)
    return entries

def sha256(oid):
    with subprocess.Popen(["git", "cat-file", "blob", oid], stdout=subprocess.PIPE) as p:
        h = hashlib.sha256()
        for chunk in iter(lambda: p.stdout.read(1024 * 1024), b""):
            h.update(chunk)
        if p.wait() != 0:
            raise RuntimeError("cannot read blob " + oid)
        return h.hexdigest()

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--strict", action="store_true")
    args = ap.parse_args()
    refs = {"main": "refs/remotes/origin/main"}
    refs.update({b: "refs/remotes/origin/resource/" + b for b in BRANCHES})
    pins = {b: git("rev-parse", ref + "^{commit}").decode().strip()
            for b, ref in refs.items()}
    paths = defaultdict(dict)
    blobs = defaultdict(set)
    manifests, counts = {}, {}
    for b, pin in pins.items():
        entries = tree(pin)
        counts[b] = dict(Counter(Path(p).suffix.lower() or "(none)" for p in entries))
        for path, (mode, oid) in entries.items():
            paths[path][b] = {"mode": mode, "blob": oid}
            blobs[oid].add(path)
        if b in MANIFESTS:
            path, expected = MANIFESTS[b]
            if path not in entries:
                manifests[b] = {"complete": False, "reason": "manifest missing"}
                continue
            data = json.loads(git("show", pin + ":" + path))
            files = data.get("files", {})
            valid = isinstance(files, dict) and len(files) == expected
            mismatches = []
            if isinstance(files, dict):
                for name, meta in files.items():
                    actual = entries.get(name)
                    if not isinstance(meta, dict) or not actual or meta.get("git_blob") != actual[1]:
                        mismatches.append(name)
            manifests[b] = {"complete": data.get("complete") is True and valid and not mismatches,
                            "expected": expected, "actual": len(files),
                            "blob_mismatches": mismatches, "counts": data.get("counts"),
                            "fresh_decode_verified": data.get("fresh_decode_verified")}
    conflicts = {p: v for p, v in paths.items()
                 if len({(x["mode"], x["blob"]) for x in v.values()}) > 1}
    identical_paths = sum(len(v) > 1 and p not in conflicts for p, v in paths.items())
    duplicates = []
    # Git blob IDs identify equal byte streams. Recompute SHA256 for every
    # candidate shared by distinct paths, not just identical inherited paths.
    for oid, names in sorted(blobs.items()):
        if len(names) > 1:
            duplicates.append({"git_blob": oid, "sha256": sha256(oid),
                               "paths": sorted(names)})
    folded = defaultdict(list)
    for path in paths:
        folded[path.casefold()].append(path)
    case_conflicts = [sorted(v) for v in folded.values() if len(v) > 1]
    report = {"schema": "acnh-resource-integration-audit-v1", "pins": pins,
              "extensions_by_branch": counts, "manifests": manifests,
              "unique_paths": len(paths), "identical_shared_paths": identical_paths,
              "path_conflicts": conflicts, "case_conflicts": case_conflicts,
              "duplicate_content_groups": duplicates,
              "sha256_scope": "distinct-path equal Git blob candidates",
              "merge_gate": not conflicts and not case_conflicts
                            and all(x["complete"] for x in manifests.values())}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({k: report[k] for k in ("pins", "manifests", "unique_paths", "identical_shared_paths", "merge_gate")}, ensure_ascii=False))
    return 1 if args.strict and not report["merge_gate"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
