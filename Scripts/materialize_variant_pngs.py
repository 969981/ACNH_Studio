#!/usr/bin/env python3
"""Fetch exact archived PNG blobs in bounded bulk batches before checkout."""
import argparse, os, subprocess
from pathlib import Path

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,required=True)
    p.add_argument("--pin",required=True)
    p.add_argument("--paths",type=Path,required=True)
    a=p.parse_args()
    paths=set(a.paths.read_bytes().rstrip(b"\0").split(b"\0"))
    if len(paths)!=13052:raise ValueError("unexpected PNG path count")
    git=["git","-C",str(a.root)]
    tree=subprocess.check_output(git+["ls-tree","-rz",a.pin])
    blobs={}
    for row in tree.split(b"\0"):
        if not row:continue
        meta,name=row.split(b"\t",1)
        if name in paths:
            mode,kind,oid=meta.split()
            if kind!=b"blob" or mode not in (b"100644",b"100755"):
                raise ValueError(f"not a regular PNG: {name!r}")
            blobs[name]=oid
    if set(blobs)!=paths:raise ValueError(f"missing paths: {len(paths-set(blobs))}")
    oids=sorted(set(blobs.values()))
    print(f"Resolved {len(paths)} paths to {len(oids)} distinct blobs",flush=True)
    for start in range(0,len(oids),256):
        chunk=oids[start:start+256]
        subprocess.run(git+["-c","protocol.version=2","fetch","--no-tags","--no-write-fetch-head","--recurse-submodules=no","--stdin","origin"],
                       input=b"\n".join(chunk)+b"\n",check=True,timeout=180)
        print(f"Fetched {start+len(chunk)}/{len(oids)} blobs",flush=True)
    env={**os.environ,"GIT_NO_LAZY_FETCH":"1"}
    out=subprocess.check_output(git+["cat-file","--batch-check"],input=b"\n".join(oids)+b"\n",env=env)
    rows=out.splitlines()
    if len(rows)!=len(oids) or any(len(r.split())!=3 or r.split()[1]!=b"blob" for r in rows):
        raise ValueError("bulk blob fetch incomplete")
    print("All requested blob objects present",flush=True)
if __name__=="__main__":main()
