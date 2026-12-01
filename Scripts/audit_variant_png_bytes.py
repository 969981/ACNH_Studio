#!/usr/bin/env python3
"""Audit archived variant PNG bytes, distinct from actual desktop rendering."""
import argparse
import hashlib
import json
import sqlite3
import urllib.request
from pathlib import Path, PurePosixPath
from urllib.parse import quote
from contextlib import closing

SOURCE="51ac6e1a7a326039c0955b4eafe5473f6b1d2462"
BASE=f"https://raw.githubusercontent.com/969981/ACNH_Studio/{SOURCE}/"
LIMIT=8*1024*1024
def verify(data,expected):
    if len(data)>LIMIT or not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("invalid PNG signature or size")
    if hashlib.sha256(data).hexdigest()!=expected:
        raise ValueError("PNG digest mismatch")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",type=Path,required=True)
    p.add_argument("--manifest",type=Path,required=True)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--root",type=Path,help="audit every unique path from this resource root")
    g.add_argument("--sample",action="store_true",help="fetch small fixed sample from pinned archive commit")
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--path-list",type=Path,help="emit NUL-separated exact paths for a pinned Git checkout")
    a=p.parse_args()
    m=json.loads(a.manifest.read_text(encoding="utf-8"))
    with a.db.open("rb") as f:
        if m.get("item_instance_scope_gate") is not True or hashlib.file_digest(f,"sha256").hexdigest()!=m["sqlite_sha256"]:
            raise ValueError("unverified instance database")
    with closing(sqlite3.connect(a.db.resolve().as_uri()+"?mode=ro",uri=True)) as db:
        rows=db.execute("SELECT variant_key,path,sha256,kind,native_icon_verified FROM variant_display_image ORDER BY variant_key,path").fetchall()
    keys={r[0] for r in rows}
    native={r[0] for r in rows if r[4]}
    assert len(keys)==13056 and len(native)==13054
    paths={}
    for key,path,digest,kind,native_flag in rows:
        relative=PurePosixPath(path)
        if relative.is_absolute() or ".." in relative.parts or ":" in path or "\\" in path or relative.suffix.lower()!=".png":
            raise ValueError(f"unsafe archive path: {path}")
        if path in paths and paths[path]!=digest:
            raise ValueError(f"conflicting path digest: {path}")
        paths[path]=digest
    if a.path_list:
        if a.sample:raise ValueError("path list requires full mode")
        a.path_list.write_bytes(b"".join(path.encode("utf-8")+b"\0" for path in sorted(paths)))
        print(f"Exported {len(paths)} unique archive paths")
        return
    if a.sample:
        ordinary=[r for r in rows if r[4]]
        selected={r[1]:r[2] for r in [ordinary[0],ordinary[len(ordinary)//2],ordinary[-1],*[r for r in rows if not r[4]]]}
    else:
        selected=paths
    checked=[];failed=[]
    for path,digest in sorted(selected.items()):
        try:
            if a.sample:
                with urllib.request.urlopen(BASE+quote(path,safe="/"),timeout=45) as f:data=f.read(LIMIT+1)
            else:
                root=a.root.resolve(strict=True)
                target=(root/path).resolve(strict=True)
                if not target.is_relative_to(root):raise ValueError("resource escapes root")
                with target.open("rb") as f:data=f.read(LIMIT+1)
            verify(data,digest)
            checked.append({"path":path,"sha256":digest,"size":len(data)})
        except Exception as e:failed.append({"path":path,"error":str(e)})
    report={"source_commit":SOURCE if a.sample else None,"mode":"sample" if a.sample else "full_local",
        "variant_keys":len(keys),"native_variant_keys":len(native),"unique_paths":len(paths),
        "selected":len(selected),"verified":len(checked),"failed":failed,"files":checked,
        "desktop_render_verified":False,"runtime_verified":False}
    a.out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in report.items() if k not in ("files","failed")}|{"failures":len(failed)},ensure_ascii=False))
    if failed:raise SystemExit(1)
if __name__=="__main__":main()
