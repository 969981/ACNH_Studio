#!/usr/bin/env python3
"""Restore exact immutable name sidecar without expiring CI artifacts."""
import argparse,hashlib,json,os,sqlite3,tempfile,urllib.request
from pathlib import Path
PIN="ea331bf7dc13c030fa8cc22cfaf685f957ab3724"
BASE=f"https://raw.githubusercontent.com/969981/ACNH_Studio/{PIN}/derived/studio/3.0.3/remake-names/v1/"
SHA="97b4a86cae86305ce44e914998a0228f4785cb43ed6d4d8f2b2b18e689011768"
FILES=("native-remake-names.sqlite3","manifest.json","native-writer-windows.json")
def get(name):
    with urllib.request.urlopen(BASE+name,timeout=120) as r:
        b=r.read(64*1024*1024+1)
    if len(b)>64*1024*1024:raise ValueError("archive too large")
    return b
def main():
    p=argparse.ArgumentParser();p.add_argument("--out",type=Path,default=Path("native-remake"));a=p.parse_args()
    if a.out.exists():raise ValueError("output already exists; choose a new directory")
    provenance=get("archive-provenance.json");meta=json.loads(provenance)
    assert meta["schema"]=="acnh-remake-name-archive-v1" and meta["source_run"]==46635194770 and meta["runtime_verified"] is False
    assert set(meta["files"])==set(FILES) and meta["files"][FILES[0]]==SHA
    a.out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.out.parent) as temp:
        root=Path(temp)/"verified";root.mkdir()
        for name in FILES:
            b=get(name);assert hashlib.sha256(b).hexdigest()==meta["files"][name],name
            (root/name).write_bytes(b)
        m=json.loads((root/"manifest.json").read_text())
        assert m["schema"]=="acnh-native-remake-name-evidence-v1" and m["sqlite_sha256"]==SHA and m["runtime_verified"] is False
        with sqlite3.connect((root/FILES[0]).resolve().as_uri()+"?mode=ro",uri=True) as db:
            assert db.execute("PRAGMA integrity_check").fetchone()==("ok",)
            assert not db.execute("PRAGMA foreign_key_check").fetchall()
            for table,n in {"native_kind":189,"item_kind":11178,"remake_slot":11985,"body_name":92078,"shared_name_source":1498,"fabric_name_candidate":22092}.items():
                assert db.execute("SELECT count(*) FROM "+table).fetchone()==(n,)
        (root/"archive-provenance.json").write_bytes(provenance)
        if a.out.exists():raise ValueError("output appeared during restore")
        os.rename(root,a.out)
    print("Restored pinned name evidence",PIN,SHA)
if __name__=="__main__":main()
