#!/usr/bin/env python3
"""Read-only typed static instance profile query; no game operations."""
import argparse,json,sqlite3
from contextlib import closing
from pathlib import Path
from catalog_api import sha
def query(path,manifest,item_id,field=False):
    m=json.loads(Path(manifest).read_text())
    if m.get("item_instance_scope_gate") is not True or sha(Path(path))!=m["sqlite_sha256"]:
        raise ValueError("instance database digest/scope mismatch")
    if type(item_id) is not int or not 0<=item_id<=65535:raise ValueError("invalid ID")
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True)) as db:
        db.row_factory=sqlite3.Row;db.execute("PRAGMA query_only=ON")
        sql="SELECT * FROM field_flower_instance_profile WHERE plant_id=?" if field else "SELECT * FROM item_instance_profile WHERE item_id=?"
        row=db.execute(sql,(item_id,)).fetchone()
        return {"scope":"static_field_flower" if field else "static_inventory","runtime_verified":False,"profile":dict(row) if row else None}
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--db",type=Path,required=True);p.add_argument("--manifest",type=Path,required=True);p.add_argument("--item-id",type=int,required=True);p.add_argument("--field",action="store_true")
    a=p.parse_args();print(json.dumps(query(a.db,a.manifest,a.item_id,a.field),ensure_ascii=False,indent=2))
