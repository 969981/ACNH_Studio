#!/usr/bin/env python3
"""Validate replayed upstream SQLite resources without promoting candidate SKU flags."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess

PIN="ac264ca1c97453b61383a0b28cad2bc061090c0f"
EXPECTED_VARIANT="9f30ebdd7b89d6cb44373a4656b72aa581757dfadcbf57b77829dbffcece36b9"
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda:f.read(1024*1024),b""):h.update(block)
    return h.hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    root=a.upstream.resolve()
    if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()!=PIN:
        raise ValueError("upstream commit mismatch")
    cap=root/"artifacts/capability-v18"
    var=root/"artifacts/variant-v114-candidate"
    cm=json.loads((cap/"manifest.json").read_text("utf-8"))
    vm=json.loads((var/"manifest.json").read_text("utf-8"))
    if cm["schema"]!="acnh-item-capability-core-v1.8" or vm["schema"]!="acnh-item-variant-core-v1.1.4-candidate":
        raise ValueError("unexpected upstream schema")
    for name,digest in cm["files"].items():
        if sha(cap/name)!=digest: raise ValueError("capability hash mismatch "+name)
    cp=cap/"acnh_item_behavior.sqlite3"
    vp=var/"item_variant_v114_candidate.sqlite3"
    vh=sha(vp)
    if vh!=vm["sqlite_sha256"]:raise ValueError("variant manifest hash mismatch")
    a.output.mkdir(parents=True,exist_ok=False)
    with sqlite3.connect(cp.as_uri()+"?mode=ro",uri=True) as db:
        db.execute("ATTACH DATABASE ? AS variants",(vp.as_uri()+"?mode=ro",))
        for schema in ("main","variants"):
            if db.execute("PRAGMA "+schema+".integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA "+schema+".foreign_key_check").fetchone():
                raise ValueError("database integrity "+schema)
        def count(sql):return db.execute(sql).fetchone()[0]
        if count("SELECT count(*) FROM item_identity")!=11178 or count("SELECT count(*) FROM remake_ability")!=1306:
            raise ValueError("unexpected native item/remake counts")
        if count("SELECT count(*) FROM variants.variant_parent v LEFT JOIN item_identity i USING(item_id) WHERE i.item_id IS NULL"):
            raise ValueError("unknown variant parent ID")
        if count("SELECT count(*) FROM variants.variant_parent v LEFT JOIN item_remake_reference r USING(item_id) WHERE r.item_id IS NULL OR v.remake_id!=r.remake_id"):
            raise ValueError("variant remake reference mismatch")
        tables={}
        for schema in ("main","variants"):
            tables[schema]={}
            for (name,) in db.execute("SELECT name FROM "+schema+".sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall():
                if not name.replace("_","").isalnum():raise ValueError("invalid table")
                tables[schema][name]=count(f'SELECT count(*) FROM {schema}."{name}"')
                cols={r[1] for r in db.execute(f'PRAGMA {schema}.table_info("{name}")')}
                for col in ("sku_enabled","runtime_verified"):
                    if col in cols and count(f'SELECT count(*) FROM {schema}."{name}" WHERE "{col}"!=0'):
                        raise ValueError("unexpected verified runtime or SKU state "+name)
        if count("SELECT count(*) FROM item_delivery_policy WHERE policy='enabled'"):
            raise ValueError("unexpected enabled policy")
        report={"schema":"acnh-studio-native-variant-replay-v1","source_commit":PIN,
                "capability_sqlite_sha256":sha(cp),"variant_sqlite_sha256":vh,
                "historical_variant_sha256":EXPECTED_VARIANT,"historical_byte_equal":vh==EXPECTED_VARIANT,
                "counts":tables,"variant_parent_join":"item_id/remake_id",
                "publication_ready":False,"runtime_verified":False,"sku_enabled":0}
    (a.output/"native-variant-replay.json").write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(report))
if __name__=="__main__":main()
