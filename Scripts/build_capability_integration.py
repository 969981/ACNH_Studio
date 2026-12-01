#!/usr/bin/env python3
"""Rebuild static capability from archived source bytes and join to ItemIntegrationCore."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
from acnh303_item_capability_core import run, NCA, DEC

def git(*args):
    return subprocess.check_output(["git",*args])

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if a.output.exists(): raise FileExistsError(a.output)
    a.output.mkdir(parents=True)
    refs={"original":"resource/acnh-3.0.3","converted":"resource/converted-3.0.3"}
    pins={k:git("rev-parse","refs/remotes/origin/"+v+"^{commit}").decode().strip() for k,v in refs.items()}
    input_hashes={}
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        for name in ("ItemKind","ItemParam"):
            for key,rel in (("original",Path(NCA)/(name+".bcsv")),
                            ("converted",Path(DEC)/(name+".csv")),
                            ("converted",Path(DEC)/(name+".json"))):
                raw=git("show",pins[key]+":"+rel.as_posix())
                input_hashes[rel.as_posix()]=sha(raw)
                target=root/rel
                target.parent.mkdir(parents=True,exist_ok=True)
                target.write_bytes(raw)
        cap=a.output/"capability"
        run(root,cap)
    manifest=json.loads((cap/"manifest.json").read_text("utf-8"))
    for path,h in manifest["files"].items():
        if sha((cap/path).read_bytes())!=h: raise ValueError("capability output digest "+path)
    item=a.output/"item.sqlite3"
    subprocess.run([sys.executable,str(Path(__file__).with_name("build_item_integration.py")),"--output",str(item)],check=True)
    item_manifest=json.loads(item.with_suffix(".manifest.json").read_text("utf-8"))
    if item_manifest["pins"]["converted"]!=pins["converted"]:
        raise ValueError("converted source moved during build")
    with sqlite3.connect(item) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute("ATTACH DATABASE ? AS cap",(str((cap/"acnh_item_behavior.sqlite3").resolve()),))
        def n(sql):return db.execute(sql).fetchone()[0]
        if n("SELECT count(*) FROM cap.item_identity c JOIN native_item_fields i USING(item_id) WHERE c.source_row_sha256=i.row_sha256")!=11178:
            raise ValueError("capability row identity or digest mismatch")
        if n("SELECT count(*) FROM cap.item_identity")!=11178:
            raise ValueError("unexpected capability coverage")
        # Preserve the original evidence database independently; copy each table with
        # its original schema and data, using an explicit prefix for collisions.
        tables=[x[0] for x in db.execute("SELECT name FROM cap.sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        for t in tables:
            if not t.replace("_","").isalnum():raise ValueError("invalid table name")
            db.execute(f'CREATE TABLE "cap_{t}" AS SELECT * FROM cap."{t}"')
        for t in ("item_identity","item_capability","item_delivery_policy","item_static_behavior_profile","item_record_codec_profile"):
            db.execute(f'CREATE UNIQUE INDEX "cap_{t}_id" ON "cap_{t}"(item_id)')
        db.executescript("""
        CREATE VIEW item_with_capability AS SELECT i.item_id,i.internal_name,i.name_CNzh,
          c.inventory_static_candidate,c.static_flags_json,c.max_stack_raw_s16,c.max_stack_candidate,
          c.quantity_model,c.nominal_amount,c.nominal_unit,p.policy,p.reasons_json,
          s.special_drop_candidate,s.runtime_verified
          FROM item_metadata i JOIN cap_item_capability c USING(item_id)
          JOIN cap_item_delivery_policy p USING(item_id)
          JOIN cap_item_static_behavior_profile s USING(item_id);
        """)
        counts={t:n('SELECT count(*) FROM "cap_'+t+'"') for t in tables}
        if n("SELECT count(*) FROM item_with_capability")!=11178 or n("SELECT count(*) FROM cap_item_delivery_policy WHERE policy='enabled'"):
            raise ValueError("capability join or unsafe policy")
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("integrated database integrity")
    out={"schema":"acnh-item-capability-integration-v1","pins":pins,"input_sha256":input_hashes,
         "item_base_manifest":item_manifest,"capability_manifest":manifest,"counts":counts,
         "sqlite_sha256":sha(item.read_bytes()),"publication_ready":False,"runtime_verified":False,
         "copied_tables_have_original_constraints":False}
    (a.output/"capability-integration.manifest.json").write_text(json.dumps(out,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"schema":out["schema"],"counts":counts,"policy_counts":manifest["policy_counts"],
                      "sqlite_sha256":out["sqlite_sha256"],"pins":pins,"runtime_verified":False},ensure_ascii=False))
if __name__=="__main__":main()
