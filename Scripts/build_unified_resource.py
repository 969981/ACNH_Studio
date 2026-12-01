#!/usr/bin/env python3
"""Build a unified query SQLite from independent verified databases and archive evidence."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from collections import Counter
from audit_fresh_images import ORIGINAL, CONVERTED, read_manifest, history, universe, PREFIX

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
    a.output.mkdir(parents=True,exist_ok=False)
    scripts=Path(__file__).resolve().parent
    item=a.output/"unified.sqlite3"
    npc=a.output/"npc-source.sqlite3"
    for script,target in (("build_item_integration.py",item),("build_npc_integration.py",npc)):
        subprocess.run([sys.executable,str(scripts/script),"--output",str(target)],check=True)
    im=json.loads(item.with_suffix(".manifest.json").read_text("utf-8"))
    nm=json.loads(npc.with_suffix(".manifest.json").read_text("utf-8"))
    if im["pins"]["converted"]!=CONVERTED:raise ValueError("converted pin drift")
    root=a.upstream.resolve()/"artifacts"
    cap=root/"capability-v18/acnh_item_behavior.sqlite3"
    var=root/"variant-v114-candidate/item_variant_v114_candidate.sqlite3"
    capm=json.loads((cap.parent/"manifest.json").read_text("utf-8"))
    varm=json.loads((var.parent/"manifest.json").read_text("utf-8"))
    if sha(cap)!=capm["files"][cap.name] or sha(var)!=varm["sqlite_sha256"]:raise ValueError("replay manifest hash")
    om=read_manifest(ORIGINAL,"original")
    cm=read_manifest(CONVERTED,"converted")
    historical=history(cm)
    paths=set(universe(om))
    with sqlite3.connect(item) as db:
        db.execute("PRAGMA foreign_keys=ON")
        inputs={"npc":npc,"cap":cap,"variant":var}
        def n(sql):return db.execute(sql).fetchone()[0]
        def require(condition,msg):
            if not condition:raise ValueError(msg)
        copied={}
        for schema,src in inputs.items():
            db.execute("ATTACH DATABASE ? AS "+schema,(src.resolve().as_uri()+"?mode=ro",))
            require(db.execute("PRAGMA "+schema+".integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA "+schema+".foreign_key_check").fetchone(),"source integrity "+schema)
            copied[schema]={}
            for (t,) in db.execute("SELECT name FROM "+schema+".sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name").fetchall():
                require(t.replace("_","").isalnum(),"unsafe name")
                target=schema+"_"+t
                db.execute(f'CREATE TABLE "{target}" AS SELECT * FROM {schema}."{t}"')
                copied[schema][t]=n(f'SELECT count(*) FROM "{target}"')
        require(n("SELECT count(*) FROM cap_item_identity c JOIN native_item_fields i USING(item_id) WHERE c.source_row_sha256=i.row_sha256")==11178,"capability original row hashes")
        require(n("SELECT count(*) FROM variant_variant_parent p LEFT JOIN item_metadata i USING(item_id) WHERE i.item_id IS NULL")==0,"variant item IDs")
        require(n("SELECT count(*) FROM variant_variant_parent p LEFT JOIN cap_item_remake_reference r USING(item_id) WHERE r.item_id IS NULL OR r.remake_id!=p.remake_id")==0,"variant remake IDs")
        require(n("SELECT count(*) FROM npc_npc_identity")==489 and n("SELECT count(*) FROM npc_npc_source")==491,"NPC coverage")
        for table,cols in (("cap_item_identity","item_id"),("cap_item_capability","item_id"),("cap_item_delivery_policy","item_id"),("variant_variant_parent","item_id"),("variant_variant_candidate","variant_key"),("npc_npc_identity","res_name"),("npc_npc_locale","res_name,locale"),("npc_npc_source","source_table,source_index")):
            db.execute(f"CREATE UNIQUE INDEX unified_{table}_key ON {table}({cols})")
        db.executescript("""
        CREATE TABLE original_image_source(path TEXT PRIMARY KEY,sha256 TEXT NOT NULL,git_blob TEXT NOT NULL);
        CREATE TABLE historical_image_evidence(source_path TEXT REFERENCES original_image_source,
          png_path TEXT NOT NULL,png_sha256 TEXT NOT NULL,png_git_blob TEXT NOT NULL,native_name TEXT NOT NULL,
          report_path TEXT NOT NULL,record_json TEXT NOT NULL,PRIMARY KEY(source_path,png_path,report_path));
        CREATE TABLE variant_archive_resource(variant_key TEXT NOT NULL,role TEXT NOT NULL,path TEXT NOT NULL,
          expected_git_blob TEXT NOT NULL,archive_git_blob TEXT,status TEXT NOT NULL,PRIMARY KEY(variant_key,role,path));
        CREATE TABLE variant_image_link(variant_key TEXT NOT NULL,source_path TEXT NOT NULL,png_path TEXT NOT NULL,
          report_path TEXT NOT NULL,PRIMARY KEY(variant_key,source_path,png_path,report_path),
          FOREIGN KEY(source_path,png_path,report_path) REFERENCES historical_image_evidence);
        CREATE TABLE unified_provenance(name TEXT PRIMARY KEY,value_json TEXT NOT NULL);
        CREATE INDEX variant_image_by_key ON variant_image_link(variant_key);
        CREATE VIEW item_variant_images AS SELECT p.item_id,p.remake_id,v.variant_key,v.body_index,v.fabric_index,
          e.native_name,e.png_path,e.png_sha256,e.source_path FROM variant_variant_parent p
          JOIN variant_variant_candidate v USING(item_id) JOIN variant_image_link l USING(variant_key)
          JOIN historical_image_evidence e USING(source_path,png_path,report_path);
        CREATE VIEW unified_item AS SELECT m.item_id,m.internal_name,m.name_CNzh,c.inventory_static_candidate,
          c.max_stack_candidate,c.quantity_model,r.remake_id,p.policy FROM item_metadata m
          JOIN cap_item_capability c USING(item_id) JOIN cap_item_delivery_policy p USING(item_id)
          LEFT JOIN cap_item_remake_reference r USING(item_id);
        """)
        db.executemany("INSERT INTO original_image_source VALUES(?,?,?)",
                       ((path,om["files"][path]["sha256"],om["files"][path]["git_blob"]) for path in sorted(paths)))
        for path in sorted(paths):
            for e in historical.get(path,[]):
                if e["source_sha256"]!=om["files"][path]["sha256"]:continue
                family=Path(path).name.split("_",2)[1]
                expected=Path(path).name.removeprefix("Layout_"+family+"_").removesuffix(".Nin_NX_NVN.zs")
                if e["native_name"]!=expected:continue
                pp=e["png_path"]
                db.execute("INSERT OR IGNORE INTO historical_image_evidence VALUES(?,?,?,?,?,?,?)",
                    (path,pp,e["png_sha256"],cm["files"][pp]["git_blob"],e["native_name"],e["evidence_path"],json.dumps(e,sort_keys=True)))
        for key,role,path,blob in db.execute("SELECT variant_key,role,path,git_blob_sha1 FROM variant_variant_resource"):
            entry=om["files"].get(path) or cm["files"].get(path)
            actual=entry["git_blob"] if entry else None
            status="exact_blob" if actual==blob else ("blob_mismatch" if actual else "not_in_archive_scope")
            db.execute("INSERT INTO variant_archive_resource VALUES(?,?,?,?,?,?)",(key,role,path,blob,actual,status))
        db.execute("""INSERT INTO variant_image_link SELECT v.variant_key,e.source_path,e.png_path,e.report_path
          FROM variant_archive_resource v JOIN historical_image_evidence e ON v.path=e.source_path
          WHERE v.role='layout' AND v.status='exact_blob'""")
        require(n("SELECT count(*) FROM unified_item")==11178,"unified item coverage")
        require(n("SELECT count(*) FROM variant_variant_candidate WHERE sku_enabled!=0 OR runtime_verified!=0")==0,"candidate safety")
        counts={t:n("SELECT count(*) FROM "+t) for t in ("original_image_source","historical_image_evidence","variant_archive_resource","variant_image_link")}
        counts["historical_sources_with_evidence"]=n("SELECT count(DISTINCT source_path) FROM historical_image_evidence")
        counts["variants_with_exact_image_evidence"]=n("SELECT count(DISTINCT variant_key) FROM variant_image_link")
        counts["variant_archive_status"]=dict(db.execute("SELECT status,count(*) FROM variant_archive_resource GROUP BY status"))
        counts["sources_with_multiple_png_hashes"]=n("SELECT count(*) FROM (SELECT source_path FROM historical_image_evidence GROUP BY source_path HAVING count(DISTINCT png_sha256)>1)")
        evidence={"item_manifest":im,"npc_manifest":nm,"capability_sha256":sha(cap),"variant_sha256":sha(var),
                  "original":ORIGINAL,"converted":CONVERTED,"copied_tables":copied,"image_counts":counts,
                  "historical_evidence_only":True,"fresh_decode_verified":False,"publication_ready":False,
                  "copied_tables_preserve_original_constraints":False}
        db.executemany("INSERT INTO unified_provenance VALUES(?,?)",((k,json.dumps(v,ensure_ascii=False,sort_keys=True)) for k,v in evidence.items()))
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchone(),"unified SQLite integrity")
    evidence["sqlite_sha256"]=sha(item)
    (a.output/"unified.manifest.json").write_text(json.dumps(evidence,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({"schema":"acnh-unified-resource-v1","image_counts":counts,"copied_tables":copied,"sqlite_sha256":evidence["sqlite_sha256"],"publication_ready":False}))
if __name__=="__main__":main()
