#!/usr/bin/env python3
"""Close fresh image provenance gaps and upgrade a verified unified SQLite snapshot."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import sqlite3
import zstandard
from audit_fresh_images import ORIGINAL, CONVERTED, PREFIX, TOTAL, read_manifest, universe, pixel, digest
from resource_upgrade_images import checked_png

AUDIT_RUN=46557897896
UNIFIED_RUN=46558064232
BASE_SHA="2800dfd4105ddd6a8572df205fb6eee9a9f73a6ed2dccb79cac891e454585a9f"
ROOT="derived/studio/3.0.3/fresh-images/"
def require(value,message):
    if not value:raise ValueError(message)
def load(p):return json.loads(p.read_text("utf-8"))
def write(p,obj):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n",encoding="utf-8")
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--audit",type=Path,required=True)
    p.add_argument("--shards",type=Path,required=True)
    p.add_argument("--unified",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    source=read_manifest(ORIGINAL,"original")
    converted=read_manifest(CONVERTED,"converted")
    paths=universe(source)
    audit=load(a.audit/"fresh-image-audit.json")
    require((audit["original"],audit["converted"],audit["total"],audit["fresh_decode_complete"])==(ORIGINAL,CONVERTED,TOTAL,True),"fresh audit pin or coverage")
    require(audit["counts"]=={"byte_equal":32207,"no_exact_historical_evidence":419},"unexpected baseline counts")
    require(set(audit["results"])==set(paths),"fresh audit source set")
    tools={}
    shader={}
    for f in sorted(a.shards.glob("*/report.json")):
        m=load(f)
        i=m["shard"]
        require(0<=i<32 and i not in shader,"duplicate or invalid shard")
        require((m["original"],m["converted"],m["shards"])==(ORIGINAL,CONVERTED,32),"shard pin")
        require(set(PREFIX+r["source"] for r in m["results"])==set(paths[i::32]) and len(m["results"])==len(paths[i::32]),"shard coverage")
        for r in m["results"]:
            require(audit["results"][PREFIX+r["source"]]==r,"shard/aggregate record mismatch")
        tools[m["tool_fingerprint"]]=m["tool_evidence"]
        shader[i]=(f.parent,m["tool_fingerprint"])
    require(set(shader)==set(range(32)) and set(tools)==set(audit["tool_fingerprints"]),"all 32 reports required")
    require(len({t["decoder_sha256"] for t in tools.values()})==1,"decoder drift")
    require(len({json.dumps(t["scripts"],sort_keys=True) for t in tools.values()})==1,"script drift")
    base=a.unified/"unified.sqlite3"
    bm=load(a.unified/"unified.manifest.json")
    require(digest(base)==bm["sqlite_sha256"]==BASE_SHA,"unified database mismatch")
    out=a.output
    out.mkdir(parents=True,exist_ok=False)
    dbpath=out/"unified-v1.1.sqlite3"
    shutil.copyfile(base,dbpath)
    extra=[]
    with sqlite3.connect(dbpath) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE fresh_image_source(source_path TEXT PRIMARY KEY REFERENCES original_image_source(path),
          bntx_sha256 TEXT NOT NULL,native_name TEXT NOT NULL,png_sha256 TEXT NOT NULL,pixel_rgba_sha256 TEXT NOT NULL,
          width INTEGER NOT NULL,height INTEGER NOT NULL,canonical_png_path TEXT NOT NULL,comparison TEXT NOT NULL,
          tool_fingerprint TEXT NOT NULL,record_json TEXT NOT NULL);
        CREATE TABLE fresh_variant_image_link(variant_key TEXT NOT NULL,source_path TEXT REFERENCES fresh_image_source(source_path),
          PRIMARY KEY(variant_key,source_path));
        CREATE VIEW item_variant_images_v11 AS SELECT p.item_id,p.remake_id,v.variant_key,v.body_index,v.fabric_index,
          f.native_name,f.canonical_png_path AS png_path,f.png_sha256,f.source_path,f.comparison
          FROM variant_variant_parent p JOIN variant_variant_candidate v USING(item_id)
          JOIN fresh_variant_image_link l USING(variant_key) JOIN fresh_image_source f USING(source_path);
        """)
        for i,path in enumerate(paths):
            r=audit["results"][path]
            shard,tool=shader[i%32]
            require(r["source_sha256"]==source["files"][path]["sha256"],"original sha "+path)
            family=Path(path).name.split("_",2)[1]
            expected=Path(path).name.removeprefix("Layout_"+family+"_").removesuffix(".Nin_NX_NVN.zs")
            require(r["native_name"]==expected and r["output"]==family+"/"+expected+".png","native BRTI/output identity "+path)
            png=r["png"]
            if r["comparison"]=="byte_equal":
                candidates=db.execute("SELECT DISTINCT png_path FROM historical_image_evidence WHERE source_path=? AND png_sha256=? ORDER BY png_path",(path,png["sha256"])).fetchall()
                eligible=[x[0] for x in candidates if x[0] in r["historical_paths"] and converted["files"][x[0]]["sha256"]==png["sha256"]]
                require(eligible,"missing historical byte equality evidence "+path)
                canonical=eligible[0]
            else:
                require(r["comparison"]=="no_exact_historical_evidence","unresolved pixel difference")
                src=shard/"review-images"/r["output"]
                require(checked_png(src)==png and pixel(src)[1]==r["pixel_rgba_sha256"],"fresh PNG digest "+path)
                canonical=ROOT+"png/"+r["output"]
                dst=out/"archive"/canonical
                dst.parent.mkdir(parents=True,exist_ok=True)
                shutil.copyfile(src,dst)
                extra.append({"source_path":path,"png_path":canonical,"source_sha256":r["source_sha256"],"bntx_sha256":r["bntx_sha256"],"png_sha256":png["sha256"],"pixel_rgba_sha256":r["pixel_rgba_sha256"],"tool_fingerprint":tool,"native_name":expected})
            db.execute("INSERT INTO fresh_image_source VALUES(?,?,?,?,?,?,?,?,?,?,?)",(path,r["bntx_sha256"],expected,png["sha256"],r["pixel_rgba_sha256"],png["width"],png["height"],canonical,r["comparison"],tool,json.dumps(r,sort_keys=True)))
        db.execute("""INSERT INTO fresh_variant_image_link SELECT v.variant_key,f.source_path
            FROM variant_archive_resource v JOIN fresh_image_source f ON v.path=f.source_path
            WHERE v.role='layout' AND v.status='exact_blob'""")
        missing=[dict(zip(("variant_key","item_id","remake_id","internal_name","model_name","body_index","fabric_index"),row))
                 for row in db.execute("""SELECT v.variant_key,v.item_id,p.remake_id,p.internal_name,p.model_name,v.body_index,v.fabric_index
                 FROM variant_variant_candidate v JOIN variant_variant_parent p USING(item_id)
                 LEFT JOIN fresh_variant_image_link l USING(variant_key) WHERE l.variant_key IS NULL ORDER BY v.variant_key""")]
        for r in missing:
            r["resource_references"]=[dict(zip(("role","path","expected_git_blob","status"),row)) for row in db.execute("SELECT role,path,expected_git_blob,status FROM variant_archive_resource WHERE variant_key=? ORDER BY role,path",(r["variant_key"],))]
        roles=[dict(zip(("role","status","count"),row)) for row in db.execute("SELECT role,status,count(*) FROM variant_archive_resource GROUP BY role,status ORDER BY role,status")]
        counts={"fresh_sources":db.execute("SELECT count(*) FROM fresh_image_source").fetchone()[0],"fresh_png_archived":len(extra),
                "variant_links":db.execute("SELECT count(*) FROM fresh_variant_image_link").fetchone()[0],
                "variants_covered":db.execute("SELECT count(DISTINCT variant_key) FROM fresh_variant_image_link").fetchone()[0],
                "variants_missing":len(missing)}
        require(counts["fresh_sources"]==TOTAL and len(extra)==419,"closure coverage")
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchone(),"database integrity")
        require(db.execute("SELECT count(*) FROM variant_variant_candidate WHERE sku_enabled!=0 OR runtime_verified!=0").fetchone()[0]==0,"candidate safety")
        report={"schema":"acnh-studio-image-closure-v1","source_audit_run":AUDIT_RUN,"source_unified_run":UNIFIED_RUN,
                "original":ORIGINAL,"converted":CONVERTED,"base_sqlite_sha256":BASE_SHA,"counts":counts,"missing_variants":missing,"resource_roles":roles,
                "tools":tools,"fresh_decode_complete":True,"historical_byte_equal":32207,"newly_verified_sources":419,
                "historical_equivalent_all":False,"all_sources_have_canonical_image":True,"ordinary_variant_image_gate":not missing,
                "runtime_verified":False,"publication_ready":False}
        db.execute("INSERT INTO unified_provenance VALUES(?,?)",("fresh_image_closure",json.dumps(report,sort_keys=True)))
    report["sqlite_sha256"]=digest(dbpath)
    arch=out/"archive"/ROOT
    write(arch/"supplemental-image-manifest.json",{"schema":"acnh-studio-supplemental-images-v1","source_audit_run":AUDIT_RUN,"original":ORIGINAL,"converted":CONVERTED,"files":extra,"tools":tools})
    shutil.copyfile(a.audit/"fresh-image-audit.json",arch/"fresh-image-audit.json")
    with dbpath.open("rb") as src,(arch/"unified-v1.1.sqlite3.zst").open("wb") as dst:
        zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,dst)
    report["compressed_sqlite_sha256"]=digest(arch/"unified-v1.1.sqlite3.zst")
    write(arch/"closure-manifest.json",report)
    write(out/"closure-report.json",report)
    print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":main()
