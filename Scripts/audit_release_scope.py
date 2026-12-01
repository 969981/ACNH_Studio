#!/usr/bin/env python3
"""Audit all outstanding upstream PNG references and the two parasol model sources."""
import argparse, hashlib, json, sqlite3, subprocess, shutil
from collections import Counter
from pathlib import Path
import zstandard
from resource_upgrade_images import checked_png
from audit_fresh_images import ORIGINAL,CONVERTED,read_manifest,PREFIX

SOURCE="ac264ca1c97453b61383a0b28cad2bc061090c0f"
PARASOL_SOURCE="a960199febc0693e9c108f62c3d3f112ec2cb5ba"
FRESH="10a44fddc038245bcd014f10694990e1e2bf0f81"
ROOT=Path("derived/studio/3.0.3/fresh-images")
PARASOL={"FtrWherearenParasol":"d71e1a7295d7162d246e81129cde2c36bc5d9191","FtrWherearenParasolReBody0":"617ab01a3c76dd68f2f3c7a7b6c0dc8ef0d681b2","FtrWherearenParasolReBody1":"9d1a6c6e8c3ad86eb455b64c7aee3f27665e8d54"}
def require(v,m):
    if not v:raise ValueError(m)
def git(root,*args):
    return subprocess.check_output(["git","-C",str(root),*args])
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()
def tree(root,pin,prefix):
    rows={}
    for row in git(root,"ls-tree","-rz",pin,"--",prefix).split(b"\0"):
        if not row:continue
        head,path=row.split(b"\t",1)
        mode,kind,oid=head.decode().split()
        if kind=="blob":rows[path.decode()]=oid
    return rows
def write(p,obj):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+"\n","utf-8")
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--upstream",type=Path,required=True)
    p.add_argument("--parasol",type=Path,required=True)
    p.add_argument("--fresh",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    out=a.out;out.mkdir(parents=True,exist_ok=False)
    for root,pin in ((a.upstream,SOURCE),(a.parasol,PARASOL_SOURCE),(a.fresh,FRESH)):
        require(git(root,"rev-parse","HEAD").decode().strip()==pin,"source pin mismatch")
    manifest=json.loads((a.fresh/ROOT/"closure-manifest.json").read_text("utf-8"))
    require(manifest["all_sources_have_canonical_image"] and manifest["counts"]["fresh_sources"]==32626,"image closure incomplete")
    archive=out/"archive"
    dbpath=out/"unified-v1.2.sqlite3"
    compressed=a.fresh/ROOT/"unified-v1.1.sqlite3.zst"
    require(sha(compressed.read_bytes())==manifest["compressed_sqlite_sha256"],"compressed base hash")
    with compressed.open("rb") as src,dbpath.open("xb") as dst:zstandard.ZstdDecompressor().copy_stream(src,dst)
    require(sha(dbpath.read_bytes())==manifest["sqlite_sha256"],"base SQLite hash")
    converted=read_manifest(CONVERTED,"converted")
    orig=read_manifest(ORIGINAL,"original")
    supplemental=[]
    with sqlite3.connect(dbpath) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE extra_png_reference(variant_key TEXT NOT NULL,path TEXT NOT NULL,git_blob TEXT NOT NULL,png_sha256 TEXT NOT NULL,
          archive_path TEXT NOT NULL,classification TEXT NOT NULL,native_source_proven INTEGER NOT NULL CHECK(native_source_proven=0),
          PRIMARY KEY(variant_key,path));
        CREATE TABLE special_variant_resource(variant_key TEXT PRIMARY KEY,body_path TEXT NOT NULL,body_git_blob TEXT NOT NULL,
          status TEXT NOT NULL CHECK(status='native_composite_icon_unresolved'),native_icon_verified INTEGER NOT NULL CHECK(native_icon_verified=0));
        """)
        rows=db.execute("SELECT variant_key,path,expected_git_blob FROM variant_archive_resource WHERE role='png' AND status='not_in_archive_scope' ORDER BY variant_key,path").fetchall()
        require(len(rows)==56,"unexpected extra PNG references")
        for key,path,oid in rows:
            pp=Path(path)
            require(path.startswith("assets/images/") and pp.suffix==".png" and ".." not in pp.parts,"invalid upstream PNG path")
            raw=git(a.upstream,"show",SOURCE+":"+path)
            require(blob(raw)==oid,"PNG blob mismatch "+path)
            h=sha(raw)
            same=db.execute("SELECT DISTINCT canonical_png_path FROM fresh_image_source WHERE png_sha256=? ORDER BY canonical_png_path",(h,)).fetchall()
            # Equal bytes are an alias candidate, never proof that a different variant uses that icon.
            classification="byte_alias_candidate" if same else "upstream_png_candidate"
            dest=archive/path;dest.parent.mkdir(parents=True,exist_ok=True)
            if dest.exists():require(dest.read_bytes()==raw,"duplicate path conflict")
            else:dest.write_bytes(raw)
            require(checked_png(dest)["sha256"]==h,"PNG validation "+path)
            db.execute("INSERT INTO extra_png_reference VALUES(?,?,?,?,?,?,0)",(key,path,oid,h,path,classification))
            supplemental.append({"variant_key":key,"path":path,"git_blob":oid,"sha256":h,"classification":classification,"same_bytes_canonical_paths":[x[0] for x in same]})
        models=[]
        for stem,oid in PARASOL.items():
            path=PREFIX+"Model/"+stem+".Nin_NX_NVN.zs"
            raw=git(a.parasol,"show",PARASOL_SOURCE+":"+path)
            require(blob(raw)==oid,"parasol original mismatch")
            dest=archive/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
            models.append({"path":path,"git_blob":oid,"sha256":sha(raw)})
        # Audit the complete native layout name inventory at the historical source pin.
        layout=tree(a.upstream,SOURCE,PREFIX+"Model")
        candidates=[p for p in layout if "Layout_" in p and "wherearenparasol" in p.casefold()]
        require(not candidates,"unexpected native layout aliases require review")
        missing=db.execute("SELECT v.variant_key FROM variant_variant_candidate v LEFT JOIN fresh_variant_image_link l USING(variant_key) WHERE l.variant_key IS NULL ORDER BY v.variant_key").fetchall()
        require(missing==[("14735:0:0",),("14735:1:0",)],"unexpected missing variants")
        for body in (0,1):
            stem="FtrWherearenParasolReBody"+str(body)
            db.execute("INSERT INTO special_variant_resource VALUES(?,?,?,'native_composite_icon_unresolved',0)",("14735:"+str(body)+":0",PREFIX+"Model/"+stem+".Nin_NX_NVN.zs",PARASOL[stem]))
        counts={"native_image_sources":db.execute("SELECT count(*) FROM fresh_image_source").fetchone()[0],
                "ordinary_variants_exact":db.execute("SELECT count(DISTINCT variant_key) FROM fresh_variant_image_link").fetchone()[0],
                "extra_png_references_audited":len(supplemental),"extra_unique_png_paths":len({r["path"] for r in supplemental}),
                "extra_png_classification":dict(Counter(r["classification"] for r in supplemental)),"parasol_original_sources":len(models),"native_composite_icons_unresolved":len(missing)}
        require(counts["native_image_sources"]==32626 and counts["ordinary_variants_exact"]==13054,"unexpected baseline coverage")
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchone(),"SQLite integrity")
        report={"schema":"acnh-studio-release-scope-audit-v1","original":ORIGINAL,"converted":CONVERTED,"fresh":FRESH,"variant_upstream":SOURCE,"parasol_upstream":PARASOL_SOURCE,"counts":counts,"extra_png_references":supplemental,"parasol_models":models,"parasol_exact_layout_matches":candidates,"original_images_complete":True,"historical_equivalent_all":False,"all_variant_native_icons_complete":False,"geometry_and_rooms_verified":False,"runtime_verified":False,"publication_ready":False}
        db.execute("INSERT INTO unified_provenance VALUES(?,?)",("release_scope_audit",json.dumps(report,sort_keys=True)))
    report["sqlite_sha256"]=sha(dbpath.read_bytes())
    target=archive/"derived/studio/3.0.3/release-audit"
    target.mkdir(parents=True,exist_ok=True)
    with dbpath.open("rb") as src,(target/"unified-v1.2.sqlite3.zst").open("wb") as dst:zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,dst)
    report["compressed_sqlite_sha256"]=sha((target/"unified-v1.2.sqlite3.zst").read_bytes())
    write(target/"release-scope-manifest.json",report)
    write(out/"report.json",report)
    print(json.dumps({k:v for k,v in report.items() if k not in ("extra_png_references","parasol_models")},ensure_ascii=False))
if __name__=="__main__":main()
