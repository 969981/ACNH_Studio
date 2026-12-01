#!/usr/bin/env python3
"""Publish a static image catalog with explicit non-native preview exceptions."""
import argparse, hashlib, json, sqlite3, subprocess, shutil
from pathlib import Path
import zstandard
from resource_upgrade_images import checked_png
from audit_release_scope import require, blob, write
BASE="28a40db8305c14b58a52fdeff1d0219e59e581a2"
FRESH="10a44fddc038245bcd014f10694990e1e2bf0f81"
UPSTREAM_RUN=46365146860
UPSTREAM_SHA="d2bef42bec057d014537a5779cba7945dc226176"
PREVIEWS={0:("3c81c720f2d415bdc60498f9810d4f74a2e0ae64ac6ede355a0923e21bdf1d59","971dc1a68d1b2d3453b6971e27457e24b00f3ed66d6b9bded178e581577d8c3c"),
          1:("d223d0d371bee31ff18969335f5c5209487dcbc48f1405f7a18c05a979c1eb79","d434361e0f05c12257a9fdb6ed7b5fcd6589e70507caa021f3af716d2de0679c")}
ROOT=Path("derived/studio/3.0.3/final-release")
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):return json.loads(p.read_text("utf-8"))
def git(root,*args):return subprocess.check_output(["git","-C",str(root),*args])
def main():
    p=argparse.ArgumentParser()
    for x in ("base","fresh","preview","out"):p.add_argument("--"+x,type=Path,required=True)
    a=p.parse_args()
    require(git(a.base,"rev-parse","HEAD").decode().strip()==BASE,"release scope pin")
    require(git(a.fresh,"rev-parse","HEAD").decode().strip()==FRESH,"fresh scope pin")
    base=a.base/"derived/studio/3.0.3/release-audit"
    bm=load(base/"release-scope-manifest.json")
    fm=load(a.fresh/"derived/studio/3.0.3/fresh-images/closure-manifest.json")
    require(bm["original_images_complete"] and bm["counts"]["native_image_sources"]==32626 and fm["all_sources_have_canonical_image"],"source image gate")
    require(bm["counts"]["extra_png_references_audited"]==56 and len(bm["extra_png_references"])==56,"extra PNG gate")
    for e in bm["extra_png_references"]+bm["parasol_models"]:
        raw=git(a.base,"show",BASE+":"+e["path"])
        require(blob(raw)==e["git_blob"] and sha(raw)==e["sha256"],"archive bytes "+e["path"])
    require(bm["counts"]["native_composite_icons_unresolved"]==2 and not bm["all_variant_native_icons_complete"],"unexpected native icon exception set")
    m=load(a.preview/"render-manifest.json")
    audit=load(a.preview/"pixel-audit.json")
    require(m["schema"]=="acnh303-parasol-v53-normal-hd-preview-v1" and m["resolution"]==[1024,1024],"preview manifest")
    require(audit["schema"]=="acnh303-parasol-v53-normal-comparison-v1" and audit["preview_passed"] and audit["render_count"]==8,"preview audit")
    require(m["native_render_verified"] is False and audit["native_runtime_verified"] is False and not audit["sku_enabled"],"preview scope")
    require(len(m["records"])==8,"preview render count")
    out=a.out;out.mkdir(parents=True,exist_ok=False)
    archive=out/"archive"/ROOT;archive.mkdir(parents=True)
    dbpath=out/"unified-v1.3.sqlite3"
    raw=base/"unified-v1.2.sqlite3.zst"
    require(sha(raw.read_bytes())==bm["compressed_sqlite_sha256"],"compressed SQLite")
    with raw.open("rb") as src,dbpath.open("xb") as dst:zstandard.ZstdDecompressor().copy_stream(src,dst)
    require(sha(dbpath.read_bytes())==bm["sqlite_sha256"],"SQLite source hash")
    selected=[]
    for body,(expected,glb) in PREVIEWS.items():
        rs=[r for r in m["records"] if (r["body"],r["mode"],r["view"])==(body,"float_normal","front")]
        require(len(rs)==1,"preview record")
        r=rs[0];name="FtrWherearenParasol_body"+str(body)+"_float_normal_front_1024.png"
        require(r["file"]==name and r["file_sha256"]==expected and r["source_glb_sha256"]==glb,"preview accepted source hash")
        src=a.preview/name
        meta=checked_png(src)
        require(meta["sha256"]==expected and meta["width"]==meta["height"]==1024,"preview bytes")
        from PIL import Image
        with Image.open(src) as im:
            require(im.mode=="RGBA" and im.getchannel("A").getextrema()==(0,255),"preview alpha coverage")
        dst=archive/"preview"/name;dst.parent.mkdir(exist_ok=True);shutil.copyfile(src,dst)
        selected.append({"variant_key":"14735:"+str(body)+":0","path":(ROOT/"preview"/name).as_posix(),"sha256":expected,"source_glb_sha256":glb,"source_run":UPSTREAM_RUN,"kind":"derived_blender_preview","native_icon_verified":False})
    shutil.copyfile(a.preview/"render-manifest.json",archive/"parasol-render-manifest.json")
    shutil.copyfile(a.preview/"pixel-audit.json",archive/"parasol-pixel-audit.json")
    with sqlite3.connect(dbpath) as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE special_variant_preview(variant_key TEXT PRIMARY KEY REFERENCES special_variant_resource(variant_key),
          path TEXT NOT NULL,sha256 TEXT NOT NULL,source_glb_sha256 TEXT NOT NULL,
          source_run INTEGER NOT NULL,kind TEXT NOT NULL CHECK(kind='derived_blender_preview'),
          native_icon_verified INTEGER NOT NULL CHECK(native_icon_verified=0));
        CREATE VIEW variant_display_image AS SELECT variant_key,png_path AS path,png_sha256 AS sha256,'native_layout' AS kind,1 AS native_icon_verified
          FROM item_variant_images_v11 UNION ALL SELECT variant_key,path,sha256,kind,native_icon_verified FROM special_variant_preview;
        """)
        for r in selected:db.execute("INSERT INTO special_variant_preview VALUES(?,?,?,?,?,?,0)",(r["variant_key"],r["path"],r["sha256"],r["source_glb_sha256"],r["source_run"],r["kind"]))
        count=lambda sql:db.execute(sql).fetchone()[0]
        require(count("SELECT count(*) FROM fresh_image_source")==32626,"native source coverage")
        require(count("SELECT count(*) FROM extra_png_reference")==56,"extra source coverage")
        require(count("SELECT count(*) FROM variant_variant_candidate")==13056,"ordinary variant count")
        require(count("SELECT count(DISTINCT variant_key) FROM variant_display_image")==13056,"display coverage")
        require(count("SELECT count(DISTINCT variant_key) FROM variant_display_image WHERE native_icon_verified=1")==13054,"native icon coverage")
        require(count("SELECT count(*) FROM variant_variant_candidate WHERE runtime_verified!=0 OR sku_enabled!=0")==0,"candidate safety")
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchone(),"SQLite integrity")
        report={"schema":"acnh-studio-static-release-gate-v1","base":BASE,"fresh":FRESH,"upstream_preview_run":UPSTREAM_RUN,"upstream_preview_commit":UPSTREAM_SHA,
                "original_image_sources":32626,"original_image_gate":True,"extra_png_references":56,"extra_png_native_binding_verified":0,
                "ordinary_variant_count":13056,"native_variant_icons":13054,"derived_previews":2,"variant_display_coverage":13056,"previews":selected,
                "native_composite_icon_gate":False,"geometry_and_rooms_verified":False,"runtime_verified":False,"sku_enabled":0,
                "static_catalog_scope_gate":True,"publication_ready":False,"scope":"static catalog and display previews only; not native runtime or complete geometry"}
        db.execute("INSERT INTO unified_provenance VALUES(?,?)",("static_release_gate",json.dumps(report,sort_keys=True)))
    report["sqlite_sha256"]=sha(dbpath.read_bytes())
    with dbpath.open("rb") as src,(archive/"unified-v1.3.sqlite3.zst").open("wb") as dst:zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,dst)
    report["compressed_sqlite_sha256"]=sha((archive/"unified-v1.3.sqlite3.zst").read_bytes())
    write(archive/"static-release-manifest.json",report)
    write(out/"report.json",report)
    print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":main()
