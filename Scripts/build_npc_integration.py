#!/usr/bin/env python3
"""Build an independent NPC SQLite join from pinned, archived evidence."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import sqlite3
import subprocess
import tempfile

ROOT = "derived/studio/3.0.3/"
LOCALES = ("CNzh","TWzh","JPja","USen","EUen","KRko","EUde","EUfr",
           "EUes","EUit","EUnl","EUru","USes","USfr")
REFS = {"metadata":"resource/metadata-3.0.3", "images":"resource/villager-images-3.0.3",
        "catalog":"resource/rebuilt-3.0.3"}

def git(*args):
    return subprocess.check_output(["git", *args])

def digest(data):
    return hashlib.sha256(data).hexdigest()

def json_text(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",",":"))

def build(db, objects, sources, images, locale_rows, pins, hashes):
    db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
    CREATE TABLE npc_identity(res_name TEXT PRIMARY KEY);
    CREATE TABLE npc_source(source_table TEXT, source_index INTEGER, res_name TEXT NOT NULL REFERENCES npc_identity,
      npc_type TEXT NOT NULL, unique_id INTEGER, data_json TEXT NOT NULL, raw_values_json TEXT NOT NULL,
      raw_field_hex_json TEXT NOT NULL, raw_row BLOB NOT NULL, PRIMARY KEY(source_table,source_index));
    CREATE TABLE npc_locale(res_name TEXT REFERENCES npc_identity, locale TEXT, name TEXT, status TEXT NOT NULL,
      PRIMARY KEY(res_name,locale));
    CREATE TABLE npc_source_locale(source_table TEXT, source_index INTEGER, locale TEXT, evidence_json TEXT NOT NULL,
      PRIMARY KEY(source_table,source_index,locale),
      FOREIGN KEY(source_table,source_index) REFERENCES npc_source);
    CREATE TABLE image_asset(original_rom_path TEXT PRIMARY KEY, png_path TEXT NOT NULL,
      original_sha256 TEXT NOT NULL, png_sha256 TEXT NOT NULL, category TEXT NOT NULL,
      native_name TEXT NOT NULL, declared_res_name TEXT, res_name TEXT REFERENCES npc_identity,
      status TEXT NOT NULL, evidence_json TEXT NOT NULL);
    CREATE INDEX npc_source_identity ON npc_source(res_name);
    CREATE INDEX image_identity ON image_asset(res_name,category);
    CREATE TABLE provenance(name TEXT PRIMARY KEY,value TEXT NOT NULL);
    CREATE VIEW npc_with_images AS SELECT n.res_name,n.npc_type,n.unique_id,n.source_table,n.source_index,
      l.name AS name_CNzh,a.category,a.png_path,a.status AS image_status
      FROM npc_source n LEFT JOIN npc_locale l ON n.res_name=l.res_name AND l.locale='CNzh'
      LEFT JOIN image_asset a ON n.res_name=a.res_name;
    """)
    src = {(s["table_name"],s["row_index"]):s["res_name"] for s in sources}
    if len(src)!=len(sources):
        raise ValueError("duplicate catalog source key")
    identities = set(src.values())
    db.executemany("INSERT INTO npc_identity VALUES(?)", ((x,) for x in sorted(identities)))
    seen = set()
    for obj in objects:
        n = obj["npc"]
        key = (n["source_table"], n["source_index"])
        if key in seen or src.get(key)!=n["res_name"]:
            raise ValueError("source identity mismatch "+str(key))
        seen.add(key)
        db.execute("INSERT INTO npc_source VALUES(?,?,?,?,?,?,?,?,?)",
                   (*key,n["res_name"],n["npc_type"],n["unique_id"],json_text(n),
                    json_text(obj["raw_values"]),json_text(obj["raw_field_hex"]),bytes.fromhex(obj["raw_row_hex"])))
        if set(obj["names"])!=set(LOCALES):
            raise ValueError("source locale coverage")
        for locale, name in sorted(obj["names"].items()):
            expected = locale_rows[(n["res_name"],locale)]
            if (name["name"],name["status"]) != (expected["name"],expected["status"]):
                raise ValueError("locale evidence mismatch "+str(key)+" "+locale)
            db.execute("INSERT INTO npc_source_locale VALUES(?,?,?,?)",(*key,locale,json_text(name)))
    if seen!=set(src) or set(locale_rows)!={(n,l) for n in identities for l in LOCALES}:
        raise ValueError("incomplete source or identity locale coverage")
    db.executemany("INSERT INTO npc_locale VALUES(?,?,?,?)",
                   ((n,l,v["name"],v["status"]) for (n,l),v in sorted(locale_rows.items())))
    for a in images:
        declared = a["npc_res_name_exact"] or None
        linked = declared if declared in identities else None
        status = "exact" if linked else ("identity_not_in_catalog" if declared else "unresolved")
        for key in ("original_rom_sha256","png_sha256"):
            value = a[key]
            if len(value)!=64 or any(c not in "0123456789abcdef" for c in value):
                raise ValueError("invalid source digest")
        db.execute("INSERT INTO image_asset VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (a["original_rom_path"],a["png_path"],a["original_rom_sha256"],a["png_sha256"],
                    a["category"],a["native_brti_name"],declared,linked,status,json_text(a)))
    db.executemany("INSERT INTO provenance VALUES(?,?)",
                   [(k,json_text(v)) for k,v in sorted({"pins":pins,"input_sha256":hashes,
                    "image_bytes_redecoded":False,"publication_ready":False}.items())])
    if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
        raise ValueError("SQLite integrity or foreign key failure")
    counts = {t:db.execute("SELECT count(*) FROM "+t).fetchone()[0] for t in
              ("npc_identity","npc_source","npc_locale","npc_source_locale","image_asset")}
    counts["image_status"] = dict(db.execute("SELECT status,count(*) FROM image_asset GROUP BY status"))
    counts["locale_status"] = dict(db.execute("SELECT status,count(*) FROM npc_locale GROUP BY status"))
    return counts

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    args=p.parse_args()
    pins={k:git("rev-parse","refs/remotes/origin/"+v+"^{commit}").decode().strip() for k,v in REFS.items()}
    hashes={}
    def read(key,path,expected=None):
        data=git("show",pins[key]+":"+ROOT+path)
        actual=digest(data)
        if expected is not None and actual!=expected:
            raise ValueError("manifest SHA256 mismatch "+path)
        hashes[key+":"+path]=actual
        return data
    meta=json.loads(read("metadata","metadata/villagers/manifest.json"))
    cat=json.loads(read("catalog","catalog/catalog-manifest.json"))
    im=json.loads(read("images","villager-images/manifest.json"))
    objects=json.loads(read("metadata","metadata/villagers/npcs_all.json",meta["artifacts"]["npcs_all.json"]))
    sources=json.loads(read("catalog","catalog/npc.sources.json",cat["artifacts"]["npc.sources.json"]))
    images=list(csv.DictReader(io.StringIO(read("images","villager-images/image-links.csv").decode("utf-8-sig"))))
    if len(objects)!=491 or len(sources)!=491 or len(images)!=im["image_sources"] or not im["complete"]:
        raise ValueError("unexpected archive coverage")
    locale_rows={}
    for locale in LOCALES:
        name="villagers."+locale+".json"
        for row in json.loads(read("catalog","catalog/"+name,cat["artifacts"][name])):
            key=(row["res_name"],locale)
            if key in locale_rows:
                raise ValueError("duplicate locale key")
            locale_rows[key]=row
    if args.output.exists():
        raise FileExistsError(args.output)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as tmp:
        dbpath=Path(tmp)/"npc.sqlite3"
        db=sqlite3.connect(dbpath)
        try:
            with db:
                counts=build(db,objects,sources,images,locale_rows,pins,hashes)
        finally:
            db.close()
        if counts["npc_identity"]!=489 or counts["npc_source_locale"]!=6874:
            raise ValueError("unexpected output coverage")
        report={"schema":"acnh-npc-integration-v1","counts":counts,"pins":pins,"input_sha256":hashes,
                "sqlite_sha256":digest(dbpath.read_bytes()),"image_bytes_redecoded":False,
                "publication_ready":False}
        dbpath.replace(args.output)
        args.output.with_suffix(".manifest.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
        print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":
    main()
