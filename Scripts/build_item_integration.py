#!/usr/bin/env python3
"""Integrate item metadata, native field names, catalog and static recipe evidence."""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import zstandard

ROOT="derived/studio/3.0.3/"
REFS={"metadata":"resource/metadata-3.0.3","named":"resource/itemparam-named-3.0.3",
      "catalog":"resource/rebuilt-3.0.3","converted":"resource/converted-3.0.3","main":"main"}

def git(*args):
    return subprocess.check_output(["git",*args])

def sha(data):
    return hashlib.sha256(data).hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    if a.output.exists() or a.output.with_suffix(".manifest.json").exists():
        raise FileExistsError(a.output)
    a.output.parent.mkdir(parents=True,exist_ok=True)
    pins={k:git("rev-parse","refs/remotes/origin/"+v+"^{commit}").decode().strip() for k,v in REFS.items()}
    hashes={}
    def read(k,path):
        raw=git("show",pins[k]+":"+path)
        hashes[k+":"+path]=sha(raw)
        return raw
    def manifest(k,folder,name="manifest.json"):
        return json.loads(read(k,ROOT+folder+"/"+name))
    with tempfile.TemporaryDirectory(dir=a.output.parent) as d:
        work=Path(d)
        def database(k,folder,name,m,compressed=False):
            raw=read(k,ROOT+folder+"/"+name+(".zst" if compressed else ""))
            if compressed:
                with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(raw)) as reader:
                    raw=reader.read()
            if sha(raw)!=m["artifacts"][name]:
                raise ValueError("uncompressed database digest mismatch "+name)
            target=work/name
            target.write_bytes(raw)
            with sqlite3.connect(target) as db:
                if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
                    raise ValueError("input database integrity "+name)
            return target
        meta=manifest("metadata","metadata/items")
        named=manifest("named","itemparam-named")
        cat=manifest("catalog","catalog","catalog-manifest.json")
        base=database("metadata","metadata/items","item_metadata.sqlite3",meta,True)
        native=database("named","itemparam-named","itemparam_named.sqlite3",named)
        catalog=database("catalog","catalog","catalog.sqlite3",cat,True)
        dbpath=work/"item.sqlite3"
        shutil.copyfile(base,dbpath)
        with sqlite3.connect(dbpath) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("ATTACH DATABASE ? AS native",(str(native),))
            db.execute("ATTACH DATABASE ? AS catalog",(str(catalog),))
            def count(sql):
                return db.execute(sql).fetchone()[0]
            def require(ok,msg):
                if not ok: raise ValueError(msg)
            require(count("SELECT count(*) FROM item_metadata")==11178,"item metadata count")
            require(count("SELECT count(*) FROM native.itemparam_named")==11178,"named count")
            require(count("SELECT count(*) FROM catalog.item")==11178,"catalog count")
            require(count("SELECT count(*) FROM item_metadata m JOIN native.itemparam_named n USING(item_id) JOIN catalog.item c ON c.id=m.item_id WHERE m.raw_row=n.raw_row")==11178,"item ID or original row bytes mismatch")
            require(count("SELECT count(*) FROM item_name")==156492,"metadata locale coverage")
            require(count("SELECT count(*) FROM catalog.item_locale")==156492,"catalog locale coverage")
            require(count("SELECT count(*) FROM item_name m JOIN catalog.item_locale c USING(item_id,locale) WHERE m.name IS c.name AND m.status=c.status")==156492,"locale mismatch")
            db.executescript("""
            CREATE TABLE native_item_fields AS SELECT * FROM native.itemparam_named;
            CREATE UNIQUE INDEX native_item_id ON native_item_fields(item_id);
            CREATE TABLE native_field_dictionary AS SELECT * FROM native.field_dictionary;
            CREATE TABLE catalog_item(item_id INTEGER PRIMARY KEY REFERENCES item_metadata,
              res_name TEXT NOT NULL, original_kind TEXT NOT NULL, base_kind TEXT, kind_evidence TEXT NOT NULL);
            INSERT INTO catalog_item SELECT id,res_name,original_kind,base_kind,kind_evidence FROM catalog.item;
            CREATE TABLE recipe(recipe_id INTEGER PRIMARY KEY, output_item_id INTEGER REFERENCES item_metadata,
              declared_output_id INTEGER NOT NULL, material_slot_count INTEGER NOT NULL,
              source_row INTEGER NOT NULL, source_offset INTEGER NOT NULL, evidence_json TEXT NOT NULL);
            CREATE TABLE recipe_material(recipe_id INTEGER REFERENCES recipe,slot INTEGER,
              item_id INTEGER REFERENCES item_metadata,declared_item_id INTEGER NOT NULL,
              quantity INTEGER NOT NULL,evidence_json TEXT NOT NULL,PRIMARY KEY(recipe_id,slot));
            CREATE TABLE image_path_candidate(path TEXT PRIMARY KEY,stem TEXT NOT NULL,git_blob TEXT NOT NULL);
            CREATE TABLE item_image_candidate(item_id INTEGER REFERENCES item_metadata,path TEXT REFERENCES image_path_candidate,
              evidence TEXT NOT NULL,PRIMARY KEY(item_id,path));
            CREATE TABLE integration_provenance(name TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE VIEW item_integrated AS SELECT m.*,c.res_name AS native_res_name,c.kind_evidence,
              n.RemakeID AS native_remake_id,n.ItemSize AS native_size_reference,
              n.DiyRecipeID AS native_recipe_reference FROM item_metadata m
              JOIN catalog_item c USING(item_id) JOIN native_item_fields n USING(item_id);
            """)
            ids={x[0] for x in db.execute("SELECT item_id FROM item_metadata")}
            prefix="Research/ItemMetadataReadable/"
            def rows(name):
                return list(csv.DictReader(io.StringIO(read("main",prefix+name).decode("utf-8-sig"))))
            rm=json.loads(read("main",prefix+"recipe_static_manifest.json"))
            outputs=rows("recipe_outputs.csv")
            ingredients=rows("recipe_ingredients.csv")
            require(len(outputs)==rm["recipes"]==924 and len(ingredients)==rm["material_slots"]==1809,"recipe evidence coverage")
            for r in outputs:
                item=int(r["output_item_id"])
                db.execute("INSERT INTO recipe VALUES(?,?,?,?,?,?,?)",(int(r["recipe_id"]),item if item in ids else None,item,int(r["material_slot_count"]),int(r["source_row"]),int(r["source_offset"]),json.dumps(r,sort_keys=True)))
            for r in ingredients:
                item=int(r["material_item_id"])
                rec=db.execute("SELECT declared_output_id,source_row,source_offset FROM recipe WHERE recipe_id=?",(int(r["recipe_id"]),)).fetchone()
                require(rec==(int(r["output_item_id"]),int(r["source_row"]),int(r["source_offset"])),"recipe source evidence mismatch")
                db.execute("INSERT INTO recipe_material VALUES(?,?,?,?,?,?)",(int(r["recipe_id"]),int(r["slot"]),item if item in ids else None,item,int(r["quantity"]),json.dumps(r,sort_keys=True)))
            require(count("SELECT count(*) FROM recipe r WHERE material_slot_count!=(SELECT count(*) FROM recipe_material m WHERE m.recipe_id=r.recipe_id)")==0,"recipe material slot mismatch")
            for entry in git("ls-tree","-r","-z",pins["converted"],"--","assets/images/items").split(b"\0"):
                if not entry: continue
                head,path=entry.split(b"\t",1)
                mode,kind,oid=head.decode().split()
                path=path.decode()
                if kind=="blob" and path.endswith(".png"):
                    db.execute("INSERT INTO image_path_candidate VALUES(?,?,?)",(path,Path(path).stem,oid))
            db.execute("CREATE INDEX image_stem ON image_path_candidate(stem)")
            db.execute("INSERT INTO item_image_candidate SELECT c.item_id,p.path,'exact_case_sensitive_stem_candidate_not_native_binding' FROM catalog_item c JOIN image_path_candidate p ON p.stem=c.res_name")
            db.executemany("INSERT INTO integration_provenance VALUES(?,?)",((k,json.dumps(v,sort_keys=True)) for k,v in {"pins":pins,"input_sha256":hashes,"publication_ready":False}.items()))
            require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchone(),"output integrity")
            counts={t:count("SELECT count(*) FROM "+t) for t in ("item_metadata","native_item_fields","native_field_dictionary","item_name","recipe","recipe_material","image_path_candidate","item_image_candidate")}
            counts["items_with_exact_stem_candidate"]=count("SELECT count(DISTINCT item_id) FROM item_image_candidate")
            counts["unresolved_recipe_outputs"]=count("SELECT count(*) FROM recipe WHERE output_item_id IS NULL")
            counts["unresolved_recipe_materials"]=count("SELECT count(*) FROM recipe_material WHERE item_id IS NULL")
            counts["native_tables"]=dict(db.execute("SELECT source_table,count(*) FROM native_table_row GROUP BY source_table"))
        report={"schema":"acnh-item-integration-v1","counts":counts,"pins":pins,"input_sha256":hashes,
                "sqlite_sha256":sha(dbpath.read_bytes()),"publication_ready":False,
                "image_binding_verified":False,"geometry_runtime_verified":False,"recipe_runtime_verified":False}
        dbpath.replace(a.output)
        a.output.with_suffix(".manifest.json").write_text(json.dumps(report,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
        print(json.dumps(report,ensure_ascii=False))
if __name__=="__main__":
    main()
