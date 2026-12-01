#!/usr/bin/env python3
"""Add verified static instance research to the existing Studio release, without changing its scope."""
import argparse,hashlib,json,re,sqlite3
from pathlib import Path
from contextlib import closing
import zstandard
from catalog_api import Catalog
BASE_SHA="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
BASE_ZST="49bf1da77d46581ac71aaab37d334d92b28aadd51455a758035a53ed8c5a1e36"
INSTANCE_SHA="9213e7304a8eefb8db3b2cc17643bc867c98eb8e7649523b67686c2616b70323"
INSTANCE_COMMIT="9b98b51a4930b9bd86db119fac09c68210002baf"
RELEASE=Path("derived/studio/3.0.3/final-release")
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1048576),b""):h.update(b)
    return h.hexdigest()
def require(v,msg):
    if not v:raise ValueError(msg)
def quote(s):
    require(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",s),"unsafe schema name")
    return '"'+s+'"'
def objects(db,alias,kind):
    return db.execute("SELECT name,sql FROM "+alias+".sqlite_master WHERE type=? AND name NOT LIKE 'sqlite_%' ORDER BY name",(kind,)).fetchall()
def integrity(db,alias="main"):
    require(db.execute("PRAGMA "+alias+".integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA "+alias+".foreign_key_check").fetchone(),"integrity "+alias)
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--instance",type=Path,required=True);p.add_argument("--instance-manifest",type=Path,required=True)
    p.add_argument("--release",type=Path,default=RELEASE);p.add_argument("--out",type=Path,required=True)
    a=p.parse_args();a.out.mkdir(parents=True,exist_ok=False)
    base=a.release/"unified-v1.3.sqlite3.zst";bm=json.loads((a.release/"static-release-manifest.json").read_text())
    require(bm["sqlite_sha256"]==BASE_SHA and bm["compressed_sqlite_sha256"]==BASE_ZST and sha(base)==BASE_ZST,"base digest")
    require(sha(a.instance)==INSTANCE_SHA,"instance source digest")
    im=json.loads(a.instance_manifest.read_text())
    require(im["schema"]=="acnh-item-instance-core-v1.0" and im["database_sha256"]==INSTANCE_SHA and im["catalog_rows"]==11178 and sum(im["tests"].values())==84835 and im["runtime_verified"] is False,"instance manifest")
    target=a.out/"unified-v1.4-instance.sqlite3";ns=a.out/"namespace.tmp.sqlite3"
    with base.open("rb") as src,target.open("xb") as dst:zstandard.ZstdDecompressor().copy_stream(src,dst)
    require(sha(target)==BASE_SHA,"base decompression")
    with closing(sqlite3.connect(a.instance.resolve().as_uri()+"?mode=ro",uri=True)) as source,closing(sqlite3.connect(ns)) as renamed:
        integrity(source);source.backup(renamed)
        renamed.execute("PRAGMA foreign_keys=ON")
        renamed.execute("PRAGMA legacy_alter_table=OFF")
        tables=[t for t,_ in objects(renamed,"main","table")]
        require("instance_catalog" in tables and "flower_stage" in tables and "tool_resource" in tables,"missing core tables")
        require(not objects(renamed,"main","trigger") and not objects(renamed,"main","view"),"unsupported source trigger or view")
        for t in tables:renamed.execute("ALTER TABLE "+quote(t)+" RENAME TO "+quote("irc_"+t))
        renamed.commit();integrity(renamed)
    counts={};original_counts={}
    with closing(sqlite3.connect(target)) as db:
        db.execute("PRAGMA foreign_keys=ON")
        integrity(db)
        db.execute("ATTACH DATABASE ? AS irc",(ns.resolve().as_uri()+"?mode=ro",))
        existing=[t for t,_ in objects(db,"main","table")]
        for t in existing:original_counts[t]=db.execute("SELECT count(*) FROM "+quote(t)).fetchone()[0]
        require(db.execute("SELECT count(*) FROM native_item_fields n JOIN irc.irc_instance_catalog c USING(item_id) WHERE n.row_sha256=c.source_row_sha256").fetchone()[0]==11178,"original ItemParam identity/hash mismatch")
        # Bulk import into a fresh candidate; check constraints explicitly before commit.
        # SQLite deferred FK bookkeeping may retain violations from child-first imports.
        db.execute("PRAGMA foreign_keys=OFF")
        require(db.execute("PRAGMA foreign_keys").fetchone()[0]==0,"bulk import FK mode")
        db.execute("BEGIN IMMEDIATE")
        for t,sql in objects(db,"irc","table"):
            require(t.startswith("irc_") and t not in existing and sql is not None,"namespace collision")
            db.execute(sql)
        for t,_ in objects(db,"irc","table"):
            q=quote(t)
            db.execute("INSERT INTO "+q+" SELECT * FROM irc."+q)
            n=db.execute("SELECT count(*) FROM "+q).fetchone()[0]
            require(n==db.execute("SELECT count(*) FROM irc."+q).fetchone()[0],"row count "+t)
            require(not db.execute("SELECT * FROM "+q+" EXCEPT SELECT * FROM irc."+q+" LIMIT 1").fetchone(),"content mismatch "+t)
            require(not db.execute("SELECT * FROM irc."+q+" EXCEPT SELECT * FROM "+q+" LIMIT 1").fetchone(),"reverse content mismatch "+t)
            counts[t]=n
        # ALTER TABLE rewrites source foreign keys, preserving CHECK, UNIQUE and PK.
        # Namespace explicit indexes as well; SQLite creates implicit indexes itself.
        for name,sql in objects(db,"irc","index"):
            if sql is None:continue
            m=re.match(r'^(CREATE\s+(?:UNIQUE\s+)?INDEX\s+)(?:"[^"]+"|\w+)(\s+ON\s+.*)$',sql,re.I|re.S)
            require(m is not None,"unexpected index schema")
            db.execute(m.group(1)+quote("irc_"+name)+m.group(2))
        db.execute("""CREATE VIEW item_instance_profile AS
          SELECT c.*, m.internal_name,m.name_CNzh,n.native_index
          FROM irc_instance_catalog c JOIN item_metadata m USING(item_id)
          JOIN irc_item_outfit_native_link n USING(item_id)""")
        db.execute("""CREATE VIEW field_flower_instance_profile AS
          SELECT plant_id,kind,label,stage,next_id_raw,reset_id_raw FROM irc_flower_stage""")
        required={"irc_instance_catalog":11178,"irc_flower_stage":184,"irc_gene_lookup":2048,"irc_native_outfit_category":117,"irc_outfit_native_category_link":162,"irc_item_outfit_native_link":11178,"irc_tool_resource":37,"irc_tool_break_predicate":151552}
        require(all(counts.get(t)==n for t,n in required.items()),"required instance table coverage")
        require(db.execute("SELECT count(*) FROM item_instance_profile").fetchone()[0]==11178,"profile view coverage")
        require(db.execute("SELECT count(*) FROM item_instance_profile WHERE counter_eligible=1").fetchone()[0]==82,"counter coverage")
        require(db.execute("SELECT count(*) FROM item_instance_profile WHERE runtime_verified!=0").fetchone()[0]==0,"runtime scope")
        for t,n in original_counts.items():require(db.execute("SELECT count(*) FROM "+quote(t)).fetchone()[0]==n,"existing table drift "+t)
        evidence={"source_commit":INSTANCE_COMMIT,"source_run":46578000464,"source_sqlite_sha256":INSTANCE_SHA,"base_sqlite_sha256":BASE_SHA,"copied_tables":counts,"runtime_verified":False,"publication_ready":False,"scope":"static instance research only"}
        db.execute("INSERT INTO unified_provenance VALUES(?,?)",("item_instance_core_v1",json.dumps(evidence,sort_keys=True)))
        integrity(db);db.commit()
        db.execute("PRAGMA foreign_keys=ON")
        require(db.execute("PRAGMA foreign_keys").fetchone()[0]==1,"FK enforcement restoration")
        integrity(db);db.execute("DETACH DATABASE irc")
    ns.unlink()
    manifest={**bm,"schema":"acnh-studio-instance-release-candidate-v1","base_sqlite_sha256":BASE_SHA,"instance_source":evidence,"item_instance_scope_gate":True,"sqlite_sha256":sha(target),"runtime_verified":False,"publication_ready":False}
    compressed=a.out/"unified-v1.4-instance.sqlite3.zst"
    with target.open("rb") as src,compressed.open("xb") as dst:zstandard.ZstdCompressor(level=10,write_checksum=True).copy_stream(src,dst)
    manifest["compressed_sqlite_sha256"]=sha(compressed)
    mp=a.out/"instance-release-manifest.json";mp.write_text(json.dumps(manifest,indent=2,ensure_ascii=False)+"\n")
    # Regression against actual Python read-only API with explicit migrated database.
    cat=Catalog(target,mp)
    require(cat.query("/v1/items",{"limit":["1"]})["total"]==11178,"item API regression")
    require(cat.query("/v1/npcs",{"limit":["1"]})["total"]==489,"NPC API regression")
    require(cat.query("/v1/recipes",{"limit":["1"]})["total"]==924,"recipe API regression")
    require(len(cat.query("/v1/items/14735",{})["variants"])==2,"preview API regression")
    print(json.dumps({"schema":manifest["schema"],"table_counts":counts,"original_tables_preserved":len(original_counts),"instance_profiles":11178,"api_regressions":4,"sqlite_sha256":manifest["sqlite_sha256"],"compressed_sha256":manifest["compressed_sqlite_sha256"],"runtime_verified":False,"publication_ready":False}))
if __name__=="__main__":main()
