#!/usr/bin/env python3
"""Rebuild a versioned native resource catalog and 14-locale JSON shards from RomFS."""
import argparse
import hashlib
import json
import re
import sqlite3
from collections import Counter, defaultdict
from pathlib import Path
from acnh_formats import parse_bcsv, parse_msbt, parse_sarc, decompress
from resource_upgrade_bcsv import inspect, compare
from resource_upgrade_inventory import sha256
from acnh303_r77_build_native_catalog import visible_msbt, kind_join, ITEM_LABEL
from acnh303_r75_original_message_npc_audit import LOCALES

TABLES=("ItemParam","ItemKind","ItemClothGroup","ItemRemake","RecipeCraftParam","NmlNpcParam","SpNpcParam")
ID="hash_54706054"
RES="hash_3FEBC642"
KIND="hash_FC275E86"
NPC="hash_48EF0398"
CLOTH=("Tops","OnePiece","Bottoms","Socks","Shoes","Cap","Helmet","Accessory","Bag","HandBag","MarineSuit")


def dump(path,obj):
    with path.open("x",encoding="utf-8") as f:
        json.dump(obj,f,ensure_ascii=False,sort_keys=True,separators=(",",":"))
        f.write("\n")


def read_tables(old,root):
    result={}
    for name in TABLES:
        rel="Bcsv/"+name+".bcsv"
        a,b=inspect(old/rel),inspect(root/rel)
        if compare(a,b)["status"]=="schema_changed":
            raise ValueError("required BCSV schema changed: "+rel)
        raw=(root/rel).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=b["sha256"]:
            raise ValueError("source changed: "+rel)
        meta,rows=parse_bcsv(raw)
        start=28+8*b["column_count"]
        result[name]=(b,rows,raw,start)
    return result


def npc_identity_rows(tables):
    """Separate resource identities from all original parameter rows."""
    npcs = {}
    sources = []
    for name,tp in (("NmlNpcParam","normal"),("SpNpcParam","special")):
        for i,r in enumerate(tables[name][1]):
            res=r[NPC]
            if not isinstance(res,str) or not res:
                raise ValueError("empty NPC ResName")
            if tp=="normal" and not res.startswith("NpcNml"):
                raise ValueError("unknown normal NPC ResName scheme")
            if res in npcs:
                if tp!="special" or npcs[res]["npc_type"]!=tp:
                    raise ValueError("duplicate or cross-type NPC ResName: "+res)
            else:
                npcs[res]={"res_name":res,"npc_type":tp,"source_index":i,
                           "npc_key":res[6:].lower() if tp=="normal" else None}
            sources.append({"res_name":res,"table_name":name,"row_index":i})
    return npcs,sources


def build(old,root,version,out):
    old,root,out=(x.resolve() for x in (old,root,out))
    if any(out.is_relative_to(r) or r.is_relative_to(out) for r in (old,root)):
        raise ValueError("output must be separate from RomFS")
    tables=read_tables(old,root)
    out.mkdir(parents=True,exist_ok=False)
    dbpath=out/"catalog.sqlite3"
    counts=Counter()
    db=sqlite3.connect(dbpath)
    db.execute("PRAGMA foreign_keys=ON")
    try:
        db.executescript("""
        CREATE TABLE sources(path TEXT PRIMARY KEY, sha256 TEXT NOT NULL);
        CREATE TABLE bcsv_schema(name TEXT PRIMARY KEY, meta_json TEXT NOT NULL);
        CREATE TABLE bcsv_row(name TEXT REFERENCES bcsv_schema(name), row_index INTEGER, values_json TEXT NOT NULL, raw_row BLOB NOT NULL, PRIMARY KEY(name,row_index));
        CREATE TABLE item(id INTEGER PRIMARY KEY,res_name TEXT NOT NULL,original_kind TEXT NOT NULL,base_kind TEXT,kind_evidence TEXT NOT NULL);
        CREATE TABLE npc(res_name TEXT PRIMARY KEY,npc_type TEXT NOT NULL,source_index INTEGER NOT NULL,npc_key TEXT);
        CREATE TABLE npc_source(res_name TEXT NOT NULL REFERENCES npc(res_name), table_name TEXT NOT NULL, row_index INTEGER NOT NULL, PRIMARY KEY(table_name,row_index), FOREIGN KEY(table_name,row_index) REFERENCES bcsv_row(name,row_index));
        CREATE TABLE msbt(locale TEXT, member TEXT, text_index INTEGER,label TEXT,text_raw TEXT NOT NULL,text_plain TEXT NOT NULL,malformed_controls INTEGER NOT NULL,PRIMARY KEY(locale,member,text_index));
        CREATE TABLE item_locale(item_id INTEGER REFERENCES item(id),locale TEXT,name TEXT,status TEXT NOT NULL,member TEXT,label TEXT,PRIMARY KEY(item_id,locale));
        CREATE TABLE npc_locale(res_name TEXT REFERENCES npc(res_name),locale TEXT,name TEXT,status TEXT NOT NULL,PRIMARY KEY(res_name,locale));
        """)
        for name,(meta,rows,raw,start) in tables.items():
            db.execute("INSERT INTO sources VALUES(?,?)",("Bcsv/"+name+".bcsv",meta["sha256"]))
            db.execute("INSERT INTO bcsv_schema VALUES(?,?)",(name,json.dumps(meta,sort_keys=True)))
            size=meta["row_size"]
            db.executemany("INSERT INTO bcsv_row VALUES(?,?,?,?)",((name,i,json.dumps(r,ensure_ascii=False,sort_keys=True),raw[start+i*size:start+(i+1)*size]) for i,r in enumerate(rows)))
            counts[name]=len(rows)
        kinds={r["hash_87BF00E8"] for r in tables["ItemKind"][1]}
        if len(kinds)!=len(tables["ItemKind"][1]):
            raise ValueError("duplicate kind label")
        items={}
        for r in tables["ItemParam"][1]:
            uid=int(r[ID])
            if uid in items: raise ValueError("duplicate ItemParam ID")
            base,evidence=kind_join(r[KIND],kinds)
            items[uid]={"id":uid,"res_name":r[RES],"original_kind":r[KIND],"base_kind":base,"kind_evidence":evidence}
        db.executemany("INSERT INTO item VALUES(?,?,?,?,?)",((r["id"],r["res_name"],r["original_kind"],r["base_kind"],r["kind_evidence"]) for r in items.values()))
        npcs,npc_sources=npc_identity_rows(tables)
        db.executemany("INSERT INTO npc(res_name,npc_type,source_index,npc_key) VALUES(?,?,?,?)",((r["res_name"],r["npc_type"],r["source_index"],r["npc_key"]) for r in npcs.values()))
        db.executemany("INSERT INTO npc_source VALUES(?,?,?)",((r["res_name"],r["table_name"],r["row_index"]) for r in npc_sources))
        counts["npc_identities"]=len(npcs)
        counts["npc_source_rows"]=len(npc_sources)
        counts["npc_duplicate_source_rows"]=len(npc_sources)-len(npcs)
        dump(out/"npc.sources.json",npc_sources)
        byname=defaultdict(set); reps=defaultdict(set)
        for r in tables["ItemClothGroup"][1]:
            gid,rep=int(r[ID]),int(r["hash_65503F9F"])
            name=r["hash_13AB5198"]
            if not name or name in ("None","-") or not 0<gid<=65533: continue
            byname[name].add(gid)
            if rep not in (0,65534,65535): reps[rep].add(gid)
        group_candidates={}
        for uid,r in items.items():
            if r["base_kind"] not in CLOTH: continue
            found=byname.get(re.sub(r"\d+$","",r["res_name"]),set()) | reps.get(uid,set())
            if len(found)==1:
                gid=next(iter(found))
                group_candidates[uid]=(gid,"representative_id" if gid in reps.get(uid,set()) else "resname_candidate")
        dump(out/"items.core.json",list(items.values()))
        dump(out/"villagers.core.json",list(npcs.values()))
        dump(out/"recipes.core.json",tables["RecipeCraftParam"][1])
        for locale in LOCALES:
            rel="Message/String_"+locale+".sarc.zs"
            raw=(root/rel).read_bytes()
            db.execute("INSERT INTO sources VALUES(?,?)",(rel,hashlib.sha256(raw).hexdigest()))
            doc,_=decompress(raw,limit=64*1024*1024)
            _,members=parse_sarc(doc)
            if not members: raise ValueError("empty locale archive "+locale)
            direct=defaultdict(list); groups=defaultdict(list); names=defaultdict(list)
            for member,payload in members:
                if not member.endswith(".msbt"): continue
                parsed=parse_msbt(payload)
                counts["msbt_files"]+=1
                rows=[]
                for e in parsed["entries"]:
                    label=e["label"]; rawtext=e["text"]
                    plain,_,errors=visible_msbt(rawtext)
                    rows.append((locale,member,e["index"],label,rawtext,plain,errors))
                    if not label or errors: continue
                    if member.startswith("Item/STR_ItemName_"):
                        m=ITEM_LABEL.search(label)
                        if m and not m.group(2):
                            direct[int(m.group(1))].append((member,label,plain))
                    elif member.startswith("Outfit/GroupName/STR_OutfitGroupName_") and label.isdecimal():
                        groups[(member,int(label))].append((member,label,plain))
                    elif member=="Npc/STR_NNpcName.msbt":
                        names[label].append(plain)
                db.executemany("INSERT INTO msbt VALUES(?,?,?,?,?,?,?)",rows)
                counts["msbt_entries"]+=len(rows)
            il=[];nl=[]
            for uid,r in items.items():
                c=direct.get(uid,[]); distinct={x[2] for x in c}
                if len(distinct)==1:
                    m,l,n=c[0]; status="direct_id_suffix"
                elif c:
                    m=l=n=None;status="ambiguous"
                else:
                    m=l=n=None;status="missing"
                    if uid in group_candidates:
                        gid,method=group_candidates[uid]
                        g=groups.get(("Outfit/GroupName/STR_OutfitGroupName_"+r["base_kind"]+".msbt",gid),[])
                        if len(g)==1:
                            m,l,n=g[0];status="clothing_group_candidate_"+method
                il.append({"id":uid,"name":n,"status":status,"member":m,"label":l})
                counts["item_locale_"+status]+=1
            for res,r in npcs.items():
                c=names.get(r["npc_key"],[]) if r["npc_type"]=="normal" else []
                nl.append({"res_name":res,"name":c[0] if len(c)==1 else None,"status":"exact_label" if len(c)==1 else "ambiguous" if c else "missing"})
                counts["npc_locale_"+nl[-1]["status"]]+=1
            db.executemany("INSERT INTO item_locale VALUES(?,?,?,?,?,?)",((x["id"],locale,x["name"],x["status"],x["member"],x["label"]) for x in il))
            db.executemany("INSERT INTO npc_locale VALUES(?,?,?,?)",((x["res_name"],locale,x["name"],x["status"]) for x in nl))
            dump(out/("items."+locale+".json"),il)
            dump(out/("villagers."+locale+".json"),nl)
        db.commit()
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("SQLite integrity check failed")
        assert db.execute("SELECT count(*) FROM item_locale").fetchone()[0]==len(items)*len(LOCALES)
        assert db.execute("SELECT count(*) FROM npc_locale").fetchone()[0]==len(npcs)*len(LOCALES)
    finally:
        db.close()
    manifest={"schema":"acnh-native-upgrade-catalog-v1.1","version":version,"locales":list(LOCALES),
              "counts":dict(counts),"artifacts":{p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()},
              "sqlite_integrity":"ok","publication_ready":False,
              "warning":"New schema, not legacy Web14/R82 parity; group names are candidates, raw field types and runtime behaviour not inferred."}
    dump(out/"catalog-manifest.json",manifest)
    return manifest


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--old-romfs",type=Path,required=True)
    p.add_argument("--new-romfs",type=Path,required=True)
    p.add_argument("--version",required=True)
    p.add_argument("--out",type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(build(a.old_romfs,a.new_romfs,a.version,a.out)["counts"],ensure_ascii=False))


if __name__=="__main__":
    main()
