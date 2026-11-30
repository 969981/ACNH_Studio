#!/usr/bin/env python3
"""Versioned bilingual item metadata; original BCSV bytes and conservative static rules."""
import argparse
import csv
import hashlib
import json
import sqlite3
import zlib
from collections import Counter
from pathlib import Path
from acnh_formats import parse_bcsv
from resource_upgrade_bcsv import inspect, compare
from resource_upgrade_inventory import sha256
from acnh303_item_capability_core import rule_record, item_record, kind_crc_index, FLAGS

CONFIG=Path(__file__).resolve().parent.parent/"metadata"/"item-field-dictionary.json"
TABLES=("ItemParam","ItemKind","ItemSize","ItemMenuIcon","ItemClothGroup","ItemRemake","RecipeCraftParam")
ID="hash_54706054"
LABEL="hash_87BF00E8"

def dump(p,obj):
    with p.open("x",encoding="utf-8") as f:
        json.dump(obj,f,ensure_ascii=False,separators=(",",":"))
        f.write("\n")

def csvout(p,rows,columns=None):
    columns=columns or list(rows[0])
    with p.open("x",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=columns)
        w.writeheader();w.writerows(rows)

def load(old,root,name):
    rel="Bcsv/"+name+".bcsv"
    a,b=inspect(old/rel),inspect(root/rel)
    if compare(a,b)["status"]=="schema_changed":
        raise ValueError("schema drift: "+rel)
    raw=(root/rel).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=b["sha256"]:
        raise ValueError("source changed: "+rel)
    meta,rows=parse_bcsv(raw)
    start=28+8*meta["column_count"]
    for i,r in enumerate(rows):
        off=start+i*meta["row_size"]
        if r["_row_offset_raw"]!=off:
            raise ValueError("row offset drift: "+rel)
        r["_row_sha256"]=hashlib.sha256(raw[off:off+meta["row_size"]]).hexdigest()
    return meta,rows,raw

def crc(s):
    return zlib.crc32(s.encode("utf-8"))&0xffffffff

def build(old,root,catalog,out,version):
    old,root,catalog,out=(p.resolve() for p in (old,root,catalog,out))
    if any(out.is_relative_to(p) or p.is_relative_to(out) for p in (old,root,catalog)):
        raise ValueError("metadata output must be separate")
    config=json.loads(CONFIG.read_text("utf-8"))
    expected={(f["source_table"],f["crc32"]):f for f in config["fields"]}
    flags={f["name"]:f for f in config["flags"]}
    if set(flags)!=set(FLAGS) or any(crc(n+" u8")!=int(v["crc32"],16) for n,v in flags.items()):
        raise ValueError("flag CRC dictionary mismatch")
    tables={n:load(old,root,n) for n in TABLES}
    field_rows=[]
    for n,(meta,rows,raw) in tables.items():
        for f in meta["columns"]:
            x=expected.get((n,f["crc32"]))
            if x is None or (x["offset"],x["width_hint"])!=(f["offset"],f["width_hint"]):
                raise ValueError("field dictionary requires review: "+n+" "+f["crc32"])
            field_rows.append(x)
    if len(field_rows)!=len(expected): raise ValueError("dictionary coverage mismatch")
    kr=tables["ItemKind"][1]
    kinds={r[LABEL]:rule_record(r) for r in kr}
    if len(kinds)!=len(kr): raise ValueError("duplicate kind")
    idx=kind_crc_index(kinds)
    def lookup(n):
        rs=tables[n][1]; result={crc(r[LABEL]):r for r in rs}
        if len(result)!=len(rs):raise ValueError("duplicate label CRC: "+n)
        return result
    sizes,icons=lookup("ItemSize"),lookup("ItemMenuIcon")
    manifest=json.loads((catalog.parent/"catalog-manifest.json").read_text("utf-8"))
    if manifest["version"]!=version or manifest["artifacts"].get(catalog.name)!=sha256(catalog):
        raise ValueError("catalog provenance mismatch")
    with sqlite3.connect(catalog.as_uri()+"?mode=ro",uri=True) as source:
        if source.execute("PRAGMA integrity_check").fetchone()[0]!="ok": raise ValueError("catalog integrity")
        for rel,h in source.execute("SELECT path,sha256 FROM sources"):
            if sha256(root/rel)!=h:raise ValueError("catalog source drift: "+rel)
        locales=manifest["locales"]
        names={(i,l):{"name":n,"status":s,"member":m,"label":a} for i,l,n,s,m,a in source.execute("SELECT item_id,locale,name,status,member,label FROM item_locale")}
    ir=tables["ItemParam"][1]
    ids={int(r[ID]) for r in ir}
    if len(ids)!=len(ir) or len(locales)!=14 or set(names)!={(i,l) for i in ids for l in locales}:
        raise ValueError("name/ID coverage mismatch")
    out.mkdir(parents=True,exist_ok=False)
    csvout(out/"field_dictionary.csv",field_rows)
    dump(out/"field_dictionary.json",field_rows)
    kr_out=[]
    for r in kr:
        k=kinds[r[LABEL]]
        label=k["label"]
        kr_out.append({"kind_id":k["kind_id"],"label":label,"label_zh":config["kind_zh"].get(label),"label_jp":r["hash_036E8EBE"],"label_crc32":f"{crc(label):08X}","stack_raw_u16":k["stack_raw_u16"],"stack_s16":k["stack_s16"],"stack_candidate":k["stack_s16"] if k["stack_s16"]>0 else 1 if k["stack_s16"]==0 else None,"secondary_capacity_raw":int(r["hash_0CE69142"]),**k["flags"]})
    csvout(out/"item_kinds.csv",kr_out)
    dump(out/"item_kinds.json",kr_out)
    db=sqlite3.connect(out/"item_metadata.sqlite3")
    db.execute("PRAGMA foreign_keys=ON")
    rows=[];stats=Counter()
    meta,_,raw=tables["ItemParam"]
    try:
        db.executescript("""
        CREATE TABLE field_dictionary(source_table TEXT,crc32 TEXT,raw_field TEXT,offset INTEGER,width_hint INTEGER,original_name TEXT,export_name TEXT,description_zh TEXT,evidence TEXT,note TEXT,PRIMARY KEY(source_table,crc32));
        CREATE TABLE item_kind(label TEXT PRIMARY KEY,kind_id INTEGER NOT NULL,description_zh TEXT,data_json TEXT NOT NULL);
        CREATE TABLE item_metadata(item_id INTEGER PRIMARY KEY,internal_name TEXT,original_kind TEXT,base_kind TEXT REFERENCES item_kind(label),kind_zh TEXT,stack_raw_s16 INTEGER,stack_candidate INTEGER,quantity_model TEXT,price_raw_u32 INTEGER,price_raw_s32 INTEGER,width_tiles REAL,depth_or_height_tiles REAL,menu_icon_label TEXT,name_CNzh TEXT,flags_json TEXT NOT NULL,data_json TEXT NOT NULL,raw_values_json TEXT NOT NULL,raw_field_hex_json TEXT NOT NULL,raw_row BLOB NOT NULL);
        CREATE TABLE item_name(item_id INTEGER REFERENCES item_metadata(item_id),locale TEXT,name TEXT,status TEXT,member TEXT,label TEXT,PRIMARY KEY(item_id,locale));
        CREATE TABLE native_table_row(source_table TEXT,row_index INTEGER,values_json TEXT NOT NULL,raw_row BLOB NOT NULL,PRIMARY KEY(source_table,row_index));
        CREATE TABLE source_file(path TEXT PRIMARY KEY,sha256 TEXT NOT NULL);
        """)
        db.executemany("INSERT INTO field_dictionary VALUES(?,?,?,?,?,?,?,?,?,?)",(tuple(r[k] for k in ("source_table","crc32","raw_field","offset","width_hint","original_name","export_name","description_zh","evidence","note")) for r in field_rows))
        db.executemany("INSERT INTO item_kind VALUES(?,?,?,?)",((r["label"],r["kind_id"],r["label_zh"],json.dumps(r,ensure_ascii=False)) for r in kr_out))
        for n,(m,rs,blob) in tables.items():
            db.execute("INSERT INTO source_file VALUES(?,?)",("Bcsv/"+n+".bcsv",hashlib.sha256(blob).hexdigest()))
            db.executemany("INSERT INTO native_table_row VALUES(?,?,?,?)",((n,i,json.dumps(r,ensure_ascii=False),blob[r["_row_offset_raw"]:r["_row_offset_raw"]+m["row_size"]]) for i,r in enumerate(rs)))
        with (out/"items.json").open("x",encoding="utf-8") as jf:
            jf.write("[\n")
            for i,r in enumerate(sorted(ir,key=lambda r:int(r[ID]))):
                x=item_record(r,kinds,idx)
                uid=x["item_id"];kind=kinds[x["base_kind"]]
                size=sizes.get(int(r["hash_E06FB090"]))
                icon=icons.get(int(r["hash_348D7B06"]))
                price=int(r["hash_718B024D"]); signed_price=price if price<2**31 else price-2**32
                record={"item_id":uid,"item_id_hex":f"{uid:04X}","internal_name":x["internal_name"],"model_name":r["hash_48EF0398"],"original_kind":x["original_kind"],"base_kind":x["base_kind"],"kind_zh":config["kind_zh"].get(x["base_kind"]),"kind_id":kind["kind_id"],"kind_crc32":f'{x["kind_label_crc32"]:08X}',"kind_evidence":x["base_kind_evidence"],"stack_raw_u16":kind["stack_raw_u16"],"stack_raw_s16":x["max_stack_raw_s16"],"stack_candidate":x["max_stack_candidate"],"quantity_model":x["quantity_model"],"nominal_amount":x["nominal_amount"],"nominal_unit":x["nominal_unit"],"price_raw_u32":price,"price_raw_s32":signed_price,"size_crc32":f'{int(r["hash_E06FB090"]):08X}',"size_label":size[LABEL] if size else None,"size_id":int(size[ID]) if size else None,"width_tiles":int(size["hash_16B8F524"])/2 if size else None,"depth_or_height_tiles":int(size["hash_BCB13DAF"])/2 if size else None,"menu_icon_crc32":f'{int(r["hash_348D7B06"]):08X}',"menu_icon_label":icon[LABEL] if icon else None,"menu_icon_id":int(icon[ID]) if icon else None,"cloth_group_raw":int(r["hash_690E3379"]),"color1_raw":int(r["hash_A6B1A7FD"]),"color2_raw":int(r["hash_B7CCCD84"]),"color_group_sort_raw":int(r["hash_02169DC7"]),"source_row_index":x["source_row_index"],"source_row_offset":x["source_row_offset"],"source_row_sha256":x["source_row_sha256"],**x["static_flags"]}
                lang={l:names[uid,l] for l in locales}
                record.update({"name_"+l:n["name"] for l,n in lang.items()})
                record.update({"name_status_"+l:n["status"] for l,n in lang.items()})
                off=r["_row_offset_raw"];b=raw[off:off+meta["row_size"]]
                vals={f["name"]:r[f["name"]] for f in meta["columns"]}
                hexes={f["name"]:b[f["offset"]:f["offset"]+f["width_hint"]].hex() for f in meta["columns"]}
                rows.append({**record,**vals})
                obj={"item":record,"names":lang,"raw_values":vals,"raw_field_hex":hexes,"raw_row_hex":b.hex()}
                if i:jf.write(",\n")
                json.dump(obj,jf,ensure_ascii=False,separators=(",",":"))
                db.execute("INSERT INTO item_metadata VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(uid,record["internal_name"],record["original_kind"],record["base_kind"],record["kind_zh"],record["stack_raw_s16"],record["stack_candidate"],record["quantity_model"],price,signed_price,record["width_tiles"],record["depth_or_height_tiles"],record["menu_icon_label"],record["name_CNzh"],json.dumps(x["static_flags"]),json.dumps(record,ensure_ascii=False),json.dumps(vals,ensure_ascii=False),json.dumps(hexes),b))
                db.executemany("INSERT INTO item_name VALUES(?,?,?,?,?,?)",((uid,l,n["name"],n["status"],n["member"],n["label"]) for l,n in lang.items()))
                stats["kind_"+x["base_kind_evidence"]]+=1
                stats["size_matched" if size else "size_unresolved"]+=1
                stats["icon_matched" if icon else "icon_unresolved"]+=1
                stats["stack_"+str(x["max_stack_raw_s16"])]+=1
                if record["kind_zh"] is None:stats["kind_zh_missing"]+=1
            jf.write("\n]\n")
        db.commit()
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():
            raise ValueError("metadata SQLite integrity")
        if db.execute("SELECT count(*) FROM item_metadata").fetchone()[0]!=len(ids):raise ValueError("item count")
    finally:db.close()
    csvout(out/"items.csv",rows)
    column_labels=config["item_export_columns_zh"]
    if set(rows[0])!=set(column_labels):
        raise ValueError("missing or extra Chinese column definitions")
    colrows=[{"column":c,"description_zh":column_labels[c]} for c in rows[0]]
    csvout(out/"item_columns_zh.csv",colrows)
    dump(out/"item_columns_zh.json",colrows)
    with (out/"items.zh-CN.csv").open("x",encoding="utf-8-sig",newline="") as f:
        w=csv.writer(f)
        w.writerow([c+"｜"+column_labels[c] for c in rows[0]])
        w.writerows([r[c] for c in rows[0]] for r in rows)
    with sqlite3.connect(out/"item_metadata.sqlite3") as db:
        db.execute("CREATE TABLE export_column_dictionary(column_name TEXT PRIMARY KEY,description_zh TEXT NOT NULL)")
        db.executemany("INSERT INTO export_column_dictionary VALUES(?,?)",((r["column"],r["description_zh"]) for r in colrows))
    summary={"schema":"acnh-item-metadata-zh-v1","version":version,"items":len(rows),"kinds":len(kr_out),"fields":len(field_rows),"itemparam_fields":len(meta["columns"]),"locales":locales,"name_slots":len(names),"counts":dict(stats),"publication_ready":False,"notes_zh":"分类规则不是运行时权限；价格原始值不是买卖价格；尺寸为名义尺寸，未知字段保留哈希和字节；分类中文为人工译名非官方文本。","artifacts":{p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()}}
    dump(out/"manifest.json",summary)
    return summary

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("old-romfs","new-romfs","catalog","out"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--version",required=True)
    a=p.parse_args()
    print(json.dumps(build(a.old_romfs,a.new_romfs,a.catalog,a.out,a.version),ensure_ascii=False))

if __name__=="__main__":main()
