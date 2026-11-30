#!/usr/bin/env python3
"""Full-width, bilingual, cross-format metadata export. Input databases stay read-only."""
import argparse,csv,hashlib,json,re,sqlite3
from pathlib import Path
from resource_upgrade_inventory import sha256
from resource_upgrade_item_metadata import CONFIG as ITEM_CONFIG
from resource_upgrade_villager_metadata import CONFIG as NPC_CONFIG

def q(s):
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*",s):
        raise ValueError("unsafe SQL identifier: "+s)
    return '"'+s+'"'

def read(p):return json.loads(p.read_text("utf-8"))

def compact(x):return json.dumps(x,ensure_ascii=False,separators=(",",":"))

def field(name,zh,**extra):
    return {"column":name,"description_zh":zh,**extra}

AUX=[field("row_index","原版行索引"),field("row_offset","原版记录字节偏移"),field("row_sha256","原版整行 SHA-256"),field("raw_row_hex","原版整行十六进制")]

def raw_defs(fields):
    return [field(f["raw_field"],f["description_zh"]+"（"+f["crc32"]+"）",crc32=f["crc32"],offset=f["offset"],width_hint=f["width_hint"],evidence=f["evidence"],original_name=f.get("original_name"),source_table=f["source_table"],storage="decoded_raw_text") for f in fields]

def export(db,out,name,defs,records,pk):
    names=[d["column"] for d in defs]
    if len(names)!=len(set(names)) or any(not d["description_zh"] for d in defs):
        raise ValueError("duplicate or unexplained field: "+name)
    db.execute("CREATE TABLE "+q(name)+" ("+",".join(q(n) for n in names)+",PRIMARY KEY ("+",".join(q(n) for n in pk)+"))")
    insert="INSERT INTO "+q(name)+" VALUES("+",".join("?" for _ in names)+")"
    count=0
    with (out/(name+".csv")).open("x",encoding="utf-8-sig",newline="") as fc, (out/(name+".zh-CN.csv")).open("x",encoding="utf-8-sig",newline="") as fz, (out/(name+".json")).open("x",encoding="utf-8") as fj:
        cw,zw=csv.writer(fc),csv.writer(fz)
        cw.writerow(names);zw.writerow([d["column"]+"｜"+d["description_zh"] for d in defs])
        fj.write('{"schema":'+compact(defs)+',"rows":[\n')
        for r in records:
            if set(r)!=set(names):raise ValueError("incomplete row: "+name)
            v=[r[n] for n in names]
            if any(isinstance(x,(list,dict)) for x in v):raise ValueError("non-scalar cell")
            db.execute(insert,v);cw.writerow(v);zw.writerow(v)
            if count:fj.write(",\n")
            fj.write(compact(r));count+=1
        fj.write("\n]}\n")
    if db.execute("SELECT count(*) FROM "+q(name)).fetchone()[0]!=count:raise ValueError("row mismatch")
    db.executemany("INSERT INTO column_dictionary VALUES(?,?,?,?,?)",((name,i,d["column"],d["description_zh"],compact(d)) for i,d in enumerate(defs)))
    return {"rows":count,"columns":len(names),"schema":defs}

def check_db(path,version):
    m=read(path.parent/"manifest.json")
    if m["version"]!=version or m["artifacts"].get(path.name)!=sha256(path):
        raise ValueError("input database provenance mismatch")
    db=sqlite3.connect(path.as_uri()+"?mode=ro",uri=True)
    if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":raise ValueError("input integrity")
    return db,m

def build(item,npc,out,version):
    item,npc,out=(p.resolve() for p in (item,npc,out))
    if any(out.is_relative_to(p.parent) or p.is_relative_to(out) for p in (item,npc)):
        raise ValueError("separate output required")
    ic,nc=read(ITEM_CONFIG),read(NPC_CONFIG)
    out.mkdir(parents=True,exist_ok=False)
    db=sqlite3.connect(out/"metadata_full.sqlite3")
    tables={}
    try:
        db.execute("CREATE TABLE column_dictionary(table_name TEXT,ordinal INTEGER,column_name TEXT,description_zh TEXT NOT NULL,definition_json TEXT NOT NULL,PRIMARY KEY(table_name,column_name))")
        db.execute("CREATE TABLE native_row(source_table TEXT,row_index INTEGER,row_offset INTEGER,raw_row BLOB NOT NULL,PRIMARY KEY(source_table,row_index))")
        db.execute("CREATE TABLE native_field(source_table TEXT,crc32 TEXT,raw_field TEXT,offset INTEGER,width_hint INTEGER,description_zh TEXT,evidence TEXT,definition_json TEXT,PRIMARY KEY(source_table,crc32))")
        db.execute("CREATE TABLE input_database(domain TEXT PRIMARY KEY,sha256 TEXT NOT NULL)")
        for domain,path,conf in (("item",item,ic),("npc",npc,nc)):
            src,m=check_db(path,version)
            try:
                db.execute("INSERT INTO input_database VALUES(?,?)",(domain,sha256(path)))
                bytable={}
                for f in conf["fields"]:bytable.setdefault(f["source_table"],[]).append(f)
                for table,fields in bytable.items():
                    defs=raw_defs(fields)
                    db.executemany("INSERT INTO native_field VALUES(?,?,?,?,?,?,?,?)",((table,f["crc32"],f["raw_field"],f["offset"],f["width_hint"],f["description_zh"],f["evidence"],compact(f)) for f in fields))
                    def raw_records():
                        for i,j,b in src.execute("SELECT row_index,values_json,raw_row FROM native_table_row WHERE source_table=? ORDER BY row_index",(table,)):
                            r=json.loads(j);off=int(r["_row_offset_raw"])
                            if int(r["_row_index"])!=i or any(f["offset"]+f["width_hint"]>len(b) for f in fields):
                                raise ValueError("invalid raw row")
                            db.execute("INSERT INTO native_row VALUES(?,?,?,?)",(table,i,off,b))
                            yield {"row_index":i,"row_offset":off,"row_sha256":hashlib.sha256(b).hexdigest(),"raw_row_hex":b.hex(),**{d["column"]:r[d["column"]] for d in defs}}
                    name="raw_"+table
                    tables[name]=export(db,out,name,AUX+defs,raw_records(),["row_index"])
                    # Raw byte view joins the original row blob and field schema, no duplicated field payload.
                    db.execute("CREATE VIEW "+q(name+"_fields")+" AS SELECT r.row_index,f.crc32,f.raw_field,f.description_zh,f.evidence,lower(hex(substr(r.raw_row,f.offset+1,f.width_hint))) AS raw_hex FROM native_row r JOIN native_field f USING(source_table) WHERE r.source_table='"+table+"'")
                if domain=="item":
                    labels=conf["item_export_columns_zh"]
                    defs=[field(k,v) for k,v in labels.items()]
                    def item_rows():
                        for j,v in src.execute("SELECT data_json,raw_values_json FROM item_metadata ORDER BY item_id"):
                            yield {**json.loads(j),**json.loads(v)}
                    tables["items_full"]=export(db,out,"items_full",defs,item_rows(),["item_id"])
                else:
                    labels=conf["columns_zh"]
                    for typ,table,name in (("normal","NmlNpcParam","villagers_full"),("special","SpNpcParam","special_npcs_full")):
                        defs=[field(k,v) for k,v in labels.items()]+raw_defs(bytable[table])
                        def npc_rows():
                            for j,v in src.execute("SELECT data_json,raw_values_json FROM npc WHERE npc_type=? ORDER BY source_index",(typ,)):
                                yield {**json.loads(j),**json.loads(v)}
                        tables[name]=export(db,out,name,defs,npc_rows(),["npc_type","source_index"])
            finally:src.close()
        # Portable Chinese descriptions for every physical column and view column.
        system={
          "column_dictionary":{"table_name":"数据表名称","ordinal":"列序号","column_name":"列名称","description_zh":"中文说明","definition_json":"完整字段定义"},
          "native_row":{"source_table":"原版数据表","row_index":"原版行索引","row_offset":"原版记录字节偏移","raw_row":"原版整行二进制"},
          "native_field":{"source_table":"原版数据表","crc32":"字段 CRC32","raw_field":"原版哈希字段","offset":"行内字节偏移","width_hint":"推断字段宽度","description_zh":"中文说明","evidence":"证据等级","definition_json":"完整原版字段定义"},
          "input_database":{"domain":"数据领域","sha256":"输入 SQLite SHA-256"}}
        viewcols={"row_index":"原版行索引","crc32":"字段 CRC32","raw_field":"原版哈希字段","description_zh":"中文说明","evidence":"证据等级","raw_hex":"原版字段字节十六进制"}
        for name in tables:
            if name.startswith("raw_"):system[name+"_fields"]=viewcols
        for name,cols in system.items():
            db.executemany("INSERT INTO column_dictionary VALUES(?,?,?,?,?)",((name,i,k,v,compact(field(k,v))) for i,(k,v) in enumerate(cols.items())))
        db.commit()
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":raise ValueError("output integrity")
        schema=[]
        for n,o in db.execute("SELECT name,type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%'"):
            actual=[r[1] for r in db.execute("PRAGMA table_info("+q(n)+")")]
            defined=[r[0] for r in db.execute("SELECT column_name FROM column_dictionary WHERE table_name=? ORDER BY ordinal",(n,))]
            if actual!=defined:raise ValueError("missing SQL column Chinese definition: "+n)
        schema=[{"table_name":t,"ordinal":i,"column_name":c,"description_zh":z,"definition":json.loads(j)} for t,i,c,z,j in db.execute("SELECT * FROM column_dictionary ORDER BY table_name,ordinal")]
        with (out/"sql_columns_zh.csv").open("x",encoding="utf-8-sig",newline="") as f:
            w=csv.writer(f);w.writerow(["table_name","ordinal","column_name","description_zh","definition_json"]);w.writerows((r["table_name"],r["ordinal"],r["column_name"],r["description_zh"],compact(r["definition"])) for r in schema)
        (out/"schema_zh.json").write_text(json.dumps(schema,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    finally:db.close()
    report={"schema":"acnh-full-metadata-v1","version":version,"tables":{n:{k:v for k,v in t.items() if k!="schema"} for n,t in tables.items()},"raw_field_count":len(ic["fields"])+len(nc["fields"]),"sql_column_definitions":len(schema),"artifacts":{p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()},"publication_ready":False}
    (out/"manifest.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("item","npc","out"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--version",required=True)
    a=p.parse_args();print(compact(build(a.item,a.npc,a.out,a.version)))
if __name__=="__main__":main()
