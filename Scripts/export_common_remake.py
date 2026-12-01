#!/usr/bin/env python3
"""Extract exact common-remake assets and produce Chinese-described CSV/JSON/SQLite."""
import argparse,csv,hashlib,json,sqlite3,zlib
from pathlib import Path
from acnh_formats import parse_bcsv,parse_sarc,parse_msbt,decompress
from acnh303_r77_build_native_catalog import visible_msbt
from resource_upgrade_msbt import inspect_msbt
LOCALES="CNzh TWzh JPja KRko USen EUen USes EUes USfr EUfr EUde EUit EUnl EUru".split()
TABLES={"ItemRemakeCommonPattern":220,"ItemRemakeCommonPatternCategory":12,"ItemColor":15}
MEMBERS={"Remake/STR_Remake_CmnFabricCategory.msbt","Remake/STR_Remake_FabricColorCommon.msbt","Remake/STR_Remake_BodyColorCommon.msbt","Remake/STR_Remake_PartsCommon.msbt"}
def sha(b):return hashlib.sha256(b).hexdigest()
def crc(s):return zlib.crc32(s.encode("utf-8"))&0xffffffff
def dump(p,x):
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_text(json.dumps(x,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
def build(root,out):
    root,out=root.resolve(),out.resolve()
    if root.is_relative_to(out) or out.is_relative_to(root):raise ValueError("overlap")
    out.mkdir(parents=True,exist_ok=False)
    base=out/"derived/studio/3.0.3/remake-common"
    base.mkdir(parents=True)
    source={};tables={};schemas=[];counts={}
    db=sqlite3.connect(base/"common_remake.sqlite3")
    db.execute("CREATE TABLE column_dictionary(table_name TEXT,column_name TEXT,description_zh TEXT NOT NULL,PRIMARY KEY(table_name,column_name))")
    def export(name,defs,rows):
        keys=list(defs)
        assert all(set(r)==set(keys) for r in rows)
        with (base/(name+".csv")).open("w",encoding="utf-8-sig",newline="") as f:
            w=csv.DictWriter(f,fieldnames=keys);w.writeheader();w.writerows(rows)
        schema=[{"column":k,"description_zh":v} for k,v in defs.items()]
        dump(base/(name+".json"),{"schema":schema,"rows":rows})
        db.execute("CREATE TABLE "+name+"("+",".join('"'+k+'" '+("INTEGER" if rows and all(isinstance(r[k],int) for r in rows) else "TEXT") for k in keys)+")")
        db.executemany("INSERT INTO "+name+" VALUES("+",".join("?" for k in keys)+")",([r[k] for k in keys] for r in rows))
        db.executemany("INSERT INTO column_dictionary VALUES(?,?,?)",((name,k,v) for k,v in defs.items()))
        counts[name]=len(rows);schemas.extend({"table_name":name,**s} for s in schema)
    zh={"hash_54706054":"原版唯一 ID","hash_87BF00E8":"原版标签","hash_8FB1ED85":"原版索引","hash_977ADFCE":"原版日文标签","hash_90466AFD":"分类 CRC32","hash_A6B1A7FD":"颜色一 CRC32","hash_B7CCCD84":"颜色二 CRC32","hash_5AEBBFB5":"原版模型资源名"}
    for n,expected in TABLES.items():
        p=root/"Bcsv"/(n+".bcsv");b=p.read_bytes();source["Bcsv/"+p.name]=sha(b)
        meta,rows=parse_bcsv(b)
        assert len(rows)==expected
        tables[n]=rows
        for r in rows:
            off=int(r["_row_offset_raw"]);r["row_sha256"]=sha(b[off:off+meta["row_size"]]);r["raw_row_hex"]=b[off:off+meta["row_size"]].hex()
        defs={k:zh.get(k,{"_row_index":"原版行索引","_row_offset_raw":"原版行偏移","row_sha256":"原版行 SHA-256","raw_row_hex":"原版行字节"}.get(k,"原版字段，语义待确认")) for k in rows[0]}
        export(n,defs,rows);dump(base/(n+".schema.json"),meta)
    categories={crc(r["hash_87BF00E8"]):r for r in tables["ItemRemakeCommonPatternCategory"]}
    colors={crc(r["hash_87BF00E8"]):r for r in tables["ItemColor"]}
    assert len(categories)==12 and len(colors)==15
    patterns=[]
    for r in tables["ItemRemakeCommonPattern"]:
        c=categories[int(r["hash_90466AFD"])];a=colors[int(r["hash_A6B1A7FD"])];b=colors[int(r["hash_B7CCCD84"])]
        patterns.append(dict(pattern_id=int(r["hash_54706054"]),category_id=int(c["hash_54706054"]),category_label=c["hash_87BF00E8"],resource_name=r["hash_5AEBBFB5"],color1_id=int(a["hash_54706054"]),color1_label=a["hash_87BF00E8"],color2_id=int(b["hash_54706054"]),color2_label=b["hash_87BF00E8"],source_row_sha256=r["row_sha256"]))
    assert len({r["pattern_id"] for r in patterns})==220
    export("common_patterns",dict(pattern_id="原版图案 ID",category_id="分类 ID",category_label="分类原版标签",resource_name="原版资源名",color1_id="颜色一 ID",color1_label="颜色一标签",color2_id="颜色二 ID",color2_label="颜色二标签",source_row_sha256="原版行 SHA-256"),patterns)
    texts=[];extracted={}
    for locale in LOCALES:
        p=root/"Message"/("String_"+locale+".sarc.zs");raw=p.read_bytes();archive=sha(raw);source["Message/"+p.name]=archive
        doc,_=decompress(raw,limit=64*1024*1024);_,members=parse_sarc(doc)
        found=set()
        for member,payload in members:
            if member not in MEMBERS:continue
            if member in found:raise ValueError("duplicate member")
            found.add(member);inspect_msbt(payload)
            rel=Path("UnPack/1/Message")/("String_"+locale)/member
            target=out/rel;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(payload)
            extracted[rel.as_posix()]=sha(payload)
            for e in parse_msbt(payload)["entries"]:
                plain,_,errors=visible_msbt(e["text"])
                texts.append(dict(locale=locale,member=member,text_index=e["index"],label=e["label"],text_raw=e["text"],text_plain=plain,malformed_controls=errors,archive_sha256=archive,msbt_sha256=sha(payload)))
        assert found==MEMBERS,(locale,found)
    assert len(extracted)==56 and len(texts)==1498
    export("common_pattern_original_text",dict(locale="地区语言",member="原版 MSBT 路径",text_index="原版文本索引",label="原版文本标签",text_raw="原版解析文本",text_plain="可读原版文本",malformed_controls="控制码解析异常数",archive_sha256="语言包 SHA-256",msbt_sha256="MSBT SHA-256"),texts)
    for k,v in {"table_name":"表名","column_name":"字段名","description_zh":"中文说明"}.items():db.execute("INSERT INTO column_dictionary VALUES(?,?,?)",("column_dictionary",k,v))
    db.commit();assert db.execute("PRAGMA integrity_check").fetchone()[0]=="ok";db.close()
    dump(base/"schema_zh.json",schemas)
    dump(base/"manifest.json",{"counts":counts,"source_sha256":source,"extracted_msbt_sha256":extracted,"artifacts":{p.relative_to(out).as_posix():sha(p.read_bytes()) for p in out.rglob("*") if p.is_file()},"notes_zh":"原版文本独立保留，不推断运行时名称选择或合法改造组合。"})
    print(counts)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--romfs",type=Path,required=True);p.add_argument("--out",type=Path,required=True);a=p.parse_args();build(a.romfs,a.out)
