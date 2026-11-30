#!/usr/bin/env python3
"""Versioned bilingual NPC metadata from actual BCSV and ROM language catalog."""
import argparse,csv,hashlib,json,re,sqlite3,zlib
from collections import Counter,defaultdict
from pathlib import Path
from resource_upgrade_item_metadata import load
from resource_upgrade_inventory import sha256
from acnh303_r91_nmlnpc_semantics import PERSONALITY_GLOSS,packed_label
from acnh303_r92_villager_encyclopedia import HOBBIES,COLLAB_RESNAME,COLLABS

CONFIG=Path(__file__).resolve().parent.parent/"metadata"/"villager-field-dictionary.json"
TABLES=("NmlNpcParam","SpNpcParam","NmlNpcRaceParam","NpcLooksParam","NpcLife","NpcInterest")

def dump(p,obj):
    with p.open("x",encoding="utf-8") as f:
        json.dump(obj,f,ensure_ascii=False,indent=2)
        f.write("\n")

def csvout(p,rows,columns=None,bilingual=None):
    cols=columns or list(rows[0])
    with p.open("x",encoding="utf-8-sig",newline="") as f:
        w=csv.writer(f)
        w.writerow([c+"｜"+bilingual[c] for c in cols] if bilingual else cols)
        w.writerows([r.get(c) for c in cols] for r in rows)

def crc(s):return zlib.crc32(s.encode("ascii"))&0xffffffff

def build(old,root,catalog,out,version,history=None):
    old,root,catalog,out=(p.resolve() for p in (old,root,catalog,out))
    if any(out.is_relative_to(p) or p.is_relative_to(out) for p in (old,root,catalog)):
        raise ValueError("output must be separate")
    conf=json.loads(CONFIG.read_text("utf-8"))
    fields=conf["fields"]
    expected={(r["source_table"],r["crc32"]):r for r in fields}
    tables={n:load(old,root,n) for n in TABLES}
    seen=set()
    for n,(m,rs,raw) in tables.items():
        for f in m["columns"]:
            key=(n,f["crc32"]);d=expected[key];seen.add(key)
            if (d["offset"],d["width_hint"])!=(f["offset"],f["width_hint"]):raise ValueError("schema drift")
            if d["original_name"] and crc(d["original_name"]+" "+d["original_type"])!=int(f["crc32"],16):raise ValueError("field CRC drift")
    if seen!=set(expected):raise ValueError("field dictionary coverage")
    looks={}
    for r in tables["NpcLooksParam"][1]:
        name=r["hash_87BF00E8"]
        if name not in PERSONALITY_GLOSS:raise ValueError("unknown looks enum")
        k=crc(name[0].upper()+name[1:])
        if k in looks:raise ValueError("looks CRC collision")
        looks[k]=(name,int(r["hash_54706054"]))
    races=defaultdict(list)
    for i,r in enumerate(tables["NmlNpcRaceParam"][1]):
        label=packed_label(r["hash_2F1B930D"]).lower()
        if label:races[label].append(i)
    hobby={crc(x):x for x in HOBBIES}
    manifest=json.loads((catalog.parent/"catalog-manifest.json").read_text("utf-8"))
    if manifest["version"]!=version or manifest["artifacts"].get(catalog.name)!=sha256(catalog):raise ValueError("catalog provenance")
    locales=manifest["locales"]
    if len(locales)!=14:raise ValueError("locale coverage")
    with sqlite3.connect(catalog.as_uri()+"?mode=ro",uri=True) as db:
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok":raise ValueError("catalog integrity")
        sources=dict(db.execute("SELECT path,sha256 FROM sources"))
        for rel,h in sources.items():
            if sha256(root/rel)!=h:raise ValueError("catalog source drift")
        names={(t,i,l):(n,s) for t,i,l,n,s in db.execute("SELECT npc.npc_type,npc_source.row_index,npc_locale.locale,npc_locale.name,npc_locale.status FROM npc_source JOIN npc USING(res_name) JOIN npc_locale USING(res_name)")}
        identities={(t,i):(r,k) for t,i,r,k in db.execute("SELECT npc.npc_type,npc_source.row_index,npc.res_name,npc.npc_key FROM npc_source JOIN npc USING(res_name)")}
    image_index=defaultdict(list);image_rows=[]
    if history:
        h=json.loads(history.read_text("utf-8"))
        if h.get("historical_only") is not True or h.get("partial") is not False:raise ValueError("complete historical audit required")
        for e in h["results"]:
            if e["status"]!="historical_png_reused":continue
            rel=e["source"];stem=Path(rel).name;native=e["native_name"]
            if stem.startswith("Layout_NpcIcon_"):family="icon";token=native.lower()
            elif stem.startswith("Layout_NpcBromide_"):family="photo";token=native
            elif stem.startswith("Layout_FtrIcon_PosterNpc"):family="poster";token=native.removeprefix("Poster")
            elif stem.startswith("Layout_FtrIcon_BromideNpc") and native.endswith("_Remake_0_0"):family="bromide_item";token=native.removeprefix("Bromide").removesuffix("_Remake_0_0")
            else:continue
            if not (root/rel).resolve().is_relative_to(root) or sha256(root/rel)!=e["source_sha256"]:raise ValueError("image source drift")
            obj={"family":family,"source":rel,"source_sha256":e["source_sha256"],"native_name":native,"png_sha256":e["png"]["sha256"],"historical_png_path":e["historical_evidence"]["png_path"],"token":token,"evidence":"historical_png_reverified_not_current_decoder"}
            image_rows.append(obj);image_index[(family,token)].append(obj)
    rows=[];objects=[];counts=Counter();name_rows=[]
    def val(r,h):return int(r["hash_"+h]) if "hash_"+h in r else None
    def txt(r,h):return r.get("hash_"+h) or None
    for t,table in (("normal","NmlNpcParam"),("special","SpNpcParam")):
        m,rs,raw=tables[table]
        for i,r in enumerate(rs):
            res=r["hash_48EF0398"];assert identities[(t,i)][0]==res
            key=identities[(t,i)][1]
            d=dict.fromkeys(conf["columns_zh"])
            uid=val(r,"54706054");month=val(r,"9456B6A3");day=val(r,"919EA52A")
            d.update(npc_type=t,source_index=i,res_name=res,npc_key=key,unique_id=uid,unique_id_hex=f"{uid:04X}",birth_month=month,birth_day=day,birthday=f"{month:02d}-{day:02d}" if month and day else None,source_table=table,source_row_offset=r["_row_offset_raw"],source_sha256=hashlib.sha256(raw).hexdigest(),source_row_sha256=r["_row_sha256"],havok_res_name=txt(r,"4CE98793"),helper_bone_res_name=txt(r,"C1FB0035"))
            for k,h in (("initial_live_raw","454B2ADC"),("initial_remake_id","566F1D31"),("initial_tops_id","870F1E29"),("initial_umbrella_id","BB9C816E"),("npc_color_raw","41977699"),("npc_talk_type_raw","33AF13E1"),("bromide_item_id_raw","71BF253B"),("poster_item_id_raw","0F640691"),("rain_hat_id_raw","03200971"),("rain_wear_id_raw","1D69405F"),("wall_type_raw","DA63A0CC"),("floor_type_raw","0B52F5BB"),("smartphone_remake_raw","F8BE7F94")):d[k]=val(r,h)
            if t=="normal":
                match=re.fullmatch(r"NpcNml([A-Za-z]{3})\d{2}",res)
                if not match:raise ValueError("unknown race key")
                race=match[1].lower();look,idx=looks[val(r,"04F52F6A")]
                if race not in races:raise ValueError("race crossjoin missing")
                hb=hobby[val(r,"9EEA1288")];co=val(r,"1C57897D");group=COLLABS[co]
                if (group=="ordinary" and any(res in x for x in COLLAB_RESNAME.values())) or (group!="ordinary" and res not in COLLAB_RESNAME[group]):raise ValueError("collaboration identity needs review")
                d.update(race_code=race,race_zh=conf["race_zh"].get(race),race_row_indices=json.dumps(races[race]),npc_looks=look,npc_looks_index=idx,personality_zh=conf["personality_zh"][look],gender_group=look.split("_")[0],gender_zh="男性组" if look.startswith("boy_") else "女性组",hobby_candidate=hb,hobby_zh=conf["hobby_zh"][hb],collaboration_type_raw=co,collaboration_zh=conf["collaboration_zh"][str(co)])
                counts["race_"+race]+=1;counts["looks_"+look]+=1;counts["hobby_"+hb]+=1;counts["collaboration_"+str(co)]+=1
            lang={}
            for l in locales:
                n,s=names[(t,i,l)];d["name_"+l]=n;d["name_status_"+l]=s
                member="Npc/STR_NNpcName.msbt" if t=="normal" and s=="exact_label" else None
                label=key if member else None
                archive="Message/String_"+l+".sarc.zs"
                lang[l]={"name":n,"status":s,"member":member,"label":label,"source_path":archive,"source_sha256":sources[archive]}
                name_rows.append((t,i,l,n,s,member,label,archive,sources[archive]))
                counts[t+"_names_nonnull"]+=n is not None
            images=[]
            icon_key=key if t=="normal" else res.removeprefix("NpcSp").lower()
            for f in ("icon","photo","poster","bromide_item"):
                images.extend(image_index.get((f,icon_key if f=="icon" else res),[]))
            off=r["_row_offset_raw"];b=raw[off:off+m["row_size"]]
            rawvals={f["name"]:r[f["name"]] for f in m["columns"]}
            rawhex={f["name"]:b[f["offset"]:f["offset"]+f["width_hint"]].hex() for f in m["columns"]}
            d.update(image_candidates_json=json.dumps(images,ensure_ascii=False),raw_fields_json=json.dumps(rawvals,ensure_ascii=False),raw_field_hex_json=json.dumps(rawhex),raw_row_hex=b.hex())
            rows.append(d);objects.append({"npc":{k:v for k,v in d.items() if k not in ("image_candidates_json","raw_fields_json","raw_field_hex_json","raw_row_hex")},"names":lang,"images":images,"raw_values":rawvals,"raw_field_hex":rawhex,"raw_row_hex":b.hex()})
    if len(rows)!=len(identities) or len(name_rows)!=len(names):raise ValueError("catalog row coverage")
    out.mkdir(parents=True,exist_ok=False)
    normal=[r for r in rows if r["npc_type"]=="normal"]
    for name,rr in (("villagers",normal),("npcs_all",rows)):
        csvout(out/(name+".csv"),rr)
        csvout(out/(name+".zh-CN.csv"),rr,bilingual=conf["columns_zh"])
        dump(out/(name+".json"),[x for x in objects if name=="npcs_all" or x["npc"]["npc_type"]=="normal"])
    for l in locales:
        dump(out/("villagers."+l+".json"),[{"res_name":r["res_name"],"unique_id":r["unique_id"],"name":r["name_"+l],"status":r["name_status_"+l]} for r in normal])
    csvout(out/"field_dictionary.csv",fields);dump(out/"field_dictionary.json",fields)
    cols=[{"column":k,"description_zh":v} for k,v in conf["columns_zh"].items()]
    csvout(out/"columns_zh.csv",cols);dump(out/"columns_zh.json",cols)
    dump(out/"npc_image_sources.json",image_rows)
    with sqlite3.connect(out/"villager_metadata.sqlite3") as db:
        db.execute("PRAGMA foreign_keys=ON")
        db.executescript("""
        CREATE TABLE npc(npc_type TEXT,source_index INTEGER,res_name TEXT,unique_id INTEGER,name_CNzh TEXT,race_code TEXT,race_zh TEXT,npc_looks TEXT,personality_zh TEXT,gender_group TEXT,hobby_candidate TEXT,collaboration_type_raw INTEGER,birthday TEXT,data_json TEXT,raw_values_json TEXT,raw_field_hex_json TEXT,raw_row BLOB,PRIMARY KEY(npc_type,source_index));
        CREATE TABLE npc_name(npc_type TEXT,source_index INTEGER,locale TEXT,name TEXT,status TEXT,member TEXT,label TEXT,source_path TEXT,source_sha256 TEXT,PRIMARY KEY(npc_type,source_index,locale),FOREIGN KEY(npc_type,source_index) REFERENCES npc(npc_type,source_index));
        CREATE TABLE field_dictionary(source_table TEXT,crc32 TEXT,original_name TEXT,original_type TEXT,description_zh TEXT,offset INTEGER,width_hint INTEGER,evidence TEXT,PRIMARY KEY(source_table,crc32));
        CREATE TABLE export_column_dictionary(column_name TEXT PRIMARY KEY,description_zh TEXT);
        CREATE TABLE native_table_row(source_table TEXT,row_index INTEGER,values_json TEXT,raw_row BLOB,PRIMARY KEY(source_table,row_index));
        CREATE TABLE npc_image_source(source TEXT PRIMARY KEY,family TEXT,native_name TEXT,token TEXT,data_json TEXT);
        CREATE TABLE npc_image_link(npc_type TEXT,source_index INTEGER,source TEXT REFERENCES npc_image_source(source),PRIMARY KEY(npc_type,source_index,source),FOREIGN KEY(npc_type,source_index) REFERENCES npc(npc_type,source_index));
        CREATE TABLE source_file(path TEXT PRIMARY KEY,sha256 TEXT NOT NULL);
        """)
        db.executemany("INSERT INTO npc VALUES("+",".join(["?"]*17)+")",((r["npc_type"],r["source_index"],r["res_name"],r["unique_id"],r["name_CNzh"],r["race_code"],r["race_zh"],r["npc_looks"],r["personality_zh"],r["gender_group"],r["hobby_candidate"],r["collaboration_type_raw"],r["birthday"],json.dumps(r,ensure_ascii=False),r["raw_fields_json"],r["raw_field_hex_json"],bytes.fromhex(r["raw_row_hex"])) for r in rows))
        db.executemany("INSERT INTO npc_name VALUES(?,?,?,?,?,?,?,?,?)",name_rows)
        db.executemany("INSERT INTO field_dictionary VALUES(?,?,?,?,?,?,?,?)",((r["source_table"],r["crc32"],r["original_name"],r["original_type"],r["description_zh"],r["offset"],r["width_hint"],r["evidence"]) for r in fields))
        db.executemany("INSERT INTO export_column_dictionary VALUES(?,?)",((r["column"],r["description_zh"]) for r in cols))
        for n,(m,rs,raw) in tables.items():
            sources["Bcsv/"+n+".bcsv"]=hashlib.sha256(raw).hexdigest()
            db.executemany("INSERT INTO native_table_row VALUES(?,?,?,?)",((n,i,json.dumps(r,ensure_ascii=False),raw[r["_row_offset_raw"]:r["_row_offset_raw"]+m["row_size"]]) for i,r in enumerate(rs)))
        db.executemany("INSERT INTO source_file VALUES(?,?)",sources.items())
        db.executemany("INSERT INTO npc_image_source VALUES(?,?,?,?,?)",((x["source"],x["family"],x["native_name"],x["token"],json.dumps(x,ensure_ascii=False)) for x in image_rows))
        db.executemany("INSERT INTO npc_image_link VALUES(?,?,?)",((r["npc_type"],r["source_index"],x["source"]) for r,obj in zip(rows,objects) for x in obj["images"]))
        if db.execute("PRAGMA integrity_check").fetchone()[0]!="ok" or db.execute("PRAGMA foreign_key_check").fetchone():raise ValueError("SQLite integrity")
    report={"schema":"acnh-villager-metadata-zh-v1","version":version,"normal":len(normal),"special":len(rows)-len(normal),"fields":len(fields),"locales":locales,"name_slots":len(name_rows),"counts":dict(counts),"image_sources":len(image_rows),"image_links":sum(len(x["images"]) for x in objects),"publication_ready":False,"notes_zh":"普通村民名称来自原版 MSBT；特殊 NPC 名称映射未恢复的保持空值。性格种族为原版静态关联，中文说明是译名，爱好为候选。招募能力未知。图片为历史审核证据，非新解码器运行结果。","artifacts":{p.name:sha256(p) for p in sorted(out.iterdir()) if p.is_file()}}
    dump(out/"manifest.json",report);return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("old-romfs","new-romfs","catalog","out"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--history",type=Path);p.add_argument("--version",required=True)
    a=p.parse_args()
    print(json.dumps(build(a.old_romfs,a.new_romfs,a.catalog,a.out,a.version,a.history),ensure_ascii=False))

if __name__=="__main__":main()
