#!/usr/bin/env python3
"""Resolve native ItemPlayerTopsBottomsForm values against original form table."""
import argparse,csv,io,json,hashlib,re,subprocess,tempfile,zlib
from collections import Counter,defaultdict
from contextlib import closing
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,MAX_SIZE
from catalog_api import Catalog,prepare_database,sha
from audit_catalog_thumbnail_gaps import rows
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
TABLE="UnPack/1/Bcsv/ItemPlayerTopsForm.csv"
def main():
    p=argparse.ArgumentParser();p.add_argument("--upstream",type=Path,required=True);p.add_argument("--native",type=Path,required=True);p.add_argument("--output",type=Path,required=True);a=p.parse_args()
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"source identity")
    native=json.loads(a.native.read_text("utf-8"));require(native["source_sha256"]==BASELINE and native["upstream_commit"]==UPSTREAM,"native identity")
    table=git("show",UPSTREAM+":"+TABLE);forms=list(csv.DictReader(io.StringIO(table.decode("utf-8-sig"))))
    require(len(forms)>100 and all("hash_13AB5198" in r and "hash_48EF0398" in r for r in forms),"form schema")
    indexes={k:defaultdict(list) for k in ("exact_name","numeric_id","name_crc32","row_index")}
    for r in forms:
        name=r["hash_13AB5198"]
        indexes["exact_name"][name].append(r)
        indexes["numeric_id"][r["hash_54706054"]].append(r)
        indexes["name_crc32"][str(zlib.crc32(name.encode())&0xffffffff)].append(r)
        indexes["row_index"][r["_row_index"]].append(r)
    tree=defaultdict(list)
    for line in git("ls-tree","-r","HEAD").decode().splitlines():
        header,path=line.split("\t",1);mode,kind,blob=header.split()
        if kind=="blob" and "/Model/" in path and path.endswith(".Nin_NX_NVN.zs"):
            stem=Path(path).name[:-len(".Nin_NX_NVN.zs")]
            tree[stem].append({"path":path,"git_blob":blob})
    with tempfile.TemporaryDirectory() as td:
        source=prepare_database(Path(td));require(sha(source)==BASELINE,"catalog identity")
        with closing(Catalog(source).connect()) as db:
            cols={r[1] for r in db.execute("PRAGMA table_info(native_item_fields)")}
            require("ItemPlayerTopsBottomsForm" in cols,"missing native form field")
            vals={r["item_id"]:r["ItemPlayerTopsBottomsForm"] for r in rows(db,"SELECT item_id,ItemPlayerTopsBottomsForm FROM native_item_fields")}
    gaps={r["item"]["item_id"] for r in native["records"] if not any(x.get("model_header_candidates",{}).get("FMDL",0)>0 for x in r["leaves"])}
    require(len(gaps)==37,"gap scope")
    records=[];counts=Counter();cache={}
    for r in native["records"]:
        item=r["item"]["item_id"];v=vals[item];value=str(v)
        numeric=None
        try:
            numeric=int(value,16) if value.lower().startswith("0x") else int(value,10)
            require(0<=numeric<=0xffffffff,"native form uint32")
        except (ValueError,TypeError):pass
        matches={"exact_name":indexes["exact_name"].get(value,[])}
        for mode in ("numeric_id","name_crc32","row_index"):
            matches[mode]=indexes[mode].get(str(numeric),[]) if numeric is not None else []
        # hshCstringRef is a name hash, not a numeric form ID or row index.
        if item in gaps:
            require(len(matches["name_crc32"])==1,f"missing or ambiguous native form CRC {item}: {v}")
        # Exact names and raw numeric matches are kept separate; row index and CRC are hypotheses.
        if item in gaps:
            counts["gap_items"]+=1
            for k,group in matches.items():
                if len(group)==1:counts["gap_unique_"+k]+=1
        else:
            for k,group in matches.items():
                if len(group)==1:counts["geometry_control_unique_"+k]+=1
        candidates=[]
        for mode,group in matches.items():
            if mode!="name_crc32" or len(group)!=1:continue
            form=group[0]
            names={form["hash_13AB5198"],form["hash_48EF0398"]}
            for name in sorted(names-{""}):
                for model in tree[name]:
                    blob=model["git_blob"]
                    if blob not in cache:
                        raw=git("show",UPSTREAM+":"+model["path"]);require(len(raw)<=MAX_SIZE,"model size")
                        require(hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==blob,"model blob")
                        leaves=[{"member":label,"sha256":hashlib.sha256(data).hexdigest(),"fmdl":data.count(b"FMDL"),"fshp":data.count(b"FSHP"),"fvtx":data.count(b"FVTX")} for label,data in nested_files(raw,model["path"],af) if af.detect(data)=="bfres"]
                        cache[blob]=leaves
                    candidates.append({**model,"form_name":name,"match_mode":mode,"leaves":cache[blob]})
        has_geometry=any(l["fmdl"] and l["fshp"] and l["fvtx"] for c in candidates for l in c["leaves"])
        if item in gaps and has_geometry:counts["gap_geometry_header_candidate"]+=1
        records.append({"item":r["item"],"missing_geometry":item in gaps,"native_form_value":v,"matches":matches,"archive_candidates":candidates,"selected_geometry":None,"runtime_verified":False})
    require(counts["gap_unique_name_crc32"]==37,"all missing forms must resolve uniquely")
    result={"schema":"acnh-npc-outfit-native-form-table-v2","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"form_table_sha256":hashlib.sha256(table).hexdigest(),"form_rows":len(forms),"summary":dict(counts),"records":records,"runtime_verified":False}
    a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    print("NPC_NATIVE_FORM_EXAMPLES",json.dumps([{"item":r["item"]["item_id"],"value":r["native_form_value"],"matches":{k:[v["hash_13AB5198"] for v in vs] for k,vs in r["matches"].items()},"archives":[c["path"] for c in r["archive_candidates"]]} for r in records if r["missing_geometry"]][:10],ensure_ascii=True))
if __name__=="__main__":main()
