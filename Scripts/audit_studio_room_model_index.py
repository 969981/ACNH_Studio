#!/usr/bin/env python3
"""Room-specific original model index and verified existing GLB coverage; no variant assumption."""
import argparse,collections,json,subprocess,tempfile,zipfile,struct
from pathlib import Path
from contextlib import closing
from catalog_api import Catalog,prepare_database,sha as file_sha
from audit_studio_structure_resources import sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
PREFIX="derived/studio/3.0.3/model-media-v1/"
SUFFIX=".Nin_NX_NVN.zs"
def main():
 p=argparse.ArgumentParser()
 for k in ("browser","upstream","media","output"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 bm=json.loads((a.browser/"manifest.json").read_text());require(bm["schema"]=="acnh-studio-room-browser-v2","browser schema")
 for n,d in bm["files"].items():require(file_sha(a.browser/n)==d,"browser digest")
 rooms=json.loads((a.browser/"room-browser-v2-data.json").read_text());require(len(rooms)==426,"rooms")
 placements=[(r["stem"],p) for r in rooms for p in r["placements"] if p["role"]=="furniture" and p["space_class"]!="room_marker"]
 require(len(placements)==5271,"nonmarker count")
 ids={p["item_id"] for _,p in placements}
 surfaces={p["item_id"] for r in rooms for p in r["surfaces"]}
 def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
 require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
 index=collections.defaultdict(list)
 for line in git("ls-tree","-r","HEAD").decode().splitlines():
    header,path=line.split("\t",1);mode,kind,blob=header.split()
    if kind!="blob" or "/Model/" not in path or not path.endswith(SUFFIX):continue
    stem=Path(path).name[:-len(SUFFIX)]
    if not stem.startswith("Layout_"):index[stem].append({"path":path,"git_blob":blob,"stem":stem})
 require(file_sha(a.media)=="936d8e51741abf2e405489de2cf980c47c767056fab165b96d846912e4504801","accepted model zip")
 with zipfile.ZipFile(a.media) as z:
    raw=z.read(PREFIX+"manifest.json");require(sha(raw)=="39f6548196093822ee5878e1110cd8891ce275a61d273ead5a8165092870f90f","model manifest")
    mm=json.loads(raw);require(mm["upstream_commit"]==UPSTREAM and mm["source_sha256"]==BASELINE and len(mm["records"])==119,"model source")
    glbs={}
    for r in mm["records"]:
        b=z.read(r["model_path"]);require(sha(b)==r["source_glb_sha256"] and b[:4]==b"glTF" and struct.unpack("<II",b[4:12])==(2,len(b)),"GLB source")
        require(r["item_id"] not in glbs,"unique media");glbs[r["item_id"]]=r
 with tempfile.TemporaryDirectory() as td:
    db=prepare_database(Path(td));require(file_sha(db)==BASELINE,"catalog digest")
    with closing(Catalog(db).connect()) as con:
        meta={r[0]:r[1:] for r in con.execute("SELECT m.item_id,m.internal_name,m.base_kind,m.name_CNzh,n.ResName FROM item_metadata m JOIN native_item_fields n USING(item_id)")}
        variants=collections.defaultdict(set)
        for i,v in con.execute("SELECT item_id,model_name FROM variant_variant_parent"):
            if isinstance(v,str) and v:variants[i].add(v)
 require(len(meta)==11178 and ids|surfaces<=meta.keys(),"catalog coverage")
 rows={};counts=collections.Counter();owner=collections.defaultdict(set)
 for i in sorted(ids|surfaces):
    internal,kind,name,res=meta[i];names=collections.defaultdict(set)
    for k,v in (("internal_name",internal),("ResName",res)):
        if isinstance(v,str) and v and v not in ("None","0"):names[v].add(k)
    for v in variants[i]:names[v].add("variant_model_name")
    matches={}
    for v,fields in sorted(names.items()):
        for e in index.get(v,[]):
            q=matches.setdefault(e["path"],{**e,"matches":[]});q["matches"].append({"value":v,"fields":sorted(fields)});owner[e["path"]].add(i)
    media=glbs.get(i)
    classification="single_exact_archive" if len(matches)==1 else "multiple_exact_archives" if matches else "no_exact_archive"
    rows[i]={"item_id":i,"name_CNzh":name,"kind":kind,"internal_name":internal,"ResName":res,"archive_classification":classification,"archive_candidates":list(matches.values()),"existing_glb":media,"media_variant_exact_verified":False,"native_binding_verified":False}
 for r in rows.values():
    for c in r["archive_candidates"]:c["room_item_owner_ids"]=sorted(owner[c["path"]])
 inst=[];classes=collections.Counter();coverage=collections.Counter();domains=collections.defaultdict(collections.Counter)
 for stem,p in placements:
    r=rows[p["item_id"]];cls=r["archive_classification"];has=r["existing_glb"] is not None
    classes[cls]+=1;coverage["existing_item_id_glb" if has else "no_existing_item_id_glb"]+=1;domains[p["space_class"]][cls]+=1
    inst.append({"stem":stem,"role":p["role"],"ordinal":p["ordinal"],"item_id":p["item_id"],"space_class":p["space_class"],"raw_hex_le":p["raw_hex_le"],"archive_classification":cls,"existing_item_id_glb":has,"exact_instance_variant_verified":False})
 unique=collections.Counter(rows[i]["archive_classification"] for i in ids)
 surface_classes=collections.Counter(rows[p["item_id"]]["archive_classification"] for r in rooms for p in r["surfaces"])
 require(sum(classes.values())==5271 and sum(unique.values())==len(ids) and sum(surface_classes.values())==1278,"partitions")
 todo=collections.Counter(p["item_id"] for _,p in placements if not rows[p["item_id"]]["existing_glb"])
 priority=[{"item_id":i,"instance_count":n,"archive_classification":rows[i]["archive_classification"]} for i,n in sorted(todo.items(),key=lambda t:(-t[1],t[0]))]
 def write(n,v):(out/n).write_text(json.dumps(v,ensure_ascii=False,indent=2)+"\n","utf-8")
 write("room-item-model-index.json",list(rows.values()));write("room-model-instance-links.json",inst);write("conversion-priority.json",priority)
 summary={"rooms":426,"nonmarker_placements":5271,"unique_placement_item_ids":len(ids),"unique_surface_item_ids":len(surfaces),"placement_archive_counts":dict(classes),"unique_placement_archive_counts":dict(unique),"placement_glb_coverage":dict(coverage),"unique_placement_existing_glbs":sum(i in glbs for i in ids),"surface_archive_counts":dict(surface_classes),"space_archive_counts":{k:dict(v) for k,v in domains.items()},"conversion_queue_items":len(priority),"unique_candidate_archives":len(owner)}
 write("manifest.json",{"schema":"acnh-studio-room-model-index-v1","upstream_commit":UPSTREAM,"catalog_sha256":BASELINE,"browser_manifest_sha256":file_sha(a.browser/"manifest.json"),"media_zip_sha256":file_sha(a.media),"summary":summary,"files":{n:file_sha(out/n) for n in ("room-item-model-index.json","room-model-instance-links.json","conversion-priority.json")},"native_binding_verified":False,"instance_variant_verified":False,"world_transform_verified":False})
 print("ROOM_MODEL_INDEX",json.dumps(summary),flush=True)
if __name__=="__main__":main()
