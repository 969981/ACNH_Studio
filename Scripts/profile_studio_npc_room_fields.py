#!/usr/bin/env python3
"""Profile actual exact-path room BYML; catalog ID joins are candidates, not field semantics."""
import argparse,collections,csv,hashlib,io,json,re,subprocess,tempfile,math
from pathlib import Path,PurePosixPath
from contextlib import closing
from catalog_api import Catalog,prepare_database,sha as file_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from audit_studio_structure_resources import sha,blob_sha

def normal_form(s):
    return re.sub(r"^NpcNml","",s,flags=re.I).casefold()

def main():
    p=argparse.ArgumentParser()
    for k in ("inventory","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();root=a.inventory.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    m=json.loads((root/"manifest.json").read_text("utf-8"))
    require(m["schema"]=="acnh-studio-npc-room-inventory-aggregate-v1" and m["upstream_commit"]==UPSTREAM and m["catalog_sha256"]==BASELINE,"inventory identity")
    require(m["summary"]["scanned"]==1509 and m["summary"]["errors"]==0,"accepted inventory scan")
    exact=[r for r in m["room_sources"] if r["path_evidence"]=="exact_param_npcroom_path"]
    excluded=[r for r in m["room_sources"] if r["path_evidence"]!="exact_param_npcroom_path"]
    require(len(exact)==426 and len(excluded)==72,"evidence partition")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    table="UnPack/1/Bcsv/NmlNpcParam.csv"
    raw=git("show",UPSTREAM+":"+table)
    blob=git("rev-parse",UPSTREAM+":"+table).decode().strip()
    require(blob_sha(raw)==blob,"NPC original decoded table identity")
    npc=list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
    require(len(npc)==417 and len({r["hash_48EF0398"] for r in npc})==417,"normal NPC source")
    with tempfile.TemporaryDirectory() as td:
        db=prepare_database(Path(td));require(file_sha(db)==BASELINE,"catalog identity")
        with closing(Catalog(db).connect()) as con:
            ids={r[0]:r[1] for r in con.execute("SELECT item_id,base_kind FROM item_metadata")}
            npcs={r[0] for r in con.execute("SELECT res_name FROM npc_npc_identity")}
    require(len(ids)==11178 and len(npcs)==489,"catalog domain")
    byform=collections.defaultdict(list)
    for r in npc:byform[normal_form(r["hash_48EF0398"])].append(r["hash_48EF0398"])
    profiles={};links=[];occurrences=[];roots=collections.Counter();seen=set()
    def walk(v,path,room,concrete):
        f=profiles.setdefault(path,{"types":collections.Counter(),"catalog_matches":collections.Counter(),"int_values":collections.Counter(),"sample_values":[],"rooms":set(),"array_lengths":collections.Counter()})
        f["types"][type(v).__name__]+=1;f["rooms"].add(room)
        if isinstance(v,dict):
            for k,child in v.items():walk(child,path+"/"+k,room,concrete+"/"+k)
        elif isinstance(v,list):
            f["array_lengths"][len(v)]+=1
            for i,child in enumerate(v):walk(child,path+"/*",room,concrete+"/"+str(i))
        elif type(v) is int:
            f["int_values"][v]+=1
            if v in ids:
                f["catalog_matches"][str(ids[v])]+=1
                occurrences.append({"room_source":room,"field_path":concrete,"schema_path":path,"value":v,"catalog_base_kind":ids[v],"semantic_status":"numeric_catalog_match_only"})
        if not isinstance(v,(dict,list)) and len(f["sample_values"])<8 and v not in f["sample_values"]:f["sample_values"].append(v)
    for r in exact:
        rel=PurePosixPath(r["json_path"]);require(rel.as_posix()==f"rooms/{r['byml_sha256']}.json","safe JSON path")
        raw=(root/rel).read_bytes();require(sha(raw)==r["json_sha256"],"room JSON digest")
        doc=json.loads(raw);require(doc["format"]=="BYML","room format")
        room=r["path"]+"::"+r["member"];require(room not in seen,"unique room source");seen.add(room)
        stem=r["room_stem"];candidates=byform.get(normal_form(stem),[])
        method="exact_original_res_name" if stem in candidates else "casefold_strip_NpcNml_candidate" if candidates else "unmatched"
        links.append({"room_source":room,"room_stem":stem,"byml_sha256":r["byml_sha256"],"candidates":candidates,"method":method,"catalog_candidates":[n for n in candidates if n in npcs],"runtime_binding_verified":False})
        v=doc["root"]
        roots[tuple(sorted(v)) if isinstance(v,dict) else (type(v).__name__,)]+=1
        walk(v,"$",room,"$")
    rows=[]
    for path,f in sorted(profiles.items()):
        iv=f["int_values"]
        rows.append({"field_path":path,"types":dict(f["types"]),"room_count":len(f["rooms"]),"array_lengths":dict(f["array_lengths"]),"integer_count":sum(iv.values()),"integer_min":min(iv) if iv else None,"integer_max":max(iv) if iv else None,"integer_distinct":len(iv),"common_integers":iv.most_common(16),"catalog_numeric_matches":sum(f["catalog_matches"].values()),"catalog_kind_counts":dict(f["catalog_matches"]),"sample_values":f["sample_values"],"semantic_status":"unresolved"})
    def write(name,obj):(out/name).write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+"\n","utf-8")
    write("room-field-profiles.json",rows);write("room-npc-links.json",links);write("room-numeric-catalog-matches.json",occurrences)
    summary={"exact_room_sources":len(exact),"excluded_nonexact_sources":len(excluded),"normal_npc_source_rows":len(npc),"field_paths":len(rows),"root_shapes":len(roots),"unique_stem_candidates":sum(len(r["candidates"])==1 for r in links),"ambiguous_stem_candidates":sum(len(r["candidates"])>1 for r in links),"unmatched_rooms":sum(not r["candidates"] for r in links),"distinct_normal_npc_candidates":len({n for r in links for n in r["candidates"]}),"numeric_catalog_matches":len(occurrences)}
    require(summary["unique_stem_candidates"]+summary["ambiguous_stem_candidates"]+summary["unmatched_rooms"]==426,"room link partition")
    report={"schema":"acnh-studio-npc-room-field-evidence-v1","summary":summary,"inventory_manifest_sha256":file_sha(root/"manifest.json"),"upstream_commit":UPSTREAM,"catalog_sha256":BASELINE,"npc_table":{"path":table,"git_blob":blob,"sha256":sha(raw)},"root_shapes":[{"keys":list(k),"count":n} for k,n in roots.most_common()],"files":{n:file_sha(out/n) for n in ("room-field-profiles.json","room-npc-links.json","room-numeric-catalog-matches.json")},"field_semantics_verified":False,"runtime_binding_verified":False}
    write("manifest.json",report)
    print("NPC_ROOM_FIELD_EVIDENCE",json.dumps(summary),flush=True)
    print("NPC_ROOM_ROOT_SHAPES",json.dumps(report["root_shapes"][:5]),flush=True)
    print("NPC_ROOM_LINK_SAMPLE",json.dumps([{"stem":r["room_stem"],"candidates":r["candidates"],"method":r["method"]} for r in links[:15]]),flush=True)
    print("NPC_ROOM_ID_FIELD_CANDIDATES",json.dumps(sorted([r for r in rows if r["catalog_numeric_matches"]],key=lambda r:-r["catalog_numeric_matches"])[:20]),flush=True)
if __name__=="__main__":main()
