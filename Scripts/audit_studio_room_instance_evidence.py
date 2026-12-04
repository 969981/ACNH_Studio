#!/usr/bin/env python3
"""Normalize per-room root keys; test packed item codec against original BYML integers.
No coordinate axis, rotation, remake or runtime semantics inferred from numeric matches."""
import argparse,collections,json,struct,tempfile,zlib,subprocess
from pathlib import Path,PurePosixPath
from contextlib import closing
from catalog_api import Catalog,prepare_database,sha as file_sha
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require

def main():
    p=argparse.ArgumentParser()
    for k in ("inventory","profiles","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    inv=json.loads((a.inventory/"manifest.json").read_text())
    prof=json.loads((a.profiles/"manifest.json").read_text())
    require(inv["upstream_commit"]==prof["upstream_commit"]==UPSTREAM and inv["catalog_sha256"]==prof["catalog_sha256"]==BASELINE,"source identity")
    require(file_sha(a.inventory/"manifest.json")==prof["inventory_manifest_sha256"],"inventory identity")
    for n,d in prof["files"].items():require(file_sha(a.profiles/n)==d,"profile digest")
    links=json.loads((a.profiles/"room-npc-links.json").read_text())
    linkmap={r["room_source"]:r for r in links}
    require(len(linkmap)==426 and prof["summary"]["distinct_normal_npc_candidates"]==417,"room links")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"pinned upstream")
    with tempfile.TemporaryDirectory() as td:
        db=prepare_database(Path(td));require(file_sha(db)==BASELINE,"catalog digest")
        with closing(Catalog(db).connect()) as con:
            ids={r[0]:r[1] for r in con.execute("SELECT item_id,base_kind FROM item_metadata")}
    require(len(ids)==11178,"item domain")
    fields={};roomrows=[];instances=[];packed=[];packed_noninteger=[];root_tests=collections.Counter();shapes=collections.Counter()
    def codec(v):
        require(type(v) is int and -(1<<63)<=v<(1<<64),"packed integer range")
        bits=v&((1<<64)-1)
        raw=bits.to_bytes(8,"little")
        ident,f2,f3,free=struct.unpack("<HBBI",raw)
        require(struct.pack("<HBBI",ident,f2,f3,free)==raw,"codec roundtrip")
        return {"raw_value":v,"raw_hex_le":raw.hex(),"item_id_candidate":ident,"flag2_raw":f2,"flag3_raw":f3,"free_param_raw":free,"catalog_kind":ids.get(ident),"catalog_match":ident in ids,"semantic_status":"packed_item_record_candidate"}
    def walk(v,path,concrete,room):
        f=fields.setdefault(path,{"types":collections.Counter(),"rooms":set(),"values":collections.Counter(),"lengths":collections.Counter()})
        f["rooms"].add(room);f["types"][type(v).__name__]+=1
        if isinstance(v,dict):
            for k,x in v.items():walk(x,path+"/"+k,concrete+"/"+k,room)
        elif isinstance(v,list):
            f["lengths"][len(v)]+=1
            for i,x in enumerate(v):walk(x,path+"/*",concrete+"/"+str(i),room)
        else:
            f["values"][json.dumps(v,ensure_ascii=False)]+=1
            if path.endswith("/5bc12308"):
                if type(v) is int:
                    packed.append({"room_source":room,"field_path":concrete,"normalized_path":path,**codec(v)})
                else:
                    packed_noninteger.append({"room_source":room,"field_path":concrete,"normalized_path":path,"value":v,"value_type":type(v).__name__})
    for r in inv["room_sources"]:
        if r["path_evidence"]!="exact_param_npcroom_path":continue
        rel=PurePosixPath(r["json_path"]);require(rel.as_posix()==f"rooms/{r['byml_sha256']}.json","JSON path")
        raw=(a.inventory/rel).read_bytes();require(sha(raw)==r["json_sha256"],"source digest")
        doc=json.loads(raw)["root"];require(isinstance(doc,dict) and len(doc)==1,"room root shape")
        key,body=next(iter(doc.items()));require(isinstance(body,dict),"room body")
        stem=r["room_stem"];room=r["path"]+"::"+r["member"];link=linkmap[room]
        variants={"stem":stem,"upper":stem.upper(),"lower":stem.lower(),"NpcNml":"NpcNml"+stem[:1].upper()+stem[1:]}
        hits=[k for k,v in variants.items() if f"{zlib.crc32(v.encode())&0xffffffff:08x}"==key.lower()]
        for h in hits:root_tests[h]+=1
        shapes[tuple(sorted(body))]+=1
        arr=body.get("b3a97a50")
        require(isinstance(arr,list),"placement array candidate")
        entries=[("furniture",i,x) for i,x in enumerate(arr)]+[("diy_workbench",0,body["3b0c4ece"]),("kitchen",0,body["96be42d5"])]
        for role,i,x in entries:
            require(isinstance(x,dict) and {"42ea11db","d1541039","e8e3d950","ec86704a"}<=set(x),"instance shape")
            ir=x["d1541039"];require(isinstance(ir,dict) and "5bc12308" in ir,"packed item candidate")
            instances.append({"room_source":room,"role":role,"index":i,"fields_raw":x,"item_record_candidate":codec(ir["5bc12308"]),"coordinate_a_raw":x["42ea11db"],"coordinate_b_raw":x["e8e3d950"],"attribute_raw":x["ec86704a"],"transform_semantics_verified":False})
        walk(body,"$/<room>","$/"+key,room)
        roomrows.append({"room_source":room,"stem":stem,"root_key":key,"crc32_candidates":hits,"npc_candidates":link["candidates"],"instance_count":len(entries),"furniture_count":len(arr),"runtime_binding_verified":False})
    # The inventory counts keys independently of value type; compare every key to the
    # accepted source count, then partition integers and other values without coercion.
    expected_keys=sum(r["key_counts"].get("5bc12308",0) for r in inv["room_sources"] if r["path_evidence"]=="exact_param_npcroom_path")
    expected_records=sum(r["key_counts"].get("d1541039",0) for r in inv["room_sources"] if r["path_evidence"]=="exact_param_npcroom_path")
    print("ROOM_INSTANCE_ACCOUNTING",json.dumps({"rooms":len(roomrows),"instances":len(instances),"integer_values":len(packed),"noninteger_values":len(packed_noninteger),"source_keys":expected_keys,"source_records":expected_records}),flush=True)
    require(len(roomrows)==426 and len(instances)==expected_records==6961,"original placement occurrence accounting")
    role_counts=collections.Counter(r["role"] for r in instances)
    require(role_counts=={"furniture":6109,"diy_workbench":426,"kitchen":426},"placement role partition")
    require(len(packed)+len(packed_noninteger)==expected_keys==8239,"original packed key accounting")
    profiles=[{"path":k,"room_count":len(f["rooms"]),"types":dict(f["types"]),"array_lengths":dict(f["lengths"]),"distinct_scalar_values":len(f["values"]),"common_scalar_values":f["values"].most_common(16),"semantic_status":"unresolved"} for k,f in sorted(fields.items())]
    def write(n,o):(out/n).write_text(json.dumps(o,ensure_ascii=False,indent=2,allow_nan=False)+"\n","utf-8")
    write("normalized-field-profiles.json",profiles);write("rooms.json",roomrows);write("placement-record-candidates.json",instances);write("packed-item-candidates.json",packed);write("packed-noninteger-values.json",packed_noninteger)
    roles=collections.defaultdict(collections.Counter)
    for r in packed:roles[r["normalized_path"]]["matches" if r["catalog_match"] else "unmatched"]+=1
    summary={"rooms":len(roomrows),"normalized_paths":len(profiles),"room_body_shapes":len(shapes),"instance_records":len(instances),"instance_role_counts":dict(role_counts),"packed_values":len(packed),"packed_noninteger_values":len(packed_noninteger),"packed_key_occurrences":expected_keys,"packed_catalog_matches":sum(r["catalog_match"] for r in packed),"instance_catalog_matches":sum(r["item_record_candidate"]["catalog_match"] for r in instances),"root_crc32_matches":dict(root_tests),"unmatched_room_stems":[r["stem"] for r in roomrows if not r["npc_candidates"]]}
    files={n:file_sha(out/n) for n in ("normalized-field-profiles.json","rooms.json","placement-record-candidates.json","packed-item-candidates.json","packed-noninteger-values.json")}
    write("manifest.json",{"schema":"acnh-studio-room-instance-evidence-v1","upstream_commit":UPSTREAM,"catalog_sha256":BASELINE,"summary":summary,"files":files,"inventory_manifest_sha256":file_sha(a.inventory/"manifest.json"),"profile_manifest_sha256":file_sha(a.profiles/"manifest.json"),"packed_binding_verified":False,"transform_semantics_verified":False,"runtime_binding_verified":False})
    print("ROOM_INSTANCE_EVIDENCE",json.dumps(summary),flush=True)
    print("ROOM_PACKED_ROLE_COUNTS",json.dumps({k:dict(v) for k,v in roles.items()}),flush=True)
    print("ROOM_COMMON_FIELD_PROFILES",json.dumps(profiles[:70]),flush=True)
if __name__=="__main__":main()
