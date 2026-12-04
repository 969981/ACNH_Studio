#!/usr/bin/env python3
"""Recover original room field names from pinned constructor strings and typed CRC32.
Do not infer world coordinates, layer heights, rotation bits or live binding."""
import argparse,collections,json,re,struct,subprocess,zlib
from pathlib import Path
from audit_npc_outfit_model_inventory import UPSTREAM
from audit_studio_structure_resources import sha,blob_sha
from build_static_preview_evidence import require

CTOR=("derived/3.0.3/ghidra12.2/c/2c/00b62c50.c","07b3f2591b97733aefbbdd95b1f943d8810bade0")
ENTRY=("derived/3.0.3/ghidra12.2/c/38/00b63860.c","cd88ca897130e216aa01705af6951d0f4a9999ca")
CONSUMER=("derived/3.0.3/ghidra12.2/c/27/02202780.c","697275b5342b959b135d725c0b59f12636f09e0e")
ROOM={
 "b3a97a50":"mFtrList[]","3503db35":"mWall","bc0eb310":"mFloor","cf194774":"mMusic",
 "e954c311":"mFloorRotate.u8","3b0c4ece":"mDIYWorkbench","ed83df67":"mDIYRangeLUX.u8",
 "478a17ec":"mDIYRangeLUZ.u8","f2925a13":"mDIYRangeWidth.u8","3f811252":"mDIYRangeHeight.u8",
 "96be42d5":"mKitchen","8549484e":"mCookingRangeLUX.u8","2f4080c5":"mCookingRangeLUZ.u8",
 "d8bfabd5":"mCookingRangeWidth.u8","4dac5826":"mCookingRangeHeight.u8","9cefe26e":"mLifePoint.f32","9f1d28c5":"mHobbyPoint.f32"}
ENTRY_FIELDS={"d1541039":"mItemSaveParam","5bc12308":"mItemNameParam.u64","e8e3d950":"mUnitX.u8","42ea11db":"mUnitZ.u8","ec86704a":"mLayer.u8"}
def main():
 p=argparse.ArgumentParser()
 for k in ("inventory","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
 require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"pinned source")
 sources={}
 for path,blob in (CTOR,ENTRY,CONSUMER):
    raw=git("show",UPSTREAM+":"+path);require(blob_sha(raw)==blob,"native decomp blob")
    sources[path]={"git_blob":blob,"sha256":sha(raw),"text":raw.decode()}
 mapping=[]
 for table,source in ((ROOM,CTOR),(ENTRY_FIELDS,ENTRY)):
    for h,name in table.items():
        base=re.sub(r"(?:\[\]|\.(?:u8|u64|f32))$","",name)
        require('"'+base+'"' in sources[source[0]]["text"],"native name evidence")
        require(f"{zlib.crc32(name.encode())&0xffffffff:08x}"==h,"typed CRC32")
        mapping.append({"hash":h,"typed_name":name,"native_constructor":source[0],"source_blob":source[1]})
 consumer=sources[CONSUMER[0]]["text"]
 for literal in ("Param/NpcRoom/%s.byml","FUN_00b62c50","(short)uVar9","uVar9 >> 0x10","uVar9 >> 0x18","uVar9 >> 0x20"):
    require(literal in consumer,"8-byte consumer evidence "+literal)
 inv=json.loads((a.inventory/"manifest.json").read_text())
 require(inv["upstream_commit"]==UPSTREAM,"inventory source")
 exact=[r for r in inv["room_sources"] if r["path_evidence"]=="exact_param_npcroom_path"]
 require(len(exact)==426,"room count")
 results=[];checks=collections.Counter();unknown=collections.Counter();types=collections.defaultdict(collections.Counter);surfaces=collections.defaultdict(collections.Counter)
 def validate_u8(x):
    require(type(x) is int and 0<=x<=255,"u8 value")
 for r in exact:
    raw=(a.inventory/r["json_path"]).read_bytes();require(sha(raw)==r["json_sha256"],"room JSON digest")
    doc=json.loads(raw)["root"];require(len(doc)==1,"room root")
    body=next(iter(doc.values()));require(isinstance(body,dict),"room body")
    row={"stem":r["room_stem"],"byml_sha256":r["byml_sha256"],"named_fields":{},"unknown_fields":{}}
    for key,val in body.items():
        name=ROOM.get(key)
        if name is None:unknown[key]+=1;row["unknown_fields"][key]=val;continue
        checks[key]+=1;types[name][type(val).__name__]+=1
        if name.endswith(".u8"):validate_u8(val)
        if name.endswith(".f32"):require(type(val) in (int,float),"numeric point")
        if name in ("mWall","mFloor","mMusic"):
            require(isinstance(val,dict),"surface item structure")
            v=val.get("5bc12308");surfaces[name][type(v).__name__]+=1
        if key!="b3a97a50":row["named_fields"][name]=val
    arr=body["b3a97a50"];require(isinstance(arr,list),"furniture list")
    named=[]
    entries=[("furniture",i,x) for i,x in enumerate(arr)]+[("diy_workbench",0,body["3b0c4ece"]),("kitchen",0,body["96be42d5"])]
    for role,i,entry in entries:
        obj={"role":role,"index":i}
        for k,n in ENTRY_FIELDS.items():
            if k=="5bc12308":continue
            require(k in entry,"entry field "+k)
            val=entry[k];checks[k]+=1;types[n][type(val).__name__]+=1
            if n.endswith(".u8"):validate_u8(val)
            if k=="d1541039":
                require(isinstance(val,dict) and "5bc12308" in val,"nested item name")
                v=val["5bc12308"];require(type(v) is int and -(1<<63)<=v<(1<<64),"packed integer")
                checks["5bc12308"]+=1
                types["mItemNameParam.u64"][type(v).__name__]+=1
                b=(v%2**64).to_bytes(8,"little");i,f2,f3,free=struct.unpack("<HBBI",b)
                require(struct.pack("<HBBI",i,f2,f3,free)==b,"packed roundtrip")
                obj["packed_item_candidate"]={"value":v,"item_id":i,"flag2":f2,"flag3":f3,"free_param":free}
            obj[n]=val
        obj["unknown_fields"]={k:v for k,v in entry.items() if k not in ENTRY_FIELDS}
        named.append(obj)
    row["furniture"]=[x for x in named if x["role"]=="furniture"];row["facilities"]=[x for x in named if x["role"]!="furniture"];row["transform_runtime_verified"]=False;results.append(row)
 require(len(results)==426 and sum(len(r["furniture"]) for r in results)==6109 and sum(len(r["facilities"]) for r in results)==852,"native record partition")
 require(all({x["role"] for x in r["facilities"]}=={"diy_workbench","kitchen"} for r in results),"native facility roles")
 require(all(checks[k]==426 for k in ROOM),"native room field count")
 require(all(checks[k]==6961 for k in ENTRY_FIELDS),"native furniture field count")
 def write(n,obj):(out/n).write_text(json.dumps(obj,indent=2,ensure_ascii=False,allow_nan=False)+"\n","utf-8")
 write("room-native-field-dictionary.json",mapping);write("named-room-records.json",results)
 summary={"rooms":426,"furniture_records":6109,"facility_records":852,"placement_records":6961,"native_typed_crc_names":len(mapping),"unknown_top_level_keys":dict(unknown),"surface_value_types":{k:dict(v) for k,v in surfaces.items()},"field_checks":dict(checks)}
 write("manifest.json",{"schema":"acnh-studio-room-native-field-evidence-v1","upstream_commit":UPSTREAM,"summary":summary,"sources":{k:{n:v for n,v in s.items() if n!="text"} for k,s in sources.items()},"types":{k:dict(v) for k,v in types.items()},"files":{n:sha((out/n).read_bytes()) for n in ("room-native-field-dictionary.json","named-room-records.json")},"world_transform_verified":False,"runtime_binding_verified":False})
 print("ROOM_NATIVE_FIELD_EVIDENCE",json.dumps(summary),flush=True)
if __name__=="__main__":main()
