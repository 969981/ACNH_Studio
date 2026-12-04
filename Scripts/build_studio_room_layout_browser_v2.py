#!/usr/bin/env python3
"""Build RoomLayout browser V2, with size candidates separate from raw room coordinates."""
import argparse,collections,json,subprocess
from pathlib import Path
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import require
SOURCES={
"derived/3.0.3/ghidra12.2/c/e9/0153e900.c":("ffb10b9f40a7eab37976318cbb1914b8c98e7b53",["(param_4 - 2U & 0xff) < 4","FUN_0153ecc4","(float)iVar9 * 5.0"]),
"derived/3.0.3/ghidra12.2/c/ec/0153ecc4.c":("8cdc9238ad6e5717060c7c3cb10db3846d964411",["param_2 - 2U < 4","* 5.0","40.0","-0.01"]),
"derived/3.0.3/ghidra12.2/c/05/01500520.c":("a6c500f4077cc3d8c575810d84a789d4b9f96b5f",["FUN_01afb7fc","FUN_01ae7550","case 6:"])}
def main():
 p=argparse.ArgumentParser()
 for k in ("browser","rotation","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 def verified(root,schema):
    m=json.loads((root/"manifest.json").read_text())
    require(m["schema"]==schema,"manifest schema")
    for n,d in m["files"].items():require(sha((root/n).read_bytes())==d,"input digest")
    return m
 bm=verified(a.browser,"acnh-studio-room-browser-v1");rm=verified(a.rotation,"acnh-studio-room-rotation-evidence-v1")
 require(rm["upstream_commit"]==UPSTREAM,"rotation provenance")
 def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
 require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"source identity")
 sources={}
 for path,(blob,needles) in SOURCES.items():
    raw=git("show",UPSTREAM+":"+path)
    require(blob_sha(raw)==blob and all(s in raw.decode() for s in needles),"native spatial function evidence")
    sources[path]={"git_blob":blob,"sha256":sha(raw)}
 rooms=json.loads((a.browser/"room-browser-data.json").read_text())
 rr=json.loads((a.rotation/"room-rotation-evidence.json").read_text())
 idx={(r["stem"],r["role"],r["ordinal"]):r for r in rr};require(len(idx)==len(rr)==6961,"unique rotation join")
 counts=collections.Counter();layers=collections.defaultdict(collections.Counter);seen=set()
 for room in rooms:
    for r in room["placements"]:
        key=(room["stem"],r["role"],r["ordinal"]);q=idx[key];require(key not in seen,"duplicate browser record");seen.add(key)
        require((r["item_id"],r["x"],r["z"],r["layer"],r["raw_hex_le"])==(q["item_id"],q["unit_x"],q["unit_z"],q["layer"],q["raw_hex_le"]),"placement identity")
        r.update(space_class=q["space_class"],size=q["size"],selector=q["rotation_selector"],extent_candidates=q["extent_candidates"],marker_excluded=q["excluded_by_native_room_list_consumer"],flag2_bit3=q["flag2_bit3"])
        counts[r["space_class"]]+=1;layers[r["layer"]][r["space_class"]]+=1
 require(len(rooms)==426 and len(seen)==6961 and counts=={"facility_reference":852,"room_marker":838,"ordinary_size":4556,"wall_size":549,"rug_size":166},"all records and classes")
 payload=json.dumps(rooms,ensure_ascii=False,separators=(",",":"),allow_nan=False)
 safe=payload.replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
 template=Path(__file__).with_name("studio_room_layout_browser_v2.html").read_text("utf-8")
 require(template.count("__ROOM_DATA__")==1,"template marker")
 (out/"index.html").write_text(template.replace("__ROOM_DATA__",safe),"utf-8")
 (out/"room-browser-v2-data.json").write_text(payload+"\n","utf-8")
 summary={"rooms":426,"placements":6961,"space_classes":dict(counts),"layer_space_counts":{str(k):dict(v) for k,v in sorted(layers.items())},"wall_size_in_layers_2_5":sum(layers[i]["wall_size"] for i in range(2,6)),"rug_layer6":layers[6]["rug_size"]}
 spatial={"wall_type_domain":[2,3,4,5],"native_wall_scale":5,"native_wall_origin_y":40,"native_wall_edge_epsilon":0.01,"layer_to_wall_type_verified":False,"room_bounds_verified":False,"world_transform_verified":False,"support_height_verified":False}
 (out/"manifest.json").write_text(json.dumps({"schema":"acnh-studio-room-browser-v2","summary":summary,"sources":sources,"spatial_function_evidence":spatial,"browser_manifest_sha256":sha((a.browser/"manifest.json").read_bytes()),"rotation_manifest_sha256":sha((a.rotation/"manifest.json").read_bytes()),"ground_footprint_verified":False,"rotation_angle_verified":False,"runtime_binding_verified":False,"files":{n:sha((out/n).read_bytes()) for n in ("index.html","room-browser-v2-data.json")}},ensure_ascii=False,indent=2)+"\n","utf-8")
 print("ROOM_BROWSER_V2",json.dumps(summary),flush=True)
if __name__=="__main__":main()
