#!/usr/bin/env python3
"""Room rotation selector replay from pinned native decompilation and original ItemKind.
A selector is not a rendered world-space angle; layer semantics remain static evidence."""
import argparse,collections,csv,io,json,struct,subprocess,zlib
from pathlib import Path
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import require
NCA="e10617820db06889e1638499478da0de_NCA/1/Bcsv/"
SOURCES={
 "derived/3.0.3/ghidra12.2/c/98/01ae98d0.c":("f4984d56a7d663002ddac9b3be25a4de22f67d54",["return *(byte *)(param_1 + 10) & 3;","piVar12[-1] != -0x6f43f7ab","if (*(char *)((ulong)uVar6 + (long)puVar7) == '\\0')"]),
 "derived/3.0.3/ghidra12.2/c/fb/027cfb40.c":("15802dea782cc107fb8328b30e6a052275a39d26",["FUN_00b62c50","FUN_01ae98d0(&local_180)","if (uVar15 != 0xb6)","*(undefined1 *)((long)puVar24 + 10) = uVar9;"]),
 "derived/3.0.3/ghidra12.2/c/b7/01afb7fc.c":("13e5664fd9182271290dec3f38d5c7fee81ec72d",["FUN_01afb8e8(param_1)","if (iVar3 != 1)","param_3 & 0x80000001"]),
 "derived/3.0.3/ghidra12.2/c/b8/01afb8e8.c":("7282e0a0bf2b7ffb69f2d110869d87e7841ad10f",["FUN_01ae7a70(param_1)","return *(byte *)(param_1 + 10) >> 3 & 1;","FUN_01ae7550(param_1)"]),
}
def main():
 p=argparse.ArgumentParser()
 for k in ("sizes","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 m=json.loads((a.sizes/"manifest.json").read_text())
 require(m["schema"]=="acnh-studio-room-size-evidence-v1" and m["upstream_commit"]==UPSTREAM,"source manifest")
 for n,d in m["files"].items():require(sha((a.sizes/n).read_bytes())==d,"size evidence digest")
 def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
 require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
 evidence={}
 def fetch(path):
    b=git("show",UPSTREAM+":"+path);h=git("rev-parse",UPSTREAM+":"+path).decode().strip()
    require(blob_sha(b)==h,"source blob");evidence[path]={"git_blob":h,"sha256":sha(b)};return b
 for path,(blob,needles) in SOURCES.items():
    b=fetch(path);require(blob_sha(b)==blob and all(s in b.decode() for s in needles),"native function evidence "+path)
 require((-0x6f43f7ab)&0xffffffff==0x90bc0855,"native ItemKind gate hash")
 raw=fetch(NCA+"ItemKind.bcsv")
 csvrows=list(csv.DictReader(io.StringIO(fetch("UnPack/1/Bcsv/ItemKind.csv").decode("utf-8-sig"))))
 n,stride=struct.unpack_from("<II",raw);nc=struct.unpack_from("<H",raw,8)[0];start=0x1c+nc*8
 fields=dict(struct.iter_unpack("<II",raw[0x1c:start]))
 require(n==len(csvrows)==189 and stride==152,"kind table shape")
 require(fields[0x90bc0855]==36 and fields[0xd223f25c]==42,"native kind gate offsets")
 kinds={}
 for i,r in enumerate(csvrows):
    o=start+i*stride;d=raw[o:o+stride];name=r["hash_87BF00E8"];h=zlib.crc32(name.encode())&0xffffffff
    require(int(r["_row_index"])==i and int(r["_row_offset_raw"])==o and d[53:85].split(b"\0",1)[0].decode("ascii")==name,"kind row identity")
    can,special=int(r["hash_90BC0855"]),int(r["hash_D223F25C"])
    require(d[36]==can and d[42]==special and can in (0,1) and special in (0,1) and h not in kinds,"kind gate evidence")
    kinds[h]={"kind_index":i,"kind_name":name,"rotation_gate":can,"special_flag":special,"row_sha256":sha(d)}
 require(kinds[zlib.crc32(b"NnpcRoomMarker")]["kind_index"]==0xb6,"native marker exclusion enum")
 data=json.loads((a.sizes/"room-placement-size-evidence.json").read_text());require(len(data)==6961,"room size records")
 output=[];counts=collections.Counter();selectors=collections.Counter();layers=collections.defaultdict(collections.Counter);raw_flags=collections.Counter()
 for r in data:
    k=kinds[r["item_kind_hash"]];f=r["flag2"];g=k["rotation_gate"];selector=(f&3) if g else 0
    require(0<=selector<=3,"selector domain")
    s=r["size"];require(s is not None,"size join")
    marker=k["kind_index"]==0xb6
    domain=s["size_domain"]
    role=r["role"]
    cls="facility_reference" if role!="furniture" else "room_marker" if marker else "wall_size" if domain=="wall" else "rug_size" if domain=="rug" else "ordinary_size" if domain=="ordinary_size" else "other_size"
    # Both candidate width/depth projections are retained. Rotation mode, origin and
    # actual physical occupancy must be independently resolved before world placement.
    w,z=s["half_cells_x"],s["half_cells_z"]
    extent={"unswapped_half_cells":[w,z],"parity_swapped_half_cells":[z,w] if selector%2 else [w,z]} if cls=="ordinary_size" else None
    output.append({**r,"native_kind":k,"rotation_selector":selector,"rotation_selector_status":"static_kind_gate_replay","flag2_low2":f&3,"flag2_bit3":(f>>3)&1,"space_class":cls,"excluded_by_native_room_list_consumer":marker,"extent_candidates":extent,"rotation_verified":False,"world_transform_verified":False,"ground_footprint_verified":False})
    counts[cls]+=1;selectors[(g,selector)]+=1;layers[r["layer"]][cls]+=1;raw_flags[(g,f,r["flag3"])]+=1
 require(len(output)==6961 and sum(counts.values())==6961,"record partition")
 # Native room-list consumer excludes kind 0xb6; facility reference rows are not
 # ordinary furniture list entries even if their kind is a marker.
 summary={"records":len(output),"kind_rows":len(kinds),"space_classes":dict(counts),"selector_gate_counts":[[g,s,n] for (g,s),n in sorted(selectors.items())],"layer_space_counts":{str(k):dict(v) for k,v in sorted(layers.items())},"raw_flag_gate_counts":[[g,f2,f3,n] for (g,f2,f3),n in sorted(raw_flags.items())],"marker_kind_records":sum(r["excluded_by_native_room_list_consumer"] for r in output),"ordinary_list_marker_records":sum(r["space_class"]=="room_marker" for r in output),"layer6_rugs":sum(r["layer"]==6 and r["space_class"]=="rug_size" for r in output),"native_selector_replay_records":len(output)}
 require(summary["layer6_rugs"]==166 and sum(r["layer"]==6 for r in output)==166,"layer 6 rug correspondence")
 def write(n,v):(out/n).write_text(json.dumps(v,ensure_ascii=False,indent=2)+"\n","utf-8")
 write("room-rotation-evidence.json",output);write("item-kind-gates.json",list(kinds.values()))
 write("manifest.json",{"schema":"acnh-studio-room-rotation-evidence-v1","upstream_commit":UPSTREAM,"sources":evidence,"size_manifest_sha256":sha((a.sizes/"manifest.json").read_bytes()),"summary":summary,"files":{n:sha((out/n).read_bytes()) for n in ("room-rotation-evidence.json","item-kind-gates.json")},"rotation_angle_verified":False,"world_transform_verified":False,"ground_footprint_verified":False,"runtime_binding_verified":False})
 print("ROOM_ROTATION_EVIDENCE",json.dumps(summary),flush=True)
if __name__=="__main__":main()
