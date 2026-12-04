#!/usr/bin/env python3
"""Join RoomLayoutCore to pinned original ItemParam/ItemSize bytes.
Size configuration is not a proved rotated ground footprint."""
import argparse,collections,csv,io,json,sqlite3,struct,subprocess,zlib
from pathlib import Path
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import require
NCA="e10617820db06889e1638499478da0de_NCA/1/Bcsv/"
CSV="UnPack/1/Bcsv/"
def main():
 p=argparse.ArgumentParser()
 for k in ("layout","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
 a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
 m=json.loads((a.layout/"manifest.json").read_text())
 require(m["schema"]=="acnh-studio-room-layout-core-v1" and m["upstream_commit"]==UPSTREAM,"layout provenance")
 for n,d in m["files"].items():require(sha((a.layout/n).read_bytes())==d,"layout digest")
 def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
 require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream")
 sources={}
 def fetch(path):
    b=git("show",UPSTREAM+":"+path);h=git("rev-parse",UPSTREAM+":"+path).decode().strip()
    require(blob_sha(b)==h,"git blob identity");sources[path]={"git_blob":h,"sha256":sha(b)};return b
 def table(n):
    rows=list(csv.DictReader(io.StringIO(fetch(CSV+n+".csv").decode("utf-8-sig"))));raw=fetch(NCA+n+".bcsv")
    count,stride=struct.unpack_from("<II",raw);ncols=struct.unpack_from("<H",raw,8)[0]
    off=0x1c+8*ncols;fields=dict(struct.iter_unpack("<II",raw[0x1c:off]))
    require(count==len(rows) and off+count*stride<=len(raw),"BCSV geometry")
    for i,r in enumerate(rows):
        require(int(r["_row_index"])==i and int(r["_row_offset_raw"])==off+i*stride,"CSV row location")
    return rows,raw,fields,stride
 size,sraw,sfields,ss=table("ItemSize");items,iraw,ifields,ist=table("ItemParam")
 require(len(size)==28 and ss==80 and len(items)==11178 and ist==548,"source dimensions")
 require(sha(iraw)=="9f31230158ab9ace881fe6e5c64579e206f5318646d8d77d8ac7c197abed3609","original ItemParam hash")
 for h,o in [(0x16B8F524,14),(0xBCB13DAF,15)]:require(sfields[h]==o,"size field offset")
 for h,o in [(0x54706054,280),(0xE06FB090,200),(0x5270EB75,112),(0x510F21DC,188)]:require(ifields[h]==o,"item field offset")
 sizes={}
 for r in size:
    o=int(r["_row_offset_raw"]);d=sraw[o:o+ss];label=r["hash_87BF00E8"]
    require(label.encode()+b"\0" in d,"original size label")
    w,z=int(r["hash_16B8F524"]),int(r["hash_BCB13DAF"])
    require(d[14]==w and d[15]==z and w>0 and z>0,"size bytes")
    h=zlib.crc32(label.encode())&0xffffffff;require(h not in sizes,"size hash collision")
    sizes[h]={"size_label":label,"size_hash":h,"size_row":int(r["_row_index"]),"half_cells_x":w,"half_cells_z":z,"size_domain":"wall" if label.endswith("_Wall") else "rug" if label.endswith("_Rug") else "pillar" if label.endswith("_Pillar") else "ordinary_size","size_row_sha256":sha(d)}
 byid={}
 for r in items:
    o=int(r["_row_offset_raw"]);d=iraw[o:o+ist];i=int(r["hash_54706054"]);h=int(r["hash_E06FB090"]);k=int(r["hash_5270EB75"]);place=int(r["hash_510F21DC"])
    require(struct.unpack_from("<H",d,280)[0]==i and struct.unpack_from("<I",d,200)[0]==h and struct.unpack_from("<I",d,112)[0]==k and struct.unpack_from("<I",d,188)[0]==place,"item source bytes")
    require(i not in byid,"duplicate item")
    byid[i]={"item_id":i,"item_kind_hash":k,"priority_place_hash":place,"size_reference_hash":h,"size":sizes.get(h),"itemparam_row_sha256":sha(d)}
 result=[];counts=collections.Counter();flags=collections.Counter();layers=collections.defaultdict(collections.Counter)
 with sqlite3.connect(a.layout/"RoomLayoutCore.v1.sqlite3") as db:
    db.row_factory=sqlite3.Row
    require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","layout integrity")
    for r in db.execute("SELECT * FROM placements ORDER BY stem,role,ordinal"):
        q=byid[r["item_id"]];s=q["size"];counts[r["role"]+":"+("missing_size_reference" if s is None else s["size_domain"])]+=1
        flags[(r["flag2"],r["flag3"])]+=1
        layers[r["layer"]][r["catalog_kind"] or "unknown"]+=1
        result.append({"stem":r["stem"],"role":r["role"],"ordinal":r["ordinal"],"unit_x":r["unit_x"],"unit_z":r["unit_z"],"layer":r["layer"],"catalog_kind":r["catalog_kind"],"flag2":r["flag2"],"flag3":r["flag3"],"free_param":r["free_param"],"raw_hex_le":r["raw_hex_le"],**q,"rotation_verified":False,"ground_footprint_verified":False})
 require(len(result)==6961,"placement count")
 def write(n,v):(out/n).write_text(json.dumps(v,ensure_ascii=False,indent=2)+"\n","utf-8")
 write("item-size-configurations.json",list(sizes.values()));write("room-placement-size-evidence.json",result)
 summary={"original_item_rows":len(byid),"size_configurations":len(sizes),"all_items_with_size_reference":sum(r["size"] is not None for r in byid.values()),"room_placement_records":len(result),"room_records_with_size":sum(r["size"] is not None for r in result),"furniture_records_with_size":sum(r["role"]=="furniture" and r["size"] is not None for r in result),"role_size_domains":dict(counts),"flag_pair_counts":[[f2,f3,n] for (f2,f3),n in flags.most_common()],"layer_kind_counts":{str(k):dict(v) for k,v in layers.items()}}
 write("manifest.json",{"schema":"acnh-studio-room-size-evidence-v1","upstream_commit":UPSTREAM,"layout_manifest_sha256":sha((a.layout/"manifest.json").read_bytes()),"sources":sources,"summary":summary,"files":{n:sha((out/n).read_bytes()) for n in ("item-size-configurations.json","room-placement-size-evidence.json")},"rotation_verified":False,"ground_footprint_verified":False,"world_transform_verified":False,"runtime_binding_verified":False})
 print("ROOM_SIZE_EVIDENCE",json.dumps(summary,ensure_ascii=False),flush=True)
if __name__=="__main__":main()
