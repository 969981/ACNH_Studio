#!/usr/bin/env python3
"""Export lossless raw-coordinate room browser. No physical room bounds or footprint claims."""
import argparse,collections,json,sqlite3,subprocess,tempfile
from pathlib import Path
from contextlib import closing
from audit_studio_structure_resources import sha,blob_sha
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from catalog_api import Catalog,prepare_database,sha as file_sha

def main():
    p=argparse.ArgumentParser()
    for k in ("layout","upstream","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    m=json.loads((a.layout/"manifest.json").read_text())
    require(m["schema"]=="acnh-studio-room-layout-core-v1" and m["upstream_commit"]==UPSTREAM,"layout provenance")
    for n,d in m["files"].items():require(file_sha(a.layout/n)==d,"layout file digest")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"native source")
    path="derived/3.0.3/ghidra12.2/c/df/021fdf60.c";raw=git("show",UPSTREAM+":"+path)
    require(blob_sha(raw)=="0817cb3aab7fa89b156623d35d2038673cbb9535","room selector blob")
    src=raw.decode()
    for s in ["ImmQ_1_","ImmQ_2","ImmQ_3","Apple","Cherry","Orange","Peach","Pear","HouseReset"]:require('"'+s+'"' in src,"selector literal")
    specials={"ImmQ_1_"+x for x in ("Apple","Cherry","Orange","Peach","Pear")}|{"ImmQ_2","ImmQ_3"}
    with tempfile.TemporaryDirectory() as td:
        db=prepare_database(Path(td));require(file_sha(db)==BASELINE,"catalog source")
        with closing(Catalog(db).connect()) as con:
            # Item catalog labels are optional, but original IDs and kinds are mandatory.
            kinds={r[0]:r[1] for r in con.execute("SELECT item_id,base_kind FROM item_metadata")}
            cols={r[1] for r in con.execute("PRAGMA table_info(item_name)")}
            labels={}
            if {"item_id","locale","name"}<=cols:
                labels={r[0]:r[1] for r in con.execute("SELECT item_id,name FROM item_name WHERE locale='CNzh'")}
    require(len(kinds)==11178,"catalog domain")
    data=[];roles=collections.Counter();coordinates=collections.Counter();special_counts=collections.Counter()
    with sqlite3.connect((a.layout/"RoomLayoutCore.v1.sqlite3").resolve().as_uri()+"?mode=ro",uri=True) as db:
        db.row_factory=sqlite3.Row
        require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok","layout integrity")
        for r in db.execute("SELECT * FROM rooms ORDER BY stem"):
            stem=r["stem"];status="normal_npc_name_candidate" if r["npc_res_name"] else "native_ImmQ_selector_literal" if stem in specials else "unresolved_special_stem"
            special_counts[status]+=1
            placements=[];surfaces=[]
            for q in db.execute("SELECT * FROM placements WHERE stem=? ORDER BY role,ordinal",(stem,)):
                require(q["item_id"] in kinds,"item catalog identity")
                roles[q["role"]]+=1;coordinates[(q["unit_x"],q["unit_z"],q["layer"])]+=1
                placements.append({"role":q["role"],"ordinal":q["ordinal"],"x":q["unit_x"],"z":q["unit_z"],"layer":q["layer"],"item_id":q["item_id"],"name":labels.get(q["item_id"]),"kind":kinds[q["item_id"]],"raw_decimal":q["raw_decimal"],"raw_hex_le":q["raw_hex_le"],"flag2":q["flag2"],"flag3":q["flag3"],"free_param":q["free_param"]})
            for q in db.execute("SELECT * FROM surfaces WHERE stem=? ORDER BY role",(stem,)):
                require(q["item_id"] in kinds,"surface catalog identity")
                surfaces.append({"role":q["role"],"item_id":q["item_id"],"name":labels.get(q["item_id"]),"kind":kinds[q["item_id"]],"raw_decimal":q["raw_decimal"],"raw_hex_le":q["raw_hex_le"]})
            require(len(surfaces)==3,"room surface roles")
            data.append({"stem":stem,"npc_res_name":r["npc_res_name"],"identity_status":status,"byml_sha256":r["byml_sha256"],"placements":placements,"surfaces":surfaces})
    require(len(data)==426 and roles=={"furniture":6109,"diy_workbench":426,"kitchen":426},"room record partition")
    require(special_counts=={"normal_npc_name_candidate":417,"native_ImmQ_selector_literal":7,"unresolved_special_stem":2},"special source partition")
    payload=json.dumps(data,ensure_ascii=False,separators=(",",":"),allow_nan=False)
    (out/"room-browser-data.json").write_text(payload+"\n","utf-8")
    # Escape embedded JSON to prevent script-closing markup in any label.
    safe=payload.replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    template=Path(__file__).with_name("studio_room_layout_browser.html").read_text("utf-8")
    require(template.count("__ROOM_DATA__")==1,"browser template marker")
    (out/"index.html").write_text(template.replace("__ROOM_DATA__",safe),"utf-8")
    summary={"rooms":426,"placement_records":6961,"surface_records":1278,"identity_status":dict(special_counts),"localized_item_labels":len(labels),"raw_x_range":[min(x for x,z,l in coordinates),max(x for x,z,l in coordinates)],"raw_z_range":[min(z for x,z,l in coordinates),max(z for x,z,l in coordinates)],"layers":sorted({l for x,z,l in coordinates})}
    manifest={"schema":"acnh-studio-room-browser-v1","summary":summary,"layout_manifest_sha256":file_sha(a.layout/"manifest.json"),"selector_source":{"path":path,"git_blob":blob_sha(raw),"sha256":sha(raw)},"files":{n:file_sha(out/n) for n in ("index.html","room-browser-data.json")},"world_transform_verified":False,"footprint_verified":False,"rotation_verified":False,"runtime_binding_verified":False}
    (out/"manifest.json").write_text(json.dumps(manifest,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("ROOM_LAYOUT_BROWSER",json.dumps(summary),flush=True)
if __name__=="__main__":main()
