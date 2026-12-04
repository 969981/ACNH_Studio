#!/usr/bin/env python3
"""RoomLayoutCore: static, lossless source-coordinate export, not a native scene renderer."""
import argparse,collections,csv,json,sqlite3,struct
from pathlib import Path
from audit_studio_structure_resources import sha
from build_static_preview_evidence import require

def load(root,name):
    return json.loads((root/name).read_text("utf-8"))
def dump(v):return json.dumps(v,ensure_ascii=False,separators=(",",":"),allow_nan=False)
def main():
    p=argparse.ArgumentParser()
    for k in ("native","instances","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    nm=load(a.native,"manifest.json");im=load(a.instances,"manifest.json")
    for root,m in ((a.native,nm),(a.instances,im)):
        for n,d in m["files"].items():require(sha((root/n).read_bytes())==d,"accepted evidence file digest")
    require(nm["upstream_commit"]==im["upstream_commit"],"same original source")
    native=load(a.native,"named-room-records.json");links=load(a.instances,"rooms.json")
    original=load(a.instances,"placement-record-candidates.json");packed=load(a.instances,"packed-item-candidates.json")
    require(len(native)==len(links)==426 and len(original)==6961 and len(packed)==8239,"input counts")
    link={r["stem"]:r for r in links};require(len(link)==426,"unique room stems")
    source={r["room_source"]:r["stem"] for r in links}
    candidate={(source[r["room_source"]],r["role"],r["index"]):r for r in original}
    require(len(candidate)==6961,"instance source identity")
    def packed_fields(v):
        require(type(v) is int and -(1<<63)<=v<(1<<64),"packed range")
        b=(v%2**64).to_bytes(8,"little");i,f2,f3,fp=struct.unpack("<HBBI",b)
        require(struct.pack("<HBBI",i,f2,f3,fp)==b,"roundtrip")
        return [str(v),b.hex(),i,f2,f3,fp]
    rooms=[];placements=[];surfaces=[]
    for r in sorted(native,key=lambda x:x["stem"]):
        stem=r["stem"];l=link[stem];n=r["named_fields"]
        require(len(l["npc_candidates"])<=1,"ambiguous NPC")
        rooms.append([stem,l["npc_candidates"][0] if l["npc_candidates"] else None,r["byml_sha256"],l["room_source"],n["mFloorRotate.u8"],n["mLifePoint.f32"],n["mHobbyPoint.f32"],len(r["furniture"]),dump(n),dump(r["unknown_fields"])])
        for kind,name in (("wall","mWall"),("floor","mFloor"),("music","mMusic")):
            v=n[name]["5bc12308"];surfaces.append([stem,kind,*packed_fields(v),dump(n[name])])
        for x in r["furniture"]+r["facilities"]:
            role=x["role"];idx=x["index"];c=candidate[(stem,role,idx)]
            v=x["mItemSaveParam"]["5bc12308"];pf=packed_fields(v)
            require(pf[1]==c["item_record_candidate"]["raw_hex_le"],"native/instance crosscheck")
            require(x["mUnitX.u8"]==c["coordinate_b_raw"] and x["mUnitZ.u8"]==c["coordinate_a_raw"] and x["mLayer.u8"]==c["attribute_raw"],"coordinate crosscheck")
            placements.append([stem,role,idx,x["mUnitX.u8"],x["mUnitZ.u8"],x["mLayer.u8"],*pf,c["item_record_candidate"]["catalog_kind"],int(c["item_record_candidate"]["catalog_match"]),dump(x["unknown_fields"])])
    require(len(rooms)==426 and len(placements)==6961 and len(surfaces)==1278,"layout role accounting")
    require(len(placements)+len(surfaces)==len(packed),"all packed records represented")
    require(collections.Counter(r[1] for r in placements)=={"furniture":6109,"diy_workbench":426,"kitchen":426},"placement roles")
    tables={
        "rooms":("stem,npc_res_name,byml_sha256,room_source,floor_rotate,life_point,hobby_point,furniture_count,named_fields_json,unknown_fields_json",rooms),
        "placements":("stem,role,ordinal,unit_x,unit_z,layer,raw_decimal,raw_hex_le,item_id,flag2,flag3,free_param,catalog_kind,catalog_match,unknown_fields_json",placements),
        "surfaces":("stem,role,raw_decimal,raw_hex_le,item_id,flag2,flag3,free_param,original_json",surfaces)}
    dbpath=out/"RoomLayoutCore.v1.sqlite3";require(not dbpath.exists(),"fresh export destination")
    db=sqlite3.connect(dbpath);db.execute("PRAGMA foreign_keys=ON")
    db.executescript("""
CREATE TABLE rooms(stem TEXT PRIMARY KEY,npc_res_name TEXT UNIQUE,byml_sha256 TEXT NOT NULL,room_source TEXT NOT NULL,floor_rotate INTEGER,life_point REAL,hobby_point REAL,furniture_count INTEGER,named_fields_json TEXT NOT NULL,unknown_fields_json TEXT NOT NULL);
CREATE TABLE placements(stem TEXT REFERENCES rooms(stem),role TEXT,ordinal INTEGER,unit_x INTEGER,unit_z INTEGER,layer INTEGER,raw_decimal TEXT NOT NULL,raw_hex_le TEXT NOT NULL,item_id INTEGER,flag2 INTEGER,flag3 INTEGER,free_param INTEGER,catalog_kind TEXT,catalog_match INTEGER,unknown_fields_json TEXT,PRIMARY KEY(stem,role,ordinal));
CREATE TABLE surfaces(stem TEXT REFERENCES rooms(stem),role TEXT,raw_decimal TEXT NOT NULL,raw_hex_le TEXT NOT NULL,item_id INTEGER,flag2 INTEGER,flag3 INTEGER,free_param INTEGER,original_json TEXT,PRIMARY KEY(stem,role));
CREATE INDEX placement_item ON placements(item_id);
CREATE INDEX placement_location ON placements(stem,unit_x,unit_z,layer);
""")
    j={}
    for name,(cols,rows) in tables.items():
        cols=cols.split(",")
        db.executemany("INSERT INTO "+name+" VALUES("+",".join("?" for _ in cols)+")",rows)
        with (out/(name+".csv")).open("w",encoding="utf-8-sig",newline="") as f:
            w=csv.writer(f);w.writerow(cols);w.writerows(rows)
        j[name]=[dict(zip(cols,r)) for r in rows]
    db.commit()
    require(db.execute("PRAGMA integrity_check").fetchone()[0]=="ok" and not db.execute("PRAGMA foreign_key_check").fetchall(),"database integrity")
    for name,(_,rows) in tables.items():require(db.execute("SELECT count(*) FROM "+name).fetchone()[0]==len(rows),"database count")
    require(db.execute("SELECT count(*) FROM rooms WHERE npc_res_name IS NOT NULL").fetchone()[0]==417,"NPC mapping count")
    for table in ("placements","surfaces"):
        for dec,h,i,f2,f3,fp in db.execute("SELECT raw_decimal,raw_hex_le,item_id,flag2,flag3,free_param FROM "+table):
            require(packed_fields(int(dec))==[dec,h,i,f2,f3,fp],"SQLite packed roundtrip")
    db.close()
    # Nested JSON copies retain raw data; 64-bit packed integer values in structured columns use strings.
    (out/"RoomLayoutCore.v1.json").write_text(dump(j)+"\n","utf-8")
    summary={"rooms":426,"npc_candidates":417,"furniture":6109,"facilities":852,"surface_records":1278,"packed_roundtrips":8239,"unmatched_room_stems":sorted(r[0] for r in rooms if r[1] is None)}
    files={p.name:sha(p.read_bytes()) for p in sorted(out.iterdir()) if p.is_file()}
    (out/"manifest.json").write_text(dump({"schema":"acnh-studio-room-layout-core-v1","summary":summary,"upstream_commit":nm["upstream_commit"],"files":files,"world_transform_verified":False,"runtime_binding_verified":False,"geometry_verified":False})+"\n","utf-8")
    print("ROOM_LAYOUT_CORE",dump(summary),flush=True)
if __name__=="__main__":main()
