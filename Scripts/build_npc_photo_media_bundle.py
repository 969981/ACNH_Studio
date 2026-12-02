#!/usr/bin/env python3
"""Package only independently proven original photo pixels, never native icons."""
import argparse,hashlib,io,json,zipfile
from pathlib import Path
from PIL import Image

BASELINE="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
UPSTREAM="8070bdffdaf57066e76b022e2f0b18d8220510f5"
ROOT="derived/studio/3.0.3/npc-photo-media-v1"
EXPECTED={
    377: {(67,"NpcSpCmlB","cmlB")},
    378: {(8,"NpcSpTkk","tkkA")},
    415: {(60,"NpcSpGstB","gstB")},
    416: {(53,"NpcSpOtgA","otg"),(66,"NpcSpOtgB","otgB")},
    423: {(61,"NpcSpTkk","tkkB")},
    14611: {(68,"NpcSpPgeB","pgeB")},
}

def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(data):return hashlib.sha256(data).hexdigest()
def canonical(obj):return (json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode("utf-8")
def rgba(data):
    require(data.startswith(bytes.fromhex("89504e470d0a1a0a")),"not PNG")
    with Image.open(io.BytesIO(data)) as im:
        require(im.format=="PNG" and im.size==(256,256) and getattr(im,"n_frames",1)==1,"photo dimensions or format")
        im.load()
        return sha(im.convert("RGBA").tobytes())
def valid_hash(value):
    return isinstance(value,str) and len(value)==64 and all(c in "0123456789abcdef" for c in value)

def bundle(proof_dir):
    root=proof_dir.resolve()
    raw=(root/"manifest.json").read_bytes()
    m=json.loads(raw)
    require(m["schema"]=="acnh-npc-photo-item-pixel-proof-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"proof provenance")
    require(m["summary"]["fully_verified_archives"]==6 and m["summary"]["historical_png_verified"]==6 and m["summary"]["historical_pixel_equivalent"]==6,"six-way pixel equivalence required")
    require(m["summary"]["expected_textures"]==m["summary"]["verified_textures"],"texture proof partition")
    records=m["records"]
    require(len(records)==6 and {r["photo_item_id"] for r in records}==set(EXPECTED),"photo item partition")
    files={};photos=[];identities=[]
    for r in sorted(records,key=lambda x:x["photo_item_id"]):
        item=r["photo_item_id"]
        require(not r["errors"] and r["native_icon_verified"] is False and r["runtime_verified"] is False,"unverified or promoted proof")
        ids=[(x["source_index"],x["res_name"],x["label"]) for x in r["source_rows"]]
        require(len(ids)==len(set(ids)) and set(ids)==EXPECTED[item],"source row identity mismatch")
        old=r["historical_png"]
        require(old["pixel_equivalent"] is True and valid_hash(old["sha256"]) and valid_hash(old["rgba_sha256"]),"historical pixel proof")
        matches=old["original_pixel_matches"]
        require(matches and len(matches)==len(set(matches)),"missing or duplicate matching paths")
        by_path={t["path"]:t for t in r["textures"]}
        require(len(by_path)==len(r["textures"]) and set(matches)<=by_path.keys(),"texture path partition")
        equivalent=[]
        for rel in sorted(matches):
            t=by_path[rel]
            path=(root/rel).resolve()
            require(not Path(rel).is_absolute() and path.is_relative_to(root) and path.is_file(),"texture path escape")
            payload=path.read_bytes()
            require(len(payload)<=1024*1024 and sha(payload)==t["sha256"],"texture bytes changed")
            require(t["width"]==256 and t["height"]==256 and rgba(payload)==old["rgba_sha256"]==t["rgba_sha256"],"pixel equivalence changed")
            require(t["brti_name"] and valid_hash(t["bntx_sha256"]) and valid_hash(t["isolated_probe_sha256"]),"BRTI proof identity")
            equivalent.append(t)
        chosen=equivalent[0]
        out=f"photos/{item}.png"
        files[ROOT+"/"+out]=(root/chosen["path"]).read_bytes()
        require(sha(files[ROOT+"/"+out])==chosen["sha256"],"chosen PNG readback")
        photo={"photo_item_id":item,"path":out,"sha256":chosen["sha256"],"rgba_sha256":old["rgba_sha256"],"width":256,"height":256,"archive":r["archive"],"historical_png_sha256":old["sha256"],"matched_original_textures":equivalent,"native_icon_verified":False,"runtime_verified":False}
        photos.append(photo)
        for row,res,label in sorted(ids):
            identities.append({"source_table":"SpNpcParam","source_index":row,"res_name":res,"label":label,"photo_item_id":item,"path":out,"sha256":photo["sha256"],"evidence":"native_bromide_item_static_photo","native_icon_verified":False,"runtime_verified":False})
    require(len(identities)==7 and len({x["label"] for x in identities})==7 and len({x["res_name"] for x in identities})==6,"source record partition")
    manifest={"schema":"acnh-npc-photo-media-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"pixel_proof_manifest_sha256":sha(raw),"photos":photos,"records":sorted(identities,key=lambda x:x["source_index"]),"native_icon_verified":False,"runtime_verified":False}
    files[ROOT+"/manifest.json"]=canonical(manifest)
    stream=io.BytesIO()
    with zipfile.ZipFile(stream,"w",compression=zipfile.ZIP_STORED) as z:
        for name,data in sorted(files.items()):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16
            z.writestr(info,data)
    packed=stream.getvalue()
    with zipfile.ZipFile(io.BytesIO(packed)) as z:
        require(z.testzip() is None and sorted(z.namelist())==sorted(files) and len(z.namelist())==7,"ZIP readback partition")
        require(all(z.read(k)==v for k,v in files.items()),"ZIP readback bytes")
    return packed,manifest

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--proof",type=Path,required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    require(not a.output.resolve().is_relative_to(a.proof.resolve()),"separate output")
    data,m=bundle(a.proof)
    a.output.mkdir(parents=True,exist_ok=True)
    path=a.output/"npc-photo-media-v1.zip";path.write_bytes(data)
    require(sha(path.read_bytes())==sha(data),"ZIP disk readback")
    (a.output/"SHA256SUMS.txt").write_text(sha(data)+"  "+path.name+"\n",encoding="ascii")
    print("NPC_PHOTO_MEDIA_BUNDLE",json.dumps({"photos":len(m["photos"]),"source_rows":len(m["records"]),"res_names":len({r["res_name"] for r in m["records"]}),"manifest_sha256":sha(canonical(m)),"zip_sha256":sha(data),"zip_bytes":len(data),"native_icon_verified":False,"runtime_verified":False}))
if __name__=="__main__":main()
