#!/usr/bin/env python3
"""Validate all derived outfit render pixels and immutable source GLB references."""
import argparse, json, hashlib, shutil
from pathlib import Path
from PIL import Image
from collections import Counter
from acnh303_media_l3 import validate_png
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM

def main():
    p=argparse.ArgumentParser();p.add_argument("--packed",type=Path,required=True);p.add_argument("--shards",type=Path,required=True);p.add_argument("--output",type=Path,required=True);p.add_argument("--scope",choices=["independent","form"],default="independent");a=p.parse_args()
    packed=json.loads((a.packed/"manifest.json").read_text("utf-8"));require(packed["source_sha256"]==BASELINE and packed["upstream_commit"]==UPSTREAM,"source identity")
    expected={r["item_id"]:r["packed"]["sha256"] for r in packed["records"]};require(len(expected)==(128 if a.scope=="independent" else 37),"packed scope")
    if a.scope=="form":require(packed["schema"]=="acnh-npc-outfit-form-composite-v1" and not packed["errors"] and packed["summary"]["packed_images"]==139,"form proof")
    seen=set();rows=[];versions=set();a.output.mkdir(parents=True,exist_ok=True)
    manifests=sorted(a.shards.rglob("render-manifest.json"));require(len(manifests)==(4 if a.scope=="independent" else 2),"render shard count")
    for path in manifests:
        m=json.loads(path.read_text("utf-8"));require(not m["errors"] and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"shard status")
        versions.add(m["blender_version"])
        for r in m["records"]:
            item=r["item_id"];require(item not in seen and r["source_glb_sha256"]==expected[item],"item identity")
            require(r["kind"]=="derived_blender_npc_outfit_preview" and not r["native_icon_verified"] and not r["runtime_verified"],"evidence class")
            require(r["png"]==f"{item}.png","render name")
            src=path.parent/r["png"];raw=src.read_bytes();require(hashlib.sha256(raw).hexdigest()==r["sha256"],"PNG identity")
            meta=validate_png(src);require((meta["width"],meta["height"])==(256,256),"render dimensions")
            with Image.open(src) as im:
                rgba=im.convert("RGBA");alpha=rgba.getchannel("A");bbox=alpha.getbbox();hist=alpha.histogram()
                require(bbox is not None and sum(hist[1:])>=64 and hist[0]>=64,"empty or opaque render")
                require(len(set(px[:3] for px in rgba.getdata() if px[3]>32))>=8,"insufficient visible color detail")
            shutil.copyfile(src,a.output/r["png"]);seen.add(item);rows.append({**r,"alpha_bbox":bbox,"visible_pixels":sum(hist[1:]),"full_pixel_decode":True})
    require(seen==set(expected) and len(versions)==1,"full render coverage")
    result={"schema":"acnh-npc-outfit-derived-render-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"blender_version":versions.pop(),"rendered":len(rows),"native_icon_verified":False,"runtime_verified":False,"records":sorted(rows,key=lambda r:r["item_id"])}
    (a.output/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print(json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
if __name__=="__main__":main()
