#!/usr/bin/env python3
"""Independently audit rendered PNGs against immutable textured model inputs."""
import argparse,hashlib,json,shutil
from collections import Counter
from pathlib import Path
from PIL import Image
from acnh303_media_l3 import validate_png
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM

def sha(b):return hashlib.sha256(b).hexdigest()

def main():
    p=argparse.ArgumentParser()
    for k in ("packed","shards","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();source=(a.packed/"manifest.json").read_bytes();m=json.loads(source)
    require(m["schema"]=="acnh-studio-model-material-proof-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"material provenance")
    expected={r["item_id"]:r for r in m["records"] if r.get("kind")=="textured" and "packed" in r}
    require(len(expected)==121 and m["summary"]["textured_models"]==121,"material scope")
    manifest_paths=sorted(a.shards.rglob("render-manifest.json"));require(len(manifest_paths)==4,"shard count")
    seen=set();shards=set();versions=set();rows=[];errors=[];counts=Counter()
    a.output.mkdir(parents=True,exist_ok=True)
    for path in manifest_paths:
        data=json.loads(path.read_text("utf-8"))
        require(data["schema"]=="acnh-studio-model-render-shard-v1" and data["source_sha256"]==BASELINE and data["upstream_commit"]==UPSTREAM and data["material_manifest_sha256"]==sha(source),"render source identity")
        shard=data["shard"];require(data["shards"]==4 and shard in range(4) and shard not in shards,"shard identity");shards.add(shard);versions.add(data["blender_version"])
        allocated={item for i,item in enumerate(sorted(expected)) if i%4==shard}
        records=data["records"]+data["errors"]
        require(len(records)==len(allocated) and {r["item_id"] for r in records}==allocated,"shard model partition")
        for r in records:
            item=r["item_id"];require(item not in seen and r["scope"]==expected[item]["scope"],"model identity")
            seen.add(item);counts[r["scope"]+"_attempted"]+=1
            if "error" in r:
                errors.append(r);counts[r["scope"]+"_failed"]+=1;continue
            try:
                require(r["source_glb_sha256"]==expected[item]["packed"]["sha256"] and r["kind"]=="derived_blender_model_preview" and r["native_icon_verified"] is False and r["runtime_verified"] is False,"evidence identity")
                require(r["png"]==f"{item}.png","render filename")
                src=path.parent/r["png"];raw=src.read_bytes();require(sha(raw)==r["sha256"],"PNG digest")
                meta=validate_png(src);require((meta["width"],meta["height"])==(256,256),"PNG dimensions")
                with Image.open(src) as im:
                    rgba=im.convert("RGBA");alpha=rgba.getchannel("A");hist=alpha.histogram();bbox=alpha.getbbox()
                    visible=sum(hist[1:]);colors=len({px[:3] for px in rgba.getdata() if px[3]>32})
                    require(bbox is not None and visible>=64 and hist[0]>=64,"empty or opaque preview")
                    require(colors>=8,"insufficient visible colors")
                target=a.output/r["png"];shutil.copyfile(src,target);require(sha(target.read_bytes())==r["sha256"],"PNG readback")
                rows.append({**r,"alpha_bbox":bbox,"visible_pixels":visible,"visible_colors":colors,"full_pixel_decode":True})
                counts[r["scope"]+"_passed"]+=1
            except Exception as e:
                errors.append({"item_id":item,"scope":r["scope"],"error":str(e)});counts[r["scope"]+"_failed"]+=1
    require(seen==set(expected) and len(versions)==1 and len(rows)+len(errors)==121,"complete render accounting")
    result={"schema":"acnh-studio-model-derived-preview-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"material_manifest_sha256":sha(source),"blender_version":versions.pop(),"summary":{"attempted":121,"passed":len(rows),"failed":len(errors),**dict(counts)},"native_icon_verified":False,"runtime_verified":False,"records":sorted(rows,key=lambda r:r["item_id"]),"errors":sorted(errors,key=lambda r:r["item_id"])}
    (a.output/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_MODEL_PREVIEW_AUDIT",json.dumps({k:v for k,v in result.items() if k!="records"},ensure_ascii=True))
    # Every candidate is accounted for; any rejected preview stays outside the accepted rows.
    require(bool(rows),"no acceptable derived previews")
if __name__=="__main__":main()
