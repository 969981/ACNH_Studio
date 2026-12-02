#!/usr/bin/env python3
"""Build an independent derived NPC outfit preview bundle from a pinned verified run."""
import argparse,json,hashlib,shutil
from pathlib import Path
from PIL import Image
from acnh303_media_l3 import validate_png,validate_glb
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM

RUN=46779512653
RENDER_ARTIFACT=15556144158
MODEL_ARTIFACT=15557165049
PREFIX="derived/studio/3.0.3/npc-outfit-previews-v1"
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    for k in ("renders","packed","gaps","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();renders=a.renders.resolve();packed=a.packed.resolve()
    render=json.loads((renders/"manifest.json").read_text("utf-8"));models=json.loads((packed/"manifest.json").read_text("utf-8"));gaps=json.loads(a.gaps.read_text("utf-8"))
    require(all(r["source_sha256"]==BASELINE for r in (render,models,gaps)),"snapshot identity")
    require(all(r["upstream_commit"]==UPSTREAM for r in (render,models)),"upstream")
    require(render["rendered"]==128 and render["blender_version"]=="5.0.1" and not render["native_icon_verified"] and not render["runtime_verified"],"render scope")
    require(models["summary"]["packed_models"]==128 and models["summary"]["packed_images"]==431,"packed scope")
    missing={r["item"]["item_id"] for r in gaps["records"] if r["item"]["base_kind"]=="NpcOutfit"}
    require(gaps["missing"]==430 and len(missing)==165,"independent gap scope")
    # The 43 remake targets are disjoint from the 165 original NPC outfit gaps.
    require(not any(r["candidates"] for r in gaps["records"] if r["item"]["item_id"] in missing),"remake overlap")
    by_id={r["item_id"]:r["packed"] for r in models["records"]};require(len(by_id)==128,"unique models")
    output=a.output.resolve()/PREFIX;output.mkdir(parents=True,exist_ok=True);seen=set();rows=[]
    for r in sorted(render["records"],key=lambda x:x["item_id"]):
        item=r["item_id"];require(item in missing and item not in seen,"non-gap or duplicate item")
        require(r["kind"]=="derived_blender_npc_outfit_preview" and not r["native_icon_verified"] and not r["runtime_verified"],"preview type")
        require(r["png"]==f"{item}.png","filename")
        model=by_id[item];src=(packed/model["path"]).resolve();require(src.is_relative_to(packed) and src.is_file(),"GLB path")
        require(sha(src.read_bytes())==model["sha256"]==r["source_glb_sha256"],"GLB identity");validate_glb(src)
        png=renders/r["png"];require(sha(png.read_bytes())==r["sha256"],"PNG identity")
        meta=validate_png(png);require((meta["width"],meta["height"])==(256,256),"dimensions")
        with Image.open(png) as im:
            im.load();require(im.mode=="RGBA" and im.getchannel("A").getbbox() is not None,"transparent image")
        relative=f"{PREFIX}/{item}.png";target=output/f"{item}.png";shutil.copyfile(png,target);require(sha(target.read_bytes())==r["sha256"],"copy identity")
        rows.append({"item_id":item,"path":relative,"sha256":r["sha256"],"source_glb_sha256":model["sha256"],"kind":"derived_blender_npc_outfit_preview","native_icon_verified":False,"runtime_verified":False})
        seen.add(item)
    require(seen==set(by_id) and len(seen)==128,"scope")
    result={"schema":"acnh-npc-outfit-preview-sidecar-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"source_run":RUN,"render_artifact":RENDER_ARTIFACT,"model_artifact":MODEL_ARTIFACT,"blender_version":render["blender_version"],"records":rows,"count":128,"scope":"derived preview only; no native icon or runtime certification"}
    manifest=output/"manifest.json";manifest.write_text(json.dumps(result,ensure_ascii=False,sort_keys=True,indent=2)+"\n","utf-8")
    print("NPC_OUTFIT_PREVIEW_SIDECAR",json.dumps({"count":128,"current_gap_scope":387,"candidate_mapped":10919,"candidate_missing":259,"manifest_sha256":sha(manifest.read_bytes()),"native_icon_verified":False}))
if __name__=="__main__":main()
