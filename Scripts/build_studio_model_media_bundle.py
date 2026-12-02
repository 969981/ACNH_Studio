#!/usr/bin/env python3
"""Build reproducible media from accepted original geometry, texture and render audits."""
import argparse,hashlib,json,zipfile
from pathlib import Path
from collections import Counter
from PIL import Image
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
from acnh303_media_l3 import validate_glb,validate_png

PREFIX="derived/studio/3.0.3/model-media-v1"
MATERIAL_SHA="2b07ebc037c749856d84d2a105ad65601c4ff708869102997103551a33c88745"
def sha(b):return hashlib.sha256(b).hexdigest()
def checked(root,rel,digest,cap):
    p=(root/rel).resolve()
    require(not Path(rel).is_absolute() and p.is_relative_to(root) and p.is_file(),"unsafe source path")
    require(p.stat().st_size<=cap,"media size limit")
    b=p.read_bytes();require(sha(b)==digest,"source digest mismatch")
    return p,b

def main():
    p=argparse.ArgumentParser()
    for k in ("materials","previews","index","output"):p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();mr=a.materials.resolve();pr=a.previews.resolve();dst=a.output.resolve()
    require(not dst.is_relative_to(mr) and not dst.is_relative_to(pr),"separate output")
    material_bytes=(mr/"manifest.json").read_bytes();require(sha(material_bytes)==MATERIAL_SHA,"material manifest digest")
    preview_bytes=(pr/"manifest.json").read_bytes();index_bytes=a.index.read_bytes()
    mm=json.loads(material_bytes);pm=json.loads(preview_bytes);im=json.loads(index_bytes)
    for m,schema in ((mm,"acnh-studio-model-material-proof-v1"),(pm,"acnh-studio-model-derived-preview-v1"),(im,"acnh-studio-original-model-index-v1")):
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"source manifest identity")
    require(pm["material_manifest_sha256"]==MATERIAL_SHA and pm["blender_version"]=="5.0.1","render provenance")
    require(pm["summary"]["attempted"]==121 and pm["summary"]["passed"]==119 and pm["summary"]["failed"]==2,"render partition")
    require({r["item_id"] for r in pm["errors"]}=={8823,14623},"known rejected previews")
    source={r["item_id"]:r for r in mm["records"] if r.get("kind")=="textured" and r.get("packed")}
    require(len(source)==121 and mm["summary"]["textured_models"]==121,"material partition")
    require(len(im["records"])==11178,"catalog scope")
    gaps={r["item"]["item_id"] for r in im["records"] if r["remaining_thumbnail_gap"]}
    require(len(gaps)==222,"missing thumbnail partition")
    dst.mkdir(parents=True,exist_ok=True);rows=[];seen=set();counts=Counter()
    archive=dst/"studio-model-media-v1.zip"
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        def write(name,data):
            info=zipfile.ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16;info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
        for r in sorted(pm["records"],key=lambda x:x["item_id"]):
            item=r["item_id"];require(item not in seen and item in source,"unique render item");seen.add(item)
            s=source[item];packed=s["packed"]
            require(s["scope"]==r["scope"] and (item in gaps)==(r["scope"]=="remaining_gap"),"gap scope mismatch")
            require(s["geometry_bytes_unchanged"] is True and not s["unresolved"] and not s["texture_proof_errors"],"material gate")
            require(r["kind"]=="derived_blender_model_preview" and r["full_pixel_decode"] is True and not r["native_icon_verified"] and not r["runtime_verified"],"preview gate")
            require(packed["sha256"]==r["source_glb_sha256"] and r["png"]==f"{item}.png","GLB preview relation")
            glb,gb=checked(mr,packed["path"],packed["sha256"],64*1024*1024);validate_glb(glb)
            png,pb=checked(pr,r["png"],r["sha256"],1024*1024);validate_png(png)
            with Image.open(png) as img:
                rgba=img.convert("RGBA");require(rgba.size==(256,256),"preview dimensions")
                hist=rgba.getchannel("A").histogram();visible=sum(hist[1:]);colors=len({px[:3] for px in rgba.getdata() if px[3]>32})
                require(visible>=64 and hist[0]>=64 and colors>=8 and visible==r["visible_pixels"] and colors==r["visible_colors"],"independent preview pixels")
            gp=f"{PREFIX}/models/{item}.glb";pp=f"{PREFIX}/previews/{item}.png"
            write(gp,gb);write(pp,pb)
            counts[r["scope"]]+=1
            rows.append({"item_id":item,"scope":r["scope"],"kind":"derived_blender_model_preview","path":pp,"sha256":sha(pb),"model_path":gp,"source_glb_sha256":sha(gb),"source_archive":s["archive"],"native_icon_verified":False,"native_material_binding_verified":False,"runtime_verified":False})
        require(len(seen)==119 and counts==Counter({"remaining_gap":113,"furniture_pilot":6}),"accepted render partition")
        require(seen|{8823,14623}==set(source),"all material inputs accounted for")
        manifest={"schema":"acnh-studio-model-media-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"material_manifest_sha256":MATERIAL_SHA,"preview_manifest_sha256":sha(preview_bytes),"index_manifest_sha256":sha(index_bytes),"count":119,"new_thumbnail_candidates":113,"furniture_samples":6,"records":rows,"native_icon_verified":False,"native_material_binding_verified":False,"runtime_verified":False}
        raw=(json.dumps(manifest,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n").encode("utf-8")
        write(PREFIX+"/manifest.json",raw)
    with zipfile.ZipFile(archive) as z:
        require(z.testzip() is None and len(z.namelist())==239 and len(set(z.namelist()))==239,"ZIP member partition")
        require(sha(z.read(PREFIX+"/manifest.json"))==sha(raw),"manifest readback")
        for r in rows:
            require(sha(z.read(r["path"]))==r["sha256"] and sha(z.read(r["model_path"]))==r["source_glb_sha256"],"ZIP media readback")
    digest=sha(archive.read_bytes());(dst/"SHA256SUMS.txt").write_text(digest+"  "+archive.name+"\n","ascii")
    print("STUDIO_MODEL_MEDIA_BUNDLE",json.dumps({"count":119,"new_thumbnail_candidates":113,"furniture_samples":6,"candidate_mapped":11069,"candidate_missing":109,"manifest_sha256":sha(raw),"zip_sha256":digest,"zip_bytes":archive.stat().st_size,"native_icon_verified":False,"runtime_verified":False}))
if __name__=="__main__":main()
