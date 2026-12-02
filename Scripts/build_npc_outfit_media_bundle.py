#!/usr/bin/env python3
"""Assemble 165 verified outfit previews and models into a versioned release bundle."""
import argparse,json,hashlib,shutil,zipfile
from pathlib import Path
from acnh303_media_l3 import validate_glb,validate_png
from build_static_preview_evidence import BASELINE,require
from audit_npc_outfit_model_inventory import UPSTREAM
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser()
    for k in ("independent-renders","form-renders","independent-models","form-models","native-forms","output"):
        p.add_argument("--"+k,type=Path,required=True)
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    forms=json.loads(a.native_forms.read_text("utf-8"))
    require(forms["source_sha256"]==BASELINE and forms["upstream_commit"]==UPSTREAM,"form identity")
    expected={r["item"]["item_id"]:r["missing_geometry"] for r in forms["records"]}
    require(len(expected)==165 and sum(expected.values())==37,"native scope")
    rows=[];seen=set()
    prefix=Path("derived/studio/3.0.3/npc-outfit-media-v2")
    for render_root,model_root,form,count,images in ((a.independent_renders,a.independent_models,False,128,431),(a.form_renders,a.form_models,True,37,139)):
        rm=json.loads((render_root/"manifest.json").read_text("utf-8"));mm=json.loads((model_root/"manifest.json").read_text("utf-8"))
        for m in (rm,mm):require(m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM and not m.get("native_icon_verified",False) and not m.get("runtime_verified",False),"source identity")
        require(rm["rendered"]==count and rm["blender_version"]=="5.0.1" and not rm["runtime_verified"],"render scope")
        require(mm["summary"]["packed_models"]==count and mm["summary"]["packed_images"]==images,"model scope")
        by_id={r["item_id"]:r["packed"] for r in mm["records"]};require(len(by_id)==count,"unique model scope")
        for r in rm["records"]:
            item=r["item_id"];require(item not in seen and expected[item]==form,"native partition")
            require(r["kind"]=="derived_blender_npc_outfit_preview" and not r["native_icon_verified"] and not r["runtime_verified"] and r["png"]==f"{item}.png","render evidence")
            model=by_id[item];source=(model_root/model["path"]).resolve();require(source.is_relative_to(model_root.resolve()),"model path")
            raw=source.read_bytes();require(sha(raw)==model["sha256"]==r["source_glb_sha256"],"GLB source hash");validate_glb(source)
            png=render_root/r["png"];pixels=png.read_bytes();require(sha(pixels)==r["sha256"],"PNG hash");meta=validate_png(png);require((meta["width"],meta["height"])==(256,256),"PNG size")
            model_path=prefix/"models"/f"{item}.glb";png_path=prefix/"previews"/f"{item}.png"
            for path,data in ((model_path,raw),(png_path,pixels)):
                target=dst/path;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data);require(sha(target.read_bytes())==sha(data),"bundle readback")
            rows.append({"item_id":item,"kind":"derived_blender_npc_outfit_preview","geometry_kind":"native_form_composite" if form else "independent_archive","path":png_path.as_posix(),"sha256":sha(pixels),"model_path":model_path.as_posix(),"source_glb_sha256":sha(raw),"native_icon_verified":False,"runtime_verified":False})
            seen.add(item)
    require(seen==set(expected),"165 item partition")
    result={"schema":"acnh-npc-outfit-media-bundle-v2","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"blender_version":"5.0.1","count":165,"independent":128,"form_composite":37,"records":sorted(rows,key=lambda r:r["item_id"]),"native_icon_verified":False,"runtime_verified":False}
    manifest=dst/prefix/"manifest.json";manifest.write_text(json.dumps(result,sort_keys=True,ensure_ascii=False,indent=2)+"\n","utf-8")
    # Stable ZIP layout and timestamps; content bytes retain source hashes.
    archive=dst/"npc-outfit-media-v2.zip"
    with zipfile.ZipFile(archive,"w",compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for path in sorted((dst/prefix).rglob("*")):
            if path.is_file():
                info=zipfile.ZipInfo(path.relative_to(dst).as_posix(),(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.external_attr=0o100644<<16
                z.writestr(info,path.read_bytes(),compresslevel=9)
    with zipfile.ZipFile(archive) as z:
        require(z.testzip() is None and len(z.namelist())==331,"ZIP readback")
        for name in z.namelist():require(z.read(name)==(dst/name).read_bytes(),"ZIP payload changed")
    digest=sha(archive.read_bytes());(dst/"SHA256SUMS.txt").write_text(digest+"  "+archive.name+"\n","ascii")
    print("NPC_OUTFIT_MEDIA_BUNDLE",json.dumps({"count":165,"independent":128,"form_composite":37,"manifest_sha256":sha(manifest.read_bytes()),"zip_sha256":digest,"zip_bytes":archive.stat().st_size,"candidate_mapped":10956,"candidate_missing":222}))
if __name__=="__main__":main()
