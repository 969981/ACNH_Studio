#!/usr/bin/env python3
"""Blender headless render audit of derived static previews; not native shader proof."""
import argparse, hashlib, json, math, sys
from pathlib import Path
import bpy
from mathutils import Vector

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def require(ok, msg):
    if not ok: raise ValueError(msg)

def render(src, target):
    bpy.ops.wm.read_factory_settings(use_empty=True)
    bpy.ops.import_scene.gltf(filepath=str(src))
    scene=bpy.context.scene
    meshes=[o for o in scene.objects if o.type=="MESH"]
    require(meshes,"no imported mesh")
    pts=[o.matrix_world@Vector(v) for o in meshes for v in o.bound_box]
    require(all(math.isfinite(x) for p in pts for x in p),"nonfinite bounds")
    lo=Vector(tuple(min(p[i] for p in pts) for i in range(3)))
    hi=Vector(tuple(max(p[i] for p in pts) for i in range(3)))
    center=(lo+hi)/2
    extent=max((hi-lo).length,0.001)
    direction=Vector((1,-1.4,0.85)).normalized()
    bpy.ops.object.camera_add(location=center+direction*extent*2)
    cam=bpy.context.object
    cam.rotation_euler=(center-cam.location).to_track_quat("-Z","Y").to_euler()
    cam.data.type="ORTHO";cam.data.ortho_scale=extent*1.25
    cam.data.clip_start=extent/10000;cam.data.clip_end=extent*10
    scene.camera=cam
    for direction,power in [((1,-1,2),1100),((-1,1,1),650),((0,1,2),450)]:
        bpy.ops.object.light_add(type="AREA",location=center+Vector(direction).normalized()*extent*1.6)
        light=bpy.context.object
        light.rotation_euler=(center-light.location).to_track_quat("-Z","Y").to_euler()
        light.data.energy=power*extent*extent;light.data.shape="DISK";light.data.size=extent*1.2
    scene.world=bpy.data.worlds.new("Audit World")
    scene.world.use_nodes=True
    scene.world.node_tree.nodes.get("Background").inputs[0].default_value=(0.25,0.25,0.25,1)
    scene.world.node_tree.nodes.get("Background").inputs[1].default_value=0.5
    scene.render.engine="CYCLES";scene.cycles.device="CPU";scene.cycles.samples=32
    scene.cycles.use_denoising=False
    scene.render.resolution_x=384;scene.render.resolution_y=384;scene.render.resolution_percentage=100
    scene.render.film_transparent=True;scene.render.image_settings.file_format="PNG"
    scene.render.image_settings.color_mode="RGBA";scene.render.filepath=str(target)
    bpy.ops.render.render(write_still=True)
    im=bpy.data.images.load(str(target),check_existing=False)
    require(tuple(im.size)==(384,384),"PNG dimensions")
    pixels=list(im.pixels)
    coverage=sum(pixels[i]>0.5 for i in range(3,len(pixels),4))/(384*384)
    require(0.002<coverage<0.98,"empty or clipped render")
    # Reject a visually flat foreground, not just a nonempty PNG.
    colors={tuple(round(pixels[j+k]*31) for k in range(3)) for j in range(0,len(pixels),4) if pixels[j+3]>0.9}
    require(len(colors)>8,"flat foreground")
    return {"mesh_count":len(meshes),"vertices":sum(len(o.data.vertices) for o in meshes),"bounds":[list(lo),list(hi)],"foreground_fraction":coverage,"quantized_foreground_colors":len(colors),"png_sha256":sha(target)}

def main():
    p=argparse.ArgumentParser();p.add_argument("--input",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(sys.argv[sys.argv.index("--")+1:]);root=a.input.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
    manifest=root/"manifest.json";m=json.loads(manifest.read_text())
    require(m["schema"]=="acnh-studio-structure-albedo-preview-v1","source schema")
    require(m["summary"]["preview_models"]==55 and m["summary"]["blocked_models"]==1,"source accounting")
    rows=[];seen=set()
    for r in m["records"]:
        key=(r["item_id"],r["name"]);require(key not in seen,"duplicate record");seen.add(key)
        row={"item_id":key[0],"name":key[1],"source_status":r["status"],"native_render_verified":False}
        if r["status"]!="preview":
            row.update(status="source_blocked",error=r["error"]);rows.append(row);continue
        try:
            src=(root/r["path"]).resolve();require(src.is_relative_to(root) and sha(src)==r["sha256"],"source GLB digest")
            require(r["preview_policy"]=="derived_snow_filtered" and not r["complete_native_material"],"preview policy")
            require("/" not in key[1] and chr(92) not in key[1],"safe name")
            rel=f"renders/{key[0]}/{key[1]}.png";dst=out/rel;dst.parent.mkdir(parents=True,exist_ok=True)
            row.update(render(src,dst),status="rendered",path=rel,source_glb_sha256=r["sha256"])
        except Exception as exc:row.update(status="render_failed",error=str(exc))
        rows.append(row)
    summary={k:sum(r["status"]==k for r in rows) for k in ("rendered","render_failed","source_blocked")}
    result={"schema":"acnh-studio-structure-blender-render-v1","source_manifest_sha256":sha(manifest),"blender_version":bpy.app.version_string,"render_settings":{"engine":"CYCLES","device":"CPU","samples":32,"denoising":False},"summary":summary,"records":rows,"native_render_verified":False}
    (out/"manifest.json").write_text(json.dumps(result,indent=2)+"\n")
    print("STUDIO_STRUCTURE_BLENDER_RENDER",json.dumps(summary),flush=True)
    require(len(rows)==56 and summary=={"rendered":55,"render_failed":0,"source_blocked":1},"render acceptance")
if __name__=="__main__":main()
