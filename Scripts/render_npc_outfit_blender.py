"""Blender background script: derived previews from independently packed outfit GLB.

Run with blender -b -t 2 --python-exit-code 1 --python this.py -- ...
Never label this rendering as a native inventory icon.
"""
import bpy, argparse, json, sys, hashlib, math
from pathlib import Path
from mathutils import Vector

def sha(b):return hashlib.sha256(b).hexdigest()

def reset():
    bpy.ops.wm.read_factory_settings(use_empty=True)
    scene=bpy.context.scene
    scene.render.engine="CYCLES"
    scene.cycles.device="CPU"
    scene.cycles.samples=16
    scene.cycles.use_denoising=True
    scene.render.resolution_x=256;scene.render.resolution_y=256;scene.render.resolution_percentage=100
    scene.render.film_transparent=True
    scene.render.image_settings.file_format="PNG";scene.render.image_settings.color_mode="RGBA";scene.render.image_settings.color_depth="8"
    scene.view_settings.view_transform="Standard"
    scene.world=bpy.data.worlds.new("Studio neutral world");scene.world.use_nodes=True
    scene.world.node_tree.nodes["Background"].inputs["Color"].default_value=(0.65,0.65,0.65,1)
    scene.world.node_tree.nodes["Background"].inputs["Strength"].default_value=0.65
    return scene

def aim(obj,target):obj.rotation_euler=(target-obj.location).to_track_quat("-Z","Y").to_euler()
def light(scene,name,pos,target,power,size):
    d=bpy.data.lights.new(name,"AREA");d.energy=power;d.shape="DISK";d.size=size
    obj=bpy.data.objects.new(name,d);scene.collection.objects.link(obj);obj.location=pos;aim(obj,target)

def main():
    p=argparse.ArgumentParser();p.add_argument("--packed",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--shard",type=int,default=0);p.add_argument("--shards",type=int,default=1);p.add_argument("--scope",choices=["independent","form"],default="independent");a=p.parse_args(sys.argv[sys.argv.index("--")+1:])
    root=a.packed.resolve();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    manifest=json.loads((root/"manifest.json").read_text("utf-8"))
    expected,images=(128,431) if a.scope=="independent" else (37,139)
    assert manifest["summary"]["packed_models"]==expected and manifest["summary"]["packed_images"]==images
    assert len(manifest["records"])==expected and len({r["item_id"] for r in manifest["records"]})==expected
    if a.scope=="form":assert manifest["schema"]=="acnh-npc-outfit-form-composite-v1" and not manifest["errors"]
    assert 0<=a.shard<a.shards
    records=[];errors=[]
    for ordinal,r in enumerate(sorted(manifest["records"],key=lambda x:x["item_id"])):
        if ordinal%a.shards!=a.shard:continue
        item=r["item_id"];packed=r["packed"];path=(root/packed["path"]).resolve()
        try:
            assert path.is_relative_to(root) and sha(path.read_bytes())==packed["sha256"]
            scene=reset()
            bpy.ops.import_scene.gltf(filepath=str(path))
            meshes=[o for o in scene.objects if o.type=="MESH" and len(o.data.vertices)>0 and len(o.data.polygons)>0]
            assert meshes,"no imported mesh"
            bpy.context.view_layer.update()
            coords=[o.matrix_world@Vector(v) for o in meshes for v in o.bound_box]
            assert coords and all(math.isfinite(c) for v in coords for c in v)
            lo=Vector(tuple(min(v[i] for v in coords) for i in range(3)));hi=Vector(tuple(max(v[i] for v in coords) for i in range(3)))
            center=(lo+hi)*0.5;extent=max(hi-lo)
            assert extent>1e-8,"degenerate bounds"
            # Normalize every imported root equally, preserving relative transforms.
            roots=[o for o in scene.objects if o.parent is None]
            for o in roots:
                o.location=(o.location-center)/extent
                o.scale*=1/extent
            bpy.context.view_layer.update()
            target=Vector((0,0,0));camdata=bpy.data.cameras.new("Preview camera");camdata.type="ORTHO";camdata.ortho_scale=1.9
            cam=bpy.data.objects.new("Preview camera",camdata);scene.collection.objects.link(cam);cam.location=(2.8,-4.2,2.2);aim(cam,target);scene.camera=cam
            light(scene,"Key",(2,-3,4),target,350,4)
            light(scene,"Fill",(-3,-1,2),target,180,3)
            light(scene,"Rim",(1,3,3),target,220,3)
            materials={m.name:m for o in meshes for m in o.data.materials if m is not None}
            nodes=[n for m in materials.values() if m.use_nodes for n in m.node_tree.nodes if n.type=="TEX_IMAGE"]
            assert nodes and all(n.image and n.image.size[0]>0 and n.image.size[1]>0 for n in nodes),"missing imported material image"
            out=dst/f"{item}.png";scene.render.filepath=str(out)
            bpy.ops.render.render(write_still=True)
            assert out.is_file()
            records.append({"item_id":item,"png":out.name,"sha256":sha(out.read_bytes()),"source_glb_sha256":packed["sha256"],
                "mesh_count":len(meshes),"vertex_count":sum(len(o.data.vertices) for o in meshes),"material_count":len(materials),
                "image_nodes":len(nodes),"kind":"derived_blender_npc_outfit_preview","native_icon_verified":False,"runtime_verified":False})
        except Exception as e:
            errors.append({"item_id":item,"error":str(e)});print("NPC_RENDER_ERROR",item,str(e),flush=True)
    result={"schema":"acnh-npc-outfit-render-shard-v1","blender_version":bpy.app.version_string,"shard":a.shard,"shards":a.shards,
        "source_sha256":manifest["source_sha256"],"upstream_commit":manifest["upstream_commit"],"records":records,"errors":errors}
    (dst/"render-manifest.json").write_text(json.dumps(result,indent=2)+"\n","utf-8")
    print("NPC_RENDER_SHARD",json.dumps({"shard":a.shard,"rendered":len(records),"errors":len(errors)}),flush=True)
    if errors:raise RuntimeError("render failures")
if __name__=="__main__":main()
