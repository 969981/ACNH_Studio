"""Render only independently packed textured pilot models. Static derived images."""
import argparse,json,sys,math
from pathlib import Path
import bpy
from mathutils import Vector
# Blender --python does not add the script directory to sys.path.
sys.path.insert(0,str(Path(__file__).resolve().parent))
from render_npc_outfit_blender import reset,aim,light,sha
BASELINE="dc8920277a6a7b5435afe66800f7e3dedfd711bb597c23921b189f85ab7017cb"
UPSTREAM="8070bdffdaf57066e76b022e2f0b18d8220510f5"

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--packed",type=Path,required=True);p.add_argument("--output",type=Path,required=True)
    p.add_argument("--shard",type=int,required=True);p.add_argument("--shards",type=int,required=True)
    a=p.parse_args(sys.argv[sys.argv.index("--")+1:])
    assert 0<=a.shard<a.shards
    root=a.packed.resolve();dst=a.output.resolve();assert not dst.is_relative_to(root)
    dst.mkdir(parents=True,exist_ok=True)
    source=(root/"manifest.json").read_bytes();m=json.loads(source)
    assert m["schema"]=="acnh-studio-model-material-proof-v1" and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM
    assert m["summary"]["input_models"]==175 and m["summary"]["textured_models"]==121 and m["summary"]["blocked_models"]==54
    rows=sorted((r for r in m["records"] if r.get("kind")=="textured" and "packed" in r),key=lambda r:r["item_id"])
    assert len(rows)==121 and len({r["item_id"] for r in rows})==121
    result=[];errors=[]
    for ordinal,r in enumerate(rows):
        if ordinal%a.shards!=a.shard:continue
        item=r["item_id"];packed=r["packed"]
        try:
            assert r["scope"] in ("remaining_gap","furniture_pilot")
            assert r["geometry_bytes_unchanged"] is True and r["native_material_binding_verified"] is False and r["runtime_verified"] is False
            assert not r["unresolved"] and not r["texture_proof_errors"] and r["material_slots"]>0
            path=(root/packed["path"]).resolve()
            assert path.is_relative_to(root) and path.is_file() and sha(path.read_bytes())==packed["sha256"],"packed GLB identity"
            scene=reset();bpy.ops.import_scene.gltf(filepath=str(path))
            meshes=[o for o in scene.objects if o.type=="MESH" and len(o.data.vertices)>0 and len(o.data.polygons)>0]
            assert meshes,"no imported mesh"
            bpy.context.view_layer.update()
            coords=[o.matrix_world@Vector(v) for o in meshes for v in o.bound_box]
            assert coords and all(math.isfinite(c) for v in coords for c in v),"invalid geometry bounds"
            lo=Vector(tuple(min(v[i] for v in coords) for i in range(3)))
            hi=Vector(tuple(max(v[i] for v in coords) for i in range(3)))
            center=(lo+hi)*0.5;extent=max(hi-lo);assert extent>1e-8,"degenerate bounds"
            for o in [o for o in scene.objects if o.parent is None]:
                o.location=(o.location-center)/extent;o.scale*=1/extent
            bpy.context.view_layer.update()
            target=Vector((0,0,0));cd=bpy.data.cameras.new("Preview camera");cd.type="ORTHO";cd.ortho_scale=1.9
            cam=bpy.data.objects.new("Preview camera",cd);scene.collection.objects.link(cam)
            cam.location=(2.8,-4.2,2.2);aim(cam,target);scene.camera=cam
            light(scene,"Key",(2,-3,4),target,350,4);light(scene,"Fill",(-3,-1,2),target,180,3);light(scene,"Rim",(1,3,3),target,220,3)
            materials={mat.name:mat for o in meshes for mat in o.data.materials if mat is not None}
            nodes=[n for mat in materials.values() if mat.use_nodes for n in mat.node_tree.nodes if n.type=="TEX_IMAGE"]
            assert nodes and all(n.image and n.image.size[0]>0 and n.image.size[1]>0 for n in nodes),"missing material image"
            out=dst/f"{item}.png";scene.render.filepath=str(out);bpy.ops.render.render(write_still=True)
            result.append({"item_id":item,"scope":r["scope"],"png":out.name,"sha256":sha(out.read_bytes()),"source_glb_sha256":packed["sha256"],"mesh_count":len(meshes),"vertex_count":sum(len(o.data.vertices) for o in meshes),"material_count":len(materials),"image_nodes":len(nodes),"kind":"derived_blender_model_preview","native_icon_verified":False,"runtime_verified":False})
        except Exception as e:
            errors.append({"item_id":item,"scope":r["scope"],"error":str(e)})
            print("STUDIO_MODEL_RENDER_ERROR",item,str(e),flush=True)
    report={"schema":"acnh-studio-model-render-shard-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"material_manifest_sha256":sha(source),"blender_version":bpy.app.version_string,"shard":a.shard,"shards":a.shards,"records":result,"errors":errors}
    (dst/"render-manifest.json").write_text(json.dumps(report,indent=2)+"\n","utf-8")
    print("STUDIO_MODEL_RENDER_SHARD",json.dumps({"shard":a.shard,"rendered":len(result),"errors":len(errors)}),flush=True)
if __name__=="__main__":main()
