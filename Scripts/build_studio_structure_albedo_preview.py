#!/usr/bin/env python3
"""Build explicit static base-color previews, not native material reconstructions.
Use exact FMAT names, _a0 identity assignments and independent original BRTI pixels.
Retain all geometry; never invent a texture or bind a missing snow normal as color.
"""
import argparse,copy,json,subprocess
from collections import Counter,defaultdict
from pathlib import Path
import acnh_formats as af
from probe_acnh_babybed_textures import nested_files,valid_bntx_slices,parse_bntx,MAX_SIZE
from prove_studio_model_materials import prove_group,pack_model
from audit_npc_outfit_shared_models import checked,rgba,glb_parts
from audit_studio_structure_resources import sha,blob_sha,TARGET
from audit_npc_outfit_model_inventory import UPSTREAM
from build_static_preview_evidence import BASELINE,require
from pack_npc_outfit_glb import encode_glb
from acnh303_media_l3 import validate_glb

def main():
    p=argparse.ArgumentParser()
    for k in ("upstream","geometry","materials","samplers","internal","wimgt","output"):p.add_argument("--"+k,type=Path,required=True)
    p.add_argument("--omit-proven-snow-only",action="store_true",help="Derived visualization only: make exact snow-only material invisible; never native equivalence")
    a=p.parse_args();dst=a.output.resolve();dst.mkdir(parents=True,exist_ok=True)
    require(not dst.is_relative_to(a.upstream.resolve()) and not dst.is_relative_to(a.geometry.resolve()),"derived output")
    def git(*args):return subprocess.check_output(["git","-C",str(a.upstream),*args])
    require(git("rev-parse","HEAD").decode().strip()==UPSTREAM,"upstream identity")
    def read(path,schema):
        b=path.read_bytes();m=json.loads(b)
        require(m["schema"]==schema and m["source_sha256"]==BASELINE and m["upstream_commit"]==UPSTREAM,"manifest identity")
        return m,sha(b)
    g,gh=read(a.geometry/"manifest.json","acnh-studio-structure-isolated-geometry-v1")
    m,mh=read(a.materials/"manifest.json","acnh-studio-structure-material-proof-v1")
    s,sh=read(a.samplers,"acnh-studio-structure-sampler-audit-v1")
    i,ih=read(a.internal,"acnh-studio-structure-internal-variants-v1")
    require(s["input_sha256"]["geometry"]==gh and s["input_sha256"]["materials"]==mh and m["input_sha256"]["internal"]==ih,"source chain")
    require(g["summary"]["converted"]==56 and m["summary"]["proven_textures"]==49 and s["summary"]["native_snow_references"]==55 and s["summary"]["errors"]==0,"accepted inputs")
    samplers={(r["item_id"],r["name"]):r for r in s["records"]}
    archives={(r["archive"]["path"],r["archive"]["git_blob"]):r for r in i["archives"]}
    material_rows={(r["item_id"],r["name"]):r for r in m["records"]}
    cache={};counts=Counter();rows=[];total=0
    immutable=("meshes","accessors","nodes","scenes","scene","skins","animations","cameras")
    for r in g["records"]:
        item=r["item_id"];model=r["name"];key=(r["source_archive"],r["git_blob"])
        rec={"item_id":item,"name":model,"source_glb_sha256":r["sha256"],"source_bfres_sha256":r["source_bfres_sha256"],"source_fmdl_offset":r["source_fmdl_offset"],"kind":"derived_static_base_color_preview","native_material_binding_verified":False,"runtime_verified":False,"native_icon_verified":False}
        try:
            if key not in cache:
                src=archives[key];raw=git("show",UPSTREAM+":"+key[0])
                require(len(raw)<=MAX_SIZE and blob_sha(raw)==key[1] and sha(raw)==src["archive_sha256"],"original archive identity")
                expected={(x["member"],x["offset"]):x for x in src["bntx"]};seen=set();index=defaultdict(list)
                for member,leaf in nested_files(raw,key[0],af):
                    for off,bn in ([(0,leaf)] if af.detect(leaf)=="bntx" else valid_bntx_slices(leaf)):
                        k=(member,off);require(k in expected and k not in seen,"BNTX identity");seen.add(k)
                        e=expected[k];require(sha(bn)==e["bntx_sha256"],"BNTX digest")
                        proofs=prove_group(bn,e["textures"],a.wimgt.resolve())
                        for t,payload,pixels,probe_sha in proofs:
                            digest=sha(payload)
                            old=a.materials/"pixels"/(digest+".png")
                            require(old.is_file() and sha(old.read_bytes())==digest and rgba(payload)[2]==pixels,"accepted pixel proof readback")
                            index[t["name"]].append(({"brti_name":t["name"],"brti_index":t["index"],"member":member,"offset":off,"bntx_sha256":sha(bn),"probe_sha256":probe_sha,"png_sha256":digest,"rgba_sha256":pixels},payload))
                        counts["reproven_textures"]+=len(proofs)
                require(seen==set(expected),"original BNTX coverage")
                cache[key]=index
            index=cache[key]
            old=checked(a.geometry.resolve(),r);doc,buf=glb_parts(old);original=copy.deepcopy(doc)
            require(len(doc.get("buffers",[]))==1 and not doc["buffers"][0].get("uri"),"one internal geometry buffer")
            require(not doc.get("extensionsRequired"),"unsupported required extension")
            sr=samplers[(item,model)];mr=material_rows[(item,model)]
            require(sr["source_glb_sha256"]==sha(old)==mr["source_glb_sha256"],"GLB chain")
            used=set()
            for mesh in doc.get("meshes",[]):
                for prim in mesh.get("primitives",[]):
                    mi=prim.get("material")
                    require(type(mi) is int and 0<=mi<len(doc.get("materials",[])),"explicit primitive material")
                    require("TEXCOORD_0" in prim.get("attributes",{}),"preview UV0 missing")
                    used.add(mi)
            require(bool(used),"nonempty material usage")
            native=defaultdict(list)
            for n in sr["native_materials"]:native[n["name"]].append(n)
            images=[];textures=[];new_materials=[];proof_index={};mapping=[];omitted=[]
            for mi,mat in enumerate(doc["materials"]):
                # Unused material indices remain present, but have no preview texture.
                out={"name":mat.get("name",""),"pbrMetallicRoughness":{"metallicFactor":0,"roughnessFactor":1}}
                if mat.get("doubleSided") is True:out["doubleSided"]=True
                if mi not in used:new_materials.append(out);continue
                matches=native.get(mat.get("name"),[])
                require(len(matches)==1,"exact native material name missing or ambiguous: "+str(mat.get("name")))
                n=matches[0];assign=n["shader_assign"]
                require(assign["archive"]=="Park_UBER" and assign["model"]=="park_uber","unexpected shader")
                pairs=[p for p in n["array_order_candidates"] if p["sampler"]=="_a0" and {"key":"_a0","value":"_a0"} in p["shader_assignments"]]
                if not pairs and a.omit_proven_snow_only:
                    snow=n["array_order_candidates"]
                    if (n["texture_names"]==[TARGET] and len(n["samplers"])==1
                        and n["samplers"][0]["name"]=="_n0"
                        and assign["sampler_assignments"]==[{"key":"_n0","value":"_n0"}]
                        and len(snow)==1 and snow[0]["texture"]==TARGET and snow[0]["sampler"]=="_n0"):
                        # Visualization filter only: preserve primitive/material indices and geometry.
                        # MASK with zero alpha discards all fragments in conforming glTF viewers.
                        out["alphaMode"]="MASK";out["alphaCutoff"]=0.5
                        out["pbrMetallicRoughness"]["baseColorFactor"]=[1,1,1,0]
                        out["extras"]={"derived_visualization_filter":"omit_unresolved_snow_only","native_material_verified":False}
                        new_materials.append(out)
                        omitted.append({"glb_material_index":mi,"material_name":mat.get("name"),"native_fmat_offset":n["header_offset"],"sampler":"_n0","texture":TARGET,"policy":"derived_alpha_mask_zero","native_visibility_verified":False})
                        continue
                require(len(pairs)==1,"unique original _a0 assignment missing")
                tex=pairs[0]["texture"]
                require(tex!=TARGET and tex in n["texture_names"],"invalid preview texture")
                proofs=index.get(tex,[])
                require(bool(proofs) and len({p["rgba_sha256"] for p,_ in proofs})==1,"missing or ambiguous original _a0 pixels: "+tex)
                # Keep the original UV0 geometry; explicit approximation, no
                # original shader transforms/opacity/season/normal equivalence.
                require(mat.get("alphaMode","OPAQUE")=="OPAQUE","nonopaque material needs separate preview policy")
                ii=len(images);images.append({"uri":tex+".png"})
                textures.append({"source":ii,"sampler":0})
                out["pbrMetallicRoughness"]["baseColorTexture"]={"index":ii,"texCoord":0}
                new_materials.append(out);proof_index[tex]=proofs
                mapping.append({"glb_material_index":mi,"material_name":mat.get("name"),"native_fmat_offset":n["header_offset"],"sampler":"_a0","texture":tex,"rgba_sha256":proofs[0][0]["rgba_sha256"],"png_sha256":proofs[0][0]["png_sha256"]})
            require(bool(mapping),"no proven base-color material")
            require({x["glb_material_index"] for x in mapping+omitted}==used,"used material partition")
            doc["materials"]=new_materials;doc["images"]=images;doc["textures"]=textures
            doc["samplers"]=[{"magFilter":9729,"minFilter":9987,"wrapS":10497,"wrapT":10497}]
            candidate=encode_glb(doc,buf)
            packed,proofs,missing,slots=pack_model(candidate,proof_index)
            require(packed is not None and not missing and slots==len(mapping),"complete preview packing")
            reopened,rb=glb_parts(packed)
            require(rb[:len(buf)]==buf and all(reopened.get(k)==original.get(k) for k in immutable),"geometry graph or bytes changed")
            require(reopened["bufferViews"][:len(original["bufferViews"])]==original["bufferViews"],"original buffer views changed")
            require(all("uri" not in im for im in reopened["images"]),"external image remains")
            require(not any("normalTexture" in mat for mat in reopened["materials"]),"unexpected normal binding")
            for x in omitted:
                mm=reopened["materials"][x["glb_material_index"]]
                require(mm.get("alphaMode")=="MASK" and mm.get("alphaCutoff")==0.5 and mm["pbrMetallicRoughness"].get("baseColorFactor")==[1,1,1,0] and "baseColorTexture" not in mm["pbrMetallicRoughness"],"omitted material readback")
            rel=f"models/{item}/{model}.glb";require("/" not in model and chr(92) not in model,"safe model name")
            out=dst/rel;out.parent.mkdir(parents=True,exist_ok=True);out.write_bytes(packed)
            total+=len(packed);require(total<=2*1024**3 and sha(out.read_bytes())==sha(packed),"output readback")
            metadata=validate_glb(out)
            rec.update(status="preview",path=rel,sha256=sha(packed),metadata=metadata,geometry_bytes_unchanged=True,mapping=mapping,omitted_materials=omitted,used_material_count=len(used),preview_policy="derived_snow_filtered" if omitted else "strict_albedo",omitted_effects=["native shader execution","normal maps","snow","opacity","material transforms","other PBR channels"],preview_uv="TEXCOORD_0",preview_sampler="derived_repeat_linear",complete_native_material=False)
            counts["preview_models"]+=1;counts["base_color_slots"]+=len(mapping);counts["omitted_snow_material_slots"]+=len(omitted);counts["snow_filtered_models"]+=bool(omitted)
        except Exception as exc:rec.update(status="blocked",error=str(exc));counts["blocked_models"]+=1
        rows.append(rec)
    # Diagnose every native material, including ones behind the first model blocker.
    # A nonidentity assignment or cross-archive pixel match is evidence only.
    diagnosis=[];categories=Counter();signature_counts=Counter()
    for sr in s["records"]:
        for n in sr["native_materials"]:
            pairs=n["array_order_candidates"]
            direct=[x for x in pairs if x["sampler"]=="_a0"]
            identity=[x for x in direct if {"key":"_a0","value":"_a0"} in x["shader_assignments"]]
            aliases=[x for x in n["shader_assign"]["sampler_assignments"] if "_a0" in (x["key"],x["value"]) and x["key"]!=x["value"]]
            related=[x for x in pairs if x["sampler"] in {v for a in aliases for v in (a["key"],a["value"])}]
            if len(identity)==1: reason="unique_identity"
            elif len(identity)>1: reason="multiple_identity"
            elif aliases: reason="nonidentity_shader_assignment"
            elif direct: reason="native_a0_without_identity"
            else: reason="no_a0_assignment_or_native_sampler"
            categories[reason]+=1
            signature=json.dumps({"reason":reason,"samplers":[x["sampler"] for x in pairs],"assignments":n["shader_assign"]["sampler_assignments"]},sort_keys=True)
            signature_counts[signature]+=1
            diagnosis.append({"item_id":sr["item_id"],"model":sr["name"],"material":n["name"],"fmat_offset":n["header_offset"],"reason":reason,"native_sampler_names":[x["sampler"] for x in pairs],"shader_assignments":n["shader_assign"]["sampler_assignments"],"direct_a0_candidates":direct,"identity_candidates":identity,"alias_candidates":related,"all_array_order_candidates":pairs,"runtime_binding_verified":False})
    require(len(diagnosis)==s["summary"]["native_materials_parsed"]==115,"complete material diagnosis")
    cliff=[]
    for (archive,blob),index in sorted(cache.items()):
        for proof,_ in index.get("mCliff_Alb",[]):
            cliff.append({"archive":archive,"git_blob":blob,**proof})
    signatures=[{"count":v,**json.loads(k)} for k,v in sorted(signature_counts.items())]
    report={"schema":"acnh-studio-structure-albedo-diagnostics-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"sampler_audit_sha256":sh,"summary":{"materials":len(diagnosis),"categories":dict(categories),"cliff_pixel_candidates_in_accepted_archives":len(cliff)},"signatures":signatures,"records":diagnosis,"cliff_pixel_candidates":cliff,"runtime_binding_verified":False}
    (dst/"albedo-diagnostics.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_ALBEDO_DIAGNOSTICS",json.dumps(report["summary"],sort_keys=True))
    print("STUDIO_STRUCTURE_ALBEDO_SIGNATURES",json.dumps(signatures,sort_keys=True))
    print("STUDIO_STRUCTURE_CLIFF_CANDIDATES",json.dumps(cliff,sort_keys=True))
    require(len(rows)==56 and counts["preview_models"]+counts["blocked_models"]==56,"complete attempt accounting")
    result={"schema":"acnh-studio-structure-albedo-preview-v1","source_sha256":BASELINE,"upstream_commit":UPSTREAM,"input_sha256":{"geometry":gh,"materials":mh,"samplers":sh,"internal":ih},"summary":{"attempted":56,"packed_bytes":total,**dict(counts)},"records":rows,"native_material_binding_verified":False,"native_icon_verified":False,"runtime_verified":False}
    (dst/"manifest.json").write_text(json.dumps(result,ensure_ascii=False,indent=2)+"\n","utf-8")
    print("STUDIO_STRUCTURE_ALBEDO_PREVIEW",json.dumps(result["summary"]))
    print("STUDIO_STRUCTURE_ALBEDO_BLOCKERS",json.dumps([{"item_id":r["item_id"],"name":r["name"],"error":r["error"]} for r in rows if r["status"]=="blocked"]))
if __name__=="__main__":main()
